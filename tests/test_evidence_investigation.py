"""Behavioral regressions with varied entities, including negative controls."""
import json
import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from orchestrator.evidence import (assess_evidence, deduplicate, infer_entities,
                                   matches_ioc, normalize_event)
from orchestrator.llm import code_sanity_guardrail, evaluate_re_triage_evidence
from orchestrator.wazuh_api_client import WazuhLiveClient, WazuhQueryError


def win_event(number, eid="1", **fields):
    return {"_index": "wazuh-archives-test", "_id": str(number), "_source": {
        "id": "source." + str(number), "timestamp": f"2026-11-02T10:{number:02d}:00Z",
        "agent": {"id": "011", "ip": "172.22.8.9", "name": "endpoint"},
        "data": {"win": {"system": {"eventID": eid}, "eventdata": fields}}
    }}


def client(**extra):
    return WazuhLiveClient({"indexer_url": "https://test.invalid", "indexer_user": "test",
                            "indexer_password": "test", "api_url": "https://test.invalid",
                            "api_user": "test", "api_password": "test", **extra})


def test_case_and_escape_normalization_keeps_original_and_unicode():
    record = win_event(1, commandLine=r'powershell -File C:\\Users\\Lan\\hồ_sơ.ps1',
                       image=r'C:\\Windows\\powershell.exe', processGuid="a")
    normalized = normalize_event(record)
    assert normalized["data"]["CommandLine"] == r'powershell -File C:\Users\Lan\hồ_sơ.ps1'
    assert normalized["_evidence"] == {"index": "wazuh-archives-test", "id": "1"}
    assert "CommandLine" not in record["_source"]["data"]


def test_exact_ip_rejects_substrings_and_accepts_flow_endpoint():
    assert not matches_ioc({"full_log": "172.22.8.99"}, "172.22.8.9")
    assert matches_ioc({"full_log": "172.22.8.9:54321"}, "172.22.8.9")


def test_false_candidate_does_not_prevent_expansion():
    c = client()
    with patch.object(c, "_query_indexer", side_effect=[
        [{"full_log": "172.22.8.99"}], [{"full_log": "172.22.8.9"}]
    ]) as search:
        assert len(c.search_alerts_by_ioc("172.22.8.9")) == 1
    assert search.call_count == 2
    assert c.last_search["attempts"][0]["rejected_candidates"] == 1


def test_duplicate_alert_archive_keeps_both_citations():
    first = win_event(1, image="tool.exe")
    second = json.loads(json.dumps(first))
    second["_index"] = "wazuh-alerts-test"
    second["_id"] = "other-document"
    events = deduplicate([first, second])
    assert len(events) == 1
    assert len(events[0]["_evidence_sources"]) == 2
    assert len(deduplicate(events)[0]["_evidence_sources"]) == 2


def test_private_suspect_peer_is_not_automatically_victim():
    events = [normalize_event(win_event(1, "3", sourceIp="172.22.8.9",
                                      destinationIp="10.70.9.3", destinationPort="6123"))]
    roles = infer_entities(events, "10.70.9.3")
    assert roles["victim_ip"] == "172.22.8.9"
    assert roles["attacker_ip"] == "10.70.9.3"
    assert roles["agent_ids"] == ["011"]


def test_unseen_attachment_and_ports_use_same_behavior_rules():
    events = [
        win_event(1, image=r'C:\Windows\mshta.exe', commandLine=r'mshta.exe C:\Users\Lan\invoice_new.hta',
                  processGuid="p1", user="HOST\\Lan"),
        win_event(2, image="cmd.exe", commandLine="cmd /c whoami /groups",
                  processGuid="p2", parentProcessGuid="p1", parentImage="mshta.exe", user="HOST\\Lan"),
        win_event(3, "3", sourceIp="172.22.8.9", destinationIp="10.70.9.3", destinationPort="6123", processGuid="p2"),
        win_event(4, image="powershell.exe", commandLine="powershell -Command $b=[IO.File]::ReadAllBytes('D:\\renamed.csv'); $stream.Write($b,0,$b.Length)", processGuid="p3"),
    ]
    assessment = assess_evidence(events)
    kinds = {f["kind"] for f in assessment["findings"]}
    assert {"signed_binary_script_execution", "account_discovery", "local_file_access_command", "file_transfer_command"} <= kinds
    assert assessment["lineage"]
    assert assessment["connections"][0]["process_evidence_ref"]["id"] == "2"
    assert all(f["evidence_refs"] for f in assessment["findings"])
    assert not any("confirmed" in f["status"] for f in assessment["findings"])


def test_archive_execution_does_not_invent_email_delivery():
    assessment = assess_evidence([win_event(1, image="7z.exe", commandLine="7z.exe x invoice_2027.zip")])
    assert assessment["findings"][0]["kind"] == "archive_operation"
    assert assessment["findings"][0]["technique_id"] is None
    assert not assessment["requires_investigation"]
    assert any("mail delivery" in gap for gap in assessment["telemetry_gaps"])


def test_lone_discovery_is_observation_and_not_compromise():
    assessment = assess_evidence([win_event(1, image="whoami.exe", commandLine="whoami /groups")])
    assert not assessment["requires_investigation"]
    assert assessment["findings"][0]["status"] == "observed"


def auth_event(number, outcome, user="tester", peer="198.51.100.55", minute=None):
    return {"id": str(number), "timestamp": f"2026-11-02T10:{minute if minute is not None else number:02d}:00Z",
            "agent": {"id": "015", "ip": "172.22.9.8"},
            "data": {"srcip": peer, "dstuser": user},
            "full_log": f"sshd[77]: {outcome} password for {user} from {peer} port 51321 ssh2"}


def test_auth_failure_then_success_correlates_same_user_host_and_source():
    assessment = assess_evidence([auth_event(i, "Failed") for i in (1, 2, 3)] + [auth_event(4, "Accepted")])
    assert assessment["auth_chains"][0]["failed_count"] == 3
    assert assessment["auth_chains"][0]["user"] == "tester"
    assert len(assessment["auth_chains"][0]["evidence_refs"]) == 4


def test_auth_different_user_source_and_late_success_do_not_prove_takeover():
    failures = [auth_event(i, "Failed") for i in (1, 2, 3)]
    for accepted in (auth_event(4, "Accepted", user="other"),
                     auth_event(4, "Accepted", peer="198.51.100.77"),
                     auth_event(4, "Accepted", minute=40)):
        assert not assess_evidence(failures + [accepted])["auth_chains"]


def test_pfsense_scan_keeps_drop_and_pass_without_assuming_open_port():
    events = [{"id": str(port), "timestamp": f"2026-11-02T10:00:{port:02d}Z",
               "full_log": f"Nov 2 10:00:00 fw filterlog[11]: 4,,,1000,em0,match,{'pass' if port == 32 else 'block'},in,4,0x0,,64,0,0,none,6,tcp,60,198.51.100.55,172.22.9.8,50000,{port},0"}
              for port in range(30, 36)]
    assessment = assess_evidence(events)
    assert len(assessment["scan_patterns"]) == 1
    assert assessment["scan_patterns"][0]["actions"]["32"] == ["pass"]
    assert assessment["scan_patterns"][0]["actions"]["33"] == ["block"]


def test_ports_spread_over_hours_are_not_scan_evidence():
    events = [win_event(i, "3", sourceIp="198.51.100.55", destinationIp="172.22.9.8", destinationPort=str(50+i)) for i in (1, 10, 20, 30, 40)]
    assert not assess_evidence(events)["scan_patterns"]


def test_injection_attempt_does_not_assert_success_from_http_500():
    event = {"id": "http1", "timestamp": "2026-11-02T10:00:00Z", "data": {"url": "/?id=1%20UNION%20SELECT", "id": "500"},
             "full_log": 'GET /?id=1%20UNION%20SELECT HTTP/1.1 500 sqlmap/1.8'}
    assessment = assess_evidence([event])
    finding = assessment["findings"][0]
    assert finding["kind"] == "web_injection_attempt"
    assert "does not establish exploitation" in finding["detail"]
    assert finding["status"] == "suspicious"


def test_service_child_shell_is_a_separate_observation():
    assessment = assess_evidence([win_event(1, image="/bin/bash", parentImage="/usr/sbin/nginx", commandLine="/bin/bash -c id")])
    assert assessment["findings"][0]["kind"] == "web_service_spawned_shell"
    assert assessment["findings"][0]["technique_id"] == "T1059.004"


def test_no_flow_is_inconclusive_even_if_playbook_calls_it_benign():
    result = code_sanity_guardrail("BENIGN", "CLOSE_FALSE_POSITIVE", {"total_flows": 0})
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["action"] != "CLOSE_FALSE_POSITIVE"


def test_single_defender_sample_cannot_clear_other_suspicious_evidence():
    result = code_sanity_guardrail("BENIGN", "CLOSE_FALSE_POSITIVE", {
        "image": "MsMpEng.exe", "requires_investigation": True})
    assert result["verdict"] == "INCONCLUSIVE"


def test_no_evidence_is_not_confirmed_compromise():
    with patch("orchestrator.llm.get_deepseek_llm", return_value=None):
        result = evaluate_re_triage_evidence({}, {"total_flows": 0}, evaluation_criteria={"benign_indicators": ["0 flows"]})
    assert result["verdict"] == "INCONCLUSIVE"


def test_mixed_benign_critical_fallback_never_returns_none():
    with patch("orchestrator.llm.get_deepseek_llm", return_value=None):
        result = evaluate_re_triage_evidence({}, {"image": "MsMpEng.exe", "other": "mimikatz"})
    assert result and result["action"] != "CLOSE_FALSE_POSITIVE"


def test_pagination_keeps_ids_and_cleans_up_scroll_context():
    pages = [Mock(status_code=200, json=Mock(return_value={"_scroll_id": "opaque", "hits": {
        "total": {"value": 2}, "hits": [win_event(1, image="one.exe")]}})),
        Mock(status_code=200, json=Mock(return_value={"_scroll_id": "opaque", "hits": {
        "total": {"value": 2}, "hits": [win_event(2, image="two.exe")]}}))]
    c = client()
    with patch("orchestrator.wazuh_api_client.requests") as transport:
        transport.post.side_effect = pages
        events = c._query_indexer({"size": 1, "query": {"match_all": {}}})
        assert len(events) == 2
        assert [e["_evidence"]["id"] for e in events] == ["1", "2"]
        transport.delete.assert_called_once()
    assert not c.last_query["truncated"]


def test_budget_is_explicit_and_incomplete_search_does_not_expand_blindly():
    c = client(max_events=1)
    with patch("orchestrator.wazuh_api_client.requests") as transport:
        transport.post.return_value = Mock(status_code=200, json=Mock(return_value={"_scroll_id": "opaque", "hits": {
            "total": {"value": 5}, "hits": [win_event(1, image="one.exe")]}}))
        with pytest.raises(WazuhQueryError):
            c.search_alerts_by_ioc("172.22.8.99")
        assert transport.post.call_count == 1
    assert c.last_query["truncated"]


def test_host_query_never_selects_all_sysmon_from_other_endpoints():
    c = client()
    with patch.object(c, "_query_indexer", return_value=[]) as search:
        c.search_sysmon_events("172.22.8.9", agent_ids=["011"])
    criteria = search.call_args.args[0]["query"]["bool"]["should"]
    assert criteria == [{"term": {"agent.id": "011"}}]


def test_linux_audit_execve_supports_process_analysis():
    assessment = assess_evidence([{
        "id": "audit-1", "timestamp": "2026-11-02T10:00:00Z",
        "data": {"audit": {"exe": "/bin/sh", "parent_exe": "/usr/sbin/nginx",
                            "execve": {"argc": "3", "a0": "sh", "a1": "-c", "a2": "id"}}}
    }])
    assert assessment["processes"][0]["command_line"] == "sh -c id"
    assert assessment["findings"][0]["kind"] == "web_service_spawned_shell"


def test_event_ingest_skew_is_disclosed_instead_of_forcing_a_timeline():
    event = win_event(1, utcTime="2026-11-01 10:00:00.000", commandLine="whoami")
    assessment = assess_evidence([event])
    assert len(assessment["clock_skew"]) == 1
    assert assessment["clock_skew"][0]["delta_seconds"] > 86400
    assert any("chronology" in gap for gap in assessment["telemetry_gaps"])


@pytest.mark.parametrize("scenario", ["attachment", "scan", "ssh", "web"])
def test_live_graph_investigates_varied_scenarios_without_scenario_answer_key(scenario, tmp_path, monkeypatch):
    from orchestrator import nodes
    from orchestrator.graph import graph

    peer = "10.70.9.3"
    if scenario == "attachment":
        events = [win_event(1, image="mshta.exe", commandLine="mshta.exe quarterly_invoice.hta"),
                  win_event(2, "3", sourceIp="172.22.8.9", destinationIp=peer, destinationPort="6123")]
        expected = "signed_binary_script_execution"
    elif scenario == "scan":
        events = [{"id": str(port), "timestamp": f"2026-11-02T10:00:{port:02d}Z",
                   "data": {"srcip": peer, "dstip": "172.22.8.9", "dstport": str(port), "action": "block"}}
                  for port in range(30, 36)]
        expected = "port_scan_pattern"
    elif scenario == "ssh":
        events = [auth_event(i, "Failed", peer=peer) for i in (1, 2, 3)] + [auth_event(4, "Accepted", peer=peer)]
        expected = "authentication_failure_success_chain"
    else:
        events = [{"id": "request1", "timestamp": "2026-11-02T10:00:00Z",
                   "agent": {"id": "011", "ip": "172.22.8.9"},
                   "data": {"srcip": peer, "url": "/?q=UNION%20SELECT"},
                   "full_log": 'GET /?q=UNION%20SELECT HTTP/1.1 500 sqlmap/1.9'}]
        expected = "web_injection_attempt"
    events = [normalize_event(e) for e in events]
    c = client()
    c.last_search = {"status": "matched", "time_range": {
        "gte": "2026-11-01T00:00:00+00:00", "lte": "2026-11-03T00:00:00+00:00"},
        "attempts": [{"returned_count": len(events)}]}
    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", lambda: c)
    monkeypatch.setattr(c, "search_alerts_by_ioc", lambda ioc: events)
    monkeypatch.setattr(c, "search_sysmon_events", lambda *args, **kwargs: events)
    monkeypatch.setattr(c, "search_network_events", lambda *args, **kwargs: events)
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda **kwargs: None)
    monkeypatch.setattr(nodes, "run_initial_recon", lambda **kwargs: {"status": "SKIPPED"})
    state = graph.invoke({"ioc": peer, "mode": "wazuh_live", "output_dir": str(tmp_path),
                          "verification_chain": [], "queries_history": [], "errors": []})
    assert state["status"] == "REQUIRES_REVIEW"
    assert expected in {f["kind"] for f in state["evidence_assessment"]["findings"]}
    assert state["re_triage_action"] != "CLOSE_FALSE_POSITIVE"
    for finding in state["evidence_assessment"]["findings"]:
        for reference in finding["evidence_refs"]:
            assert reference["id"] in state["final_report_md"]
    assert state["wazuh_case_file"]
