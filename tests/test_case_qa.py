"""Case Q&A: retrieval, citation validation, deterministic fallback."""
import json
from pathlib import Path

import pytest

from orchestrator import case_qa
from orchestrator.case_qa import answer_question, build_bundle, query_plan, retrieve

TIME_RANGE = {"start": "2026-11-13T08:00:00Z", "end": "2026-11-13T09:00:00Z"}

IP = "10.10.50.25"


def _write(directory: Path, name: str, payload) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


@pytest.fixture
def case_dir(tmp_path):
    directory = tmp_path / "case"
    _write(directory, "triage_context.json", {
        "ioc_investigated": IP,
        "inferred_entities": {"attacker_ip": IP, "victim_ip": "10.10.40.10"},
        "query_history": [{"index_pattern": "wazuh-alerts-*", "query": {"query": {"bool": {}}},
                           "returned_count": 12, "pages": 1, "truncated": False}],
    })
    _write(directory, "evidence_assessment.json", {
        "findings": [
            {"kind": "account_discovery", "status": "observed", "detail": "whoami /groups",
             "timestamp": "2026-11-13T08:20:00+00:00",
             "evidence_refs": [{"index": "alerts", "id": "1794557959"}]},
            {"kind": "web_injection_attempt", "status": "suspicious", "detail": "union select",
             "timestamp": "2026-11-13T08:21:00+00:00",
             "evidence_refs": [{"index": "alerts", "id": "1794557960"}]},
        ],
        "processes": [{"image": "nmap.exe", "command_line": "nmap -sV 10.10.60.10",
                       "timestamp": "2026-11-13T08:22:00+00:00",
                       "evidence_ref": {"index": "alerts", "id": "1794557961"}}],
        "connections": [{"src_ip": IP, "destination_ip": "10.10.40.10",
                         "destination_port": 22, "time": "2026-11-13T08:23:00+00:00",
                         "evidence_ref": {"index": "alerts", "id": "1794557962"}}],
        "authentication": [{"user": "root", "outcome": "failure", "src_ip": IP,
                            "time": "2026-11-13T08:24:00+00:00",
                            "evidence_ref": {"index": "alerts", "id": "1794557963"}}],
        "auth_chains": [{"src_ip": IP, "user": "root", "host": "app",
                         "failed_count": 4, "success_time": "2026-11-13T08:25:00+00:00",
                         "evidence_refs": [{"index": "alerts", "id": "1794557964"}]}],
        "scan_patterns": [],
        "telemetry_gaps": ["No firewall telemetry."],
    })
    (directory / "IR_REPORT_x.md").write_text("# LLM report: host is compromised", encoding="utf-8")
    return directory


def test_retrieval_filters_by_entity_and_kind(case_dir):
    bundle = build_bundle(case_dir)

    result = retrieve(bundle, f"Có đăng nhập SSH thành công từ {IP} không?")

    kinds = {row["kind"] for row in result["rows"]}
    assert kinds
    assert {"auth", "auth_chain", "query", "report"} <= kinds
    assert len(result["all_rows"]) >= len(result["rows"])  # previews never gate categories by wording


def test_saved_report_is_accessible_as_report_not_event_proof(case_dir):
    bundle = build_bundle(case_dir)

    result = retrieve(bundle, "report nói gì?")

    assert result["rows"]
    reports = [row for row in result["rows"] if row["kind"] == "report"]
    assert reports[0]["refs"][0].startswith("report:IR_REPORT_x.md:")
    assert "not independent event evidence" in case_qa._prompt("report?", result["rows"])


def test_hallucinated_citation_is_dropped(case_dir):
    fake = lambda prompt: json.dumps({
        "answerable": True, "answer": "Có", "citations": ["alerts/does-not-exist"],
        "missing": [],
    })

    result = answer_question(case_dir, f"SSH từ {IP}?", llm_call=fake)

    assert result["answerable"] is False
    assert result["citations"] == []
    assert result["missing"]


def test_no_citation_downgrades_to_missing(case_dir):
    fake = lambda prompt: json.dumps({
        "answerable": True, "answer": "Có", "citations": [], "missing": [],
    })

    result = answer_question(case_dir, f"SSH từ {IP}?", llm_call=fake)

    assert result["answerable"] is False
    assert result["missing"]


def test_llm_absent_returns_deterministic_search(case_dir, monkeypatch):
    monkeypatch.setattr(case_qa, "_default_llm", lambda prompt: None)

    result = answer_question(case_dir, f"SSH từ {IP}?")

    assert result["mode"] == "search"
    assert result["citations"]


def test_malformed_llm_json_falls_back(case_dir):
    result = answer_question(case_dir, f"SSH từ {IP}?", llm_call=lambda prompt: "not json")

    assert result["mode"] == "search"


def test_query_plan_requires_time_range(case_dir):
    result = query_plan(case_dir, entity_type="auth", params={"src_ip": IP})

    assert result["dsl"] is None
    assert any("time_range" in warning.lower() for warning in result["warnings"])


def test_query_plan_builds_dsl_for_auth(case_dir):
    result = query_plan(case_dir, entity_type="auth", params={"src_ip": IP},
                        time_range=TIME_RANGE)

    assert result["dsl"]
    assert result["index_pattern"]
    filters = result["dsl"]["query"]["bool"]["filter"]
    assert any("range" in clause for clause in filters)


def test_query_plan_infers_entity_from_question(case_dir):
    result = query_plan(case_dir, question="Có đăng nhập SSH nào?", time_range=TIME_RANGE)

    assert result["entity_type"] == "auth"


def test_query_plan_reports_missing_slots(case_dir):
    result = query_plan(case_dir, question="Có gì bất thường?", time_range=TIME_RANGE)

    assert result["dsl"] is None
    assert result["warnings"]


def test_no_wazuh_client_is_created(case_dir, monkeypatch):
    import orchestrator.wazuh_api_client as wazuh

    class Boom:
        def __init__(self, *args, **kwargs):
            raise AssertionError("Wazuh client must not be created")

    monkeypatch.setattr(wazuh, "WazuhLiveClient", Boom)

    result = answer_question(case_dir, f"SSH từ {IP}?", llm_call=lambda prompt: None)

    assert result["mode"] == "search"
