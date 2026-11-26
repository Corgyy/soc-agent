from types import SimpleNamespace
from orchestrator import llm, nodes


def test_report_prompt_includes_observed_connections_with_no_findings(monkeypatch):
    prompts = []
    class Model:
        def invoke(self, messages):
            prompts.append(messages[-1].content)
            return SimpleNamespace(content='assessment')
    monkeypatch.setattr(llm, 'get_deepseek_llm', lambda: Model())
    result = llm.generate_ai_analysis('192.0.2.9', '192.0.2.9', '192.0.2.10', '2026-11-01T00:00:00Z',
        {'evidence_assessment': {'event_count': 1, 'findings': [], 'connections': [
            {'src_ip': '192.0.2.9', 'destination_ip': '192.0.2.10',
             'evidence_ref': {'index': 'wazuh-archives-test', 'id': 'observed-flow'}}]}}, {}, {}, {}, {}, {})
    assert result == 'assessment'
    assert 'observed-flow' in prompts[0] and '"event_count": 1' in prompts[0]


def test_report_uses_final_enriched_assessment(monkeypatch, tmp_path):
    final = {'event_count': 1, 'findings': [], 'processes': [], 'connections': [], 'requires_investigation': False}
    captured = []
    monkeypatch.setattr(nodes, 'generate_ai_analysis', lambda **k: captured.append(k['triage_data']) or None)
    monkeypatch.setattr(nodes.debugger, 'export_debug_reports', lambda **k: {})
    monkeypatch.setattr(nodes, 'attach_html_output', lambda state, result, **k: {**result, 'final_report_html_path': None})
    nodes._report_live_case({'ioc': '192.0.2.9', 'output_dir': str(tmp_path),
        'triage_context': {'evidence_assessment': {'event_count': 0}}, 'evidence_assessment': final})
    assert captured[0]['evidence_assessment'] == final


def test_report_inventory_does_not_repeat_every_entity_reference_and_keeps_scope(monkeypatch):
    captured=[]
    class Model:
        def invoke(self,messages):
            captured.append(messages[-1].content)
            return SimpleNamespace(content='review')
    monkeypatch.setattr(llm,'get_deepseek_llm',lambda:Model())
    entities=[{"field":"data.session","value":f"session-{i}","evidence_refs":[{"index":"archive","id":f"ref-{i}"}]} for i in range(1000)]
    llm.generate_ai_analysis('ioc','peer','host','seed',{'event_scope':{'gte':'2026-01-01T00:00:00Z','lte':'2026-01-02T00:00:00Z'},'evidence_assessment':{'entities':entities,'findings':[]}}, {},{},{},{},{})
    prompt=captured[0]
    assert '"value_count": 1000' in prompt and 'session-999' in prompt
    assert 'session-500' not in prompt and '2026-01-02T00:00:00Z' in prompt
    assert len(prompt)<15000


def test_report_gets_explicit_relationship_roles_not_only_command_prose(monkeypatch):
    prompts=[]
    class Model:
        def invoke(self,messages):
            prompts.append(messages[-1].content)
            return SimpleNamespace(content='review')
    monkeypatch.setattr(llm,'get_deepseek_llm',lambda:Model())
    llm.generate_ai_analysis('ioc','peer','host','seed',{'correlation_results':{'portproxy_links':[{'pivot_host':'pivot-owner','connect_address':'actual-target','connect_port':22,'listen_port':1234,'command_line':'RAW DUPLICATE MUST NOT REPEAT','evidence_ref':{'index':'archive','id':'link-ref'}}]}},{},{},{},{},{})
    assert '"connect_address": "actual-target"' in prompts[0] and '"pivot_host": "pivot-owner"' in prompts[0]
    assert 'RAW DUPLICATE MUST NOT REPEAT' not in prompts[0] and 'link-ref' in prompts[0]
    assert 'Network/Mail/Web-only telemetry' in prompts[0] and 'flow/UID' in prompts[0]


def test_report_does_not_turn_skipped_or_missing_reputation_into_clean_scores(monkeypatch):
    import json
    prompts = []
    class Model:
        def invoke(self, messages):
            prompts.append(messages[-1].content)
            return SimpleNamespace(content="review")
    monkeypatch.setattr(llm, "get_deepseek_llm", lambda: Model())
    for recon in ({}, {"is_private_ip": True, "sources": {"note": "external lookup skipped"}},
                  {"sources": {"virustotal": {"error": "lookup failed"}}}):
        llm.generate_ai_analysis("observed-seed", "peer", "host", "time", {"top_signatures": [{"signature": "auth rule"}]}, recon, {}, {}, {}, {})
        prompt = prompts[-1]
        assert '"abuseipdb": {"status": "not_recorded"}' in prompt
        assert '"malicious_count": 0' not in prompt and '"abuse_score": 0' not in prompt
        assert "Cảnh báo Suricata tiêu biểu:" not in prompt
    assert "lookup failed" in prompts[-1]
    assert "external lookup skipped" in prompts[-2] and '"is_private_ip": true' in prompts[-2]
    llm.generate_ai_analysis("observed-seed", "peer", "host", "time", {},
        {"sources": {"virustotal": {"malicious_count": 0, "reputation": 0}, "abuseipdb": {"abuse_score": 0}}}, {}, {}, {}, {})
    assert '"malicious_count": 0' in prompts[-1] and '"abuse_score": 0' in prompts[-1]
