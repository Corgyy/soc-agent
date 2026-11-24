"""LIM-01..05: IP:Port, rule.id, document _id, structured selectors, NL extraction."""
from orchestrator.ioc_parser import extract_ioc_from_text, parse_ioc
from orchestrator.schemas import validate_case_input
from orchestrator.wazuh_api_client import WazuhLiveClient


def _client():
    return WazuhLiveClient({
        "indexer_url": "https://test.invalid", "indexer_user": "t", "indexer_password": "t",
        "api_url": "https://test.invalid", "api_user": "t", "api_password": "t",
    })


def test_parse_ip_port_and_ipv6():
    assert parse_ioc("10.10.50.25:4444") == {"value": "10.10.50.25", "port": 4444, "kind": "ip_port"}
    assert parse_ioc("10.10.50.25")["port"] is None
    assert parse_ioc("2001:db8::1")["port"] is None


def test_extract_ioc_from_natural_language():
    assert extract_ioc_from_text("Điều tra tấn công từ 10.10.50.25 vào windows01") == "10.10.50.25"
    assert extract_ioc_from_text("không có chỉ số nào") is None


def test_validate_extracts_or_rejects_natural_language():
    normalized, errors = validate_case_input({
        "ioc": "Điều tra tấn công từ 10.10.50.25 vào windows01",
    })
    assert not errors
    assert normalized["ioc"] == "10.10.50.25"

    _, errors = validate_case_input({"ioc": "Điều tra tấn công"})
    assert errors


def test_validate_accepts_structured_selectors():
    normalized, errors = validate_case_input({
        "source_ip": "10.10.20.1",
        "dest_ip": "10.10.40.11",
        "port": 22,
        "rule_id": "5760",
    })
    assert not errors
    assert normalized["port"] == 22


def test_rule_id_query_has_term_filter(monkeypatch):
    client = _client()
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_rule_id("100100")

    filters = captured["query"]["query"]["bool"]["filter"]
    assert any(clause.get("term", {}).get("rule.id") == "100100" for clause in filters)


def test_document_id_query_uses_ids(monkeypatch):
    client = _client()
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_by_document_id("Q_M91KEBeQJcZ7Z3k9Fd")

    assert captured["query"]["query"]["ids"]["values"] == ["Q_M91KEBeQJcZ7Z3k9Fd"]


def test_structured_query_has_entity_and_port_filters(monkeypatch):
    client = _client()
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_entities(
        source_ip="10.10.20.1", dest_ip="10.10.40.11", port=22,
        rule_id="5760", start_time="2026-11-13T00:00:00Z", end_time="2026-11-13T09:00:00Z",
    )

    text = str(captured["query"])
    assert "10.10.20.1" in text and "10.10.40.11" in text
    assert "rule.id" in text and "5760" in text
    assert "destinationPort" in text or "dstport" in text


def test_triage_ip_port_passes_port_and_keeps_display_ioc(tmp_path, monkeypatch):
    from orchestrator import nodes

    captured = {}

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_alerts_by_ioc(self, ioc, target_timestamp=None, window_minutes=None, port=None):
            captured.update({"ioc": ioc, "port": port})
            return [{
                "id": "hit", "timestamp": "2026-11-13T08:00:00Z",
                "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
                "data": {"srcip": "10.10.50.25", "dstip": "10.10.40.10",
                         "dstport": "4444", "win": {"system": {"eventID": "1"},
                                                   "eventdata": {"image": "update.exe"}}},
                "rule": {"level": 12, "description": "test"},
            }]

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", FakeClient)
    monkeypatch.setattr(nodes, "run_alert_triage", lambda **kwargs: {
        "matched_records_count": 1,
        "inferred_entities": {"attacker_ip": "10.10.50.25", "victim_ip": "10.10.40.10",
                              "agent_ids": ["005"]},
        "timeline": {"first_seen": "2026-11-13T08:00:00Z", "recommended_window_minutes": 10},
        "top_signatures": [],
    })
    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", lambda **kwargs: {
        "mitre_technique_hypothesis": "T1046", "suspected_intent": "test",
        "threat_level": "MEDIUM", "llm_provider": "test",
    })

    result = nodes.triage_node({
        "ioc": "10.10.50.25:4444",
        "mode": "wazuh_live",
        "output_dir": str(tmp_path),
        "queries_history": [],
        "verification_chain": [],
        "errors": [],
    })

    assert captured["ioc"] == "10.10.50.25"
    assert captured["port"] == 4444
    assert result["ioc"] == "10.10.50.25:4444"
    assert result["ioc_port"] == 4444


def _event():
    return {
        "id": "hit", "timestamp": "2026-11-13T08:00:00Z",
        "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
        "data": {"srcip": "10.10.50.25", "dstip": "10.10.40.10", "dstport": "4444",
                 "win": {"system": {"eventID": "1"}, "eventdata": {"image": "update.exe"}}},
        "rule": {"id": "100100", "level": 12, "description": "test"},
    }


def _triage_with_fake(tmp_path, monkeypatch, fake_cls, state):
    from orchestrator import nodes

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", fake_cls)
    monkeypatch.setattr(nodes, "run_alert_triage", lambda **kwargs: {
        "matched_records_count": 1,
        "inferred_entities": {"attacker_ip": "10.10.50.25", "victim_ip": "10.10.40.10",
                              "agent_ids": ["005"]},
        "timeline": {"first_seen": "2026-11-13T08:00:00Z", "recommended_window_minutes": 10},
        "top_signatures": [],
    })
    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", lambda **kwargs: {
        "mitre_technique_hypothesis": "T1046", "suspected_intent": "test",
        "threat_level": "MEDIUM", "llm_provider": "test",
    })
    return nodes.triage_node({
        **state, "mode": "wazuh_live", "output_dir": str(tmp_path),
        "queries_history": [], "verification_chain": [], "errors": [],
    })


def test_triage_rule_id_uses_rule_query(tmp_path, monkeypatch):
    called = {"rule": False, "ioc": False}

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_alerts_by_rule_id(self, rule_id, time_range=None):
            called["rule"] = True
            return [_event()]

        def search_alerts_by_ioc(self, *args, **kwargs):
            called["ioc"] = True
            return []

    result = _triage_with_fake(tmp_path, monkeypatch, FakeClient, {"rule_id": "100100"})

    assert called["rule"] is True
    assert called["ioc"] is False
    assert result["ioc"] == "10.10.50.25"


def test_triage_document_id_uses_document_query(tmp_path, monkeypatch):
    called = {"document": False}

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_by_document_id(self, document_id, index_pattern=None):
            called["document"] = True
            return [_event()]

    result = _triage_with_fake(tmp_path, monkeypatch, FakeClient, {
        "document_id": "Q_M91KEBeQJcZ7Z3k9Fd",
    })

    assert called["document"] is True
    assert result["ioc"] == "10.10.50.25"


def test_triage_structured_selectors_use_entity_query(tmp_path, monkeypatch):
    captured = {}

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_alerts_by_entities(self, **kwargs):
            captured.update(kwargs)
            return [_event()]

    result = _triage_with_fake(tmp_path, monkeypatch, FakeClient, {
        "source_ip": "10.10.20.1", "dest_ip": "10.10.40.11",
        "port": 22, "rule_id": "5760",
    })

    assert captured["source_ip"] == "10.10.20.1"
    assert captured["dest_ip"] == "10.10.40.11"
    assert captured["port"] == 22
    assert captured["rule_id"] == "5760"
    assert result["ioc"] == "10.10.50.25"
