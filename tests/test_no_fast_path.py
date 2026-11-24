"""BUG-01 (A2): no early fast-path closure; informational alerts are investigated."""
import tempfile

from orchestrator.graph import route_after_triage


def test_informational_only_routes_to_full_investigation():
    state = {
        "ioc": "10.0.0.99",
        "status": "INFORMATIONAL_ONLY",
        "investigation_tier": "single_domain",
        "target_domains": ["network"],
        "triage_context": {"status": "INFORMATIONAL_ONLY"},
    }
    assert route_after_triage(state) == "recon"


def test_fast_path_node_is_removed():
    import orchestrator.nodes as nodes

    assert not hasattr(nodes, "fast_path_node")


def test_triage_informational_does_not_assign_t1595_or_fast_path(monkeypatch):
    import orchestrator.nodes as nodes

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_alerts_by_ioc(self, ioc, target_timestamp=None):
            return [
                {"id": "a1", "timestamp": "2026-11-13T10:00:00Z",
                 "agent": {"id": "001", "name": "workstation-1"},
                 "data": {"srcip": "10.0.0.99", "dstip": "10.0.0.5"},
                 "rule": {"id": 100050, "level": 6, "description": "User login success"}},
                {"id": "a2", "timestamp": "2026-11-13T10:01:00Z",
                 "agent": {"id": "001", "name": "workstation-1"},
                 "data": {"srcip": "10.0.0.99", "dstip": "10.0.0.5"},
                 "rule": {"id": 100051, "level": 4, "description": "Port scan sweep pass"}},
            ]

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", FakeClient)

    with tempfile.TemporaryDirectory() as tmp_dir:
        result = nodes.triage_node({
            "ioc": "10.0.0.99",
            "mode": "wazuh_live",
            "trigger_min_level": 10,
            "correlation_min_level": 5,
            "output_dir": tmp_dir,
            "queries_history": [],
            "verification_chain": [],
            "errors": [],
        })

    assert result["triage_context"]["status"] == "INFORMATIONAL_ONLY"
    assert result["investigation_tier"] != "fast_path"
    assert result["mitre_context"]["technique"]["id"] != "T1595"
    assert route_after_triage({**result, "output_dir": tmp_dir}) == "recon"
