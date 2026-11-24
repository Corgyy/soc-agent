"""A2: low-severity alerts still get evidence assessment and correct host scope."""
import tempfile


def test_informational_alert_gets_assessment_and_host_scope(monkeypatch):
    from orchestrator import nodes

    low = [
        {"id": "a1", "timestamp": "2026-11-13T10:00:00Z",
         "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
         "data": {"srcip": "10.10.50.25", "dstip": "10.10.40.10",
                  "win": {"system": {"eventID": "1"}, "eventdata": {
                      "image": "C:\\Program Files (x86)\\Nmap\\nmap.exe",
                      "commandLine": "nmap.exe -sV -p 22 10.10.20.11",
                  }}},
         "rule": {"id": "100130", "level": 6, "description": "low-level nmap"}},
    ]

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_alerts_by_ioc(self, ioc, **kwargs):
            return low

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", FakeClient)

    with tempfile.TemporaryDirectory() as tmp_dir:
        result = nodes.triage_node({
            "ioc": "10.10.40.10",
            "mode": "wazuh_live",
            "trigger_min_level": 10,
            "output_dir": tmp_dir,
            "queries_history": [],
            "verification_chain": [],
            "errors": [],
        })

        assert result["triage_context"]["status"] == "INFORMATIONAL_ONLY"
        assert result["evidence_assessment"] is not None
        assert result["victim_ip"] == "10.10.40.10"
        assert result["investigation_tier"] == "full_ir"
        assert result["target_domains"] == ["host", "network"]
        assert result["wazuh_case_file"]
