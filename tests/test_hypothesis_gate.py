"""BUG-11: zero matching telemetry must not trigger an LLM hypothesis."""
import tempfile


def test_zero_matches_never_calls_hypothesis_llm(monkeypatch):
    from orchestrator import nodes

    called = {"llm": False}

    def forbidden(**kwargs):
        called["llm"] = True
        raise AssertionError("LLM must not be called when matched_records_count == 0")

    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", forbidden)

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "not_found", "time_range": None}
            self.query_audit = []

        def search_alerts_by_ioc(self, ioc, target_timestamp=None, **kwargs):
            return []

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", FakeClient)

    with tempfile.TemporaryDirectory() as tmp_dir:
        result = nodes.triage_node({
            "ioc": "10.10.50.25",
            "mode": "wazuh_live",
            "output_dir": tmp_dir,
            "queries_history": [],
            "verification_chain": [],
            "errors": [],
        })

    assert called["llm"] is False
    assert result["initial_hypothesis"]["llm_provider"] == "no_evidence_gate"
    assert result["initial_hypothesis"].get("mitre_technique_hypothesis") in (None, "UNKNOWN")
    assert result["initial_hypothesis"]["threat_level"] not in ("HIGH", "CRITICAL")


def test_matching_telemetry_still_uses_hypothesis_llm(tmp_path, monkeypatch):
    from orchestrator import nodes

    called = {"llm": False}

    def fake_hypothesis(**kwargs):
        called["llm"] = True
        return {
            "mitre_technique_hypothesis": "T1046",
            "suspected_intent": "recon",
            "threat_level": "MEDIUM",
            "llm_provider": "test",
        }

    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", fake_hypothesis)
    monkeypatch.setattr(nodes, "run_alert_triage", lambda **kwargs: {
        "matched_records_count": 5,
        "inferred_entities": {"attacker_ip": "10.0.0.1", "victim_ip": "10.0.0.2"},
        "timeline": {"first_seen": "2026-11-13T08:00:00Z", "recommended_window_minutes": 10},
        "top_signatures": [{"signature": "scan", "count": 5}],
    })

    nodes.triage_node({
        "ioc": "10.0.0.1",
        "mode": "botsv1_offline",
        "output_dir": str(tmp_path),
        "alert_file": str(tmp_path / "alerts.json"),
        "sysmon_file": str(tmp_path / "sysmon.json"),
    })

    assert called["llm"] is True
