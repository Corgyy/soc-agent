"""BUG-10: requested time_window_minutes must drive the first search and state."""
from orchestrator.wazuh_api_client import WazuhLiveClient


def _client():
    return WazuhLiveClient({
        "indexer_url": "https://test.invalid", "indexer_user": "t", "indexer_password": "t",
        "api_url": "https://test.invalid", "api_user": "t", "api_password": "t",
    })


def test_first_lookback_uses_requested_window(monkeypatch):
    client = _client()
    queries = []

    def fake(query, index_pattern=None):
        queries.append(query)
        client.last_query = {"truncated": False}
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_ioc(
        "10.0.0.1",
        target_timestamp="2026-11-13T08:00:00Z",
        window_minutes=15,
    )

    first_range = queries[0]["query"]["bool"]["filter"][0]["range"]["timestamp"]
    assert first_range["gte"].startswith("2026-11-13T07:45")
    assert first_range["lte"].startswith("2026-11-13T08:15")


def test_triage_preserves_user_window_and_exposes_recommendation(tmp_path, monkeypatch):
    from orchestrator import nodes

    monkeypatch.setattr(nodes, "run_alert_triage", lambda **kwargs: {
        "matched_records_count": 0,
        "inferred_entities": {"attacker_ip": "10.0.0.1", "victim_ip": "Unknown"},
        "timeline": {"first_seen": "2026-11-13T08:00:00Z", "recommended_window_minutes": 101},
        "top_signatures": [],
    })
    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", lambda **kwargs: {
        "mitre_technique_hypothesis": "T1046",
        "suspected_intent": "test",
        "threat_level": "MEDIUM",
        "llm_provider": "test",
    })

    result = nodes.triage_node({
        "ioc": "10.0.0.1",
        "mode": "botsv1_offline",
        "output_dir": str(tmp_path),
        "time_window_minutes": 15,
        "alert_file": str(tmp_path / "alerts.json"),
        "sysmon_file": str(tmp_path / "sysmon.json"),
    })

    assert result["time_window_minutes"] == 15
    assert result["recommended_window_minutes"] == 101
