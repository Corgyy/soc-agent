"""BUG-04: live investigation must exclude soc-replay fixtures by default."""
from orchestrator.wazuh_api_client import WazuhLiveClient


def _client(**extra):
    return WazuhLiveClient({"indexer_url": "https://test.invalid", "indexer_user": "t",
                            "indexer_password": "t", "api_url": "https://test.invalid",
                            "api_user": "t", "api_password": "t", **extra})


def _has_replay_exclusion(query):
    filters = query.get("query", {}).get("bool", {}).get("filter", [])
    return any(
        "must_not" in clause.get("bool", {})
        and any("soc-replay" in str(rule.get("prefix", {}).get("location", ""))
                for rule in clause["bool"]["must_not"])
        for clause in filters
    )


def test_time_window_search_excludes_replay(monkeypatch):
    client = _client()
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_time_window("2026-11-13T00:00:00Z", "2026-11-13T01:00:00Z", min_level=3)

    assert _has_replay_exclusion(captured["query"])


def test_ioc_search_excludes_replay(monkeypatch):
    client = _client()
    captured = []

    def fake(query, index_pattern=None):
        captured.append(query)
        client.last_query = {"truncated": False}
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_ioc("10.10.50.25")

    assert captured and all(_has_replay_exclusion(query) for query in captured)


def test_replay_exclusion_warns_when_nothing_is_found(monkeypatch):
    client = _client()

    monkeypatch.setattr(client, "_query_indexer", lambda query, index_pattern=None: [])
    client.search_alerts_by_ioc("10.0.0.1")

    assert "soc-replay" in client.last_search.get("warning", "").lower()


def test_include_replay_can_be_enabled(monkeypatch):
    client = _client(include_replay=True)
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_time_window("2026-11-13T00:00:00Z", "2026-11-13T01:00:00Z", min_level=3)

    assert not _has_replay_exclusion(captured["query"])
