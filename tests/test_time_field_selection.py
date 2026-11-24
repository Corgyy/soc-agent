"""LIM-07: support soc_time as the index time field."""
import pytest

from orchestrator.wazuh_api_client import WazuhLiveClient


def _client(**extra):
    return WazuhLiveClient({
        "indexer_url": "https://test.invalid", "indexer_user": "t", "indexer_password": "t",
        "api_url": "https://test.invalid", "api_user": "t", "api_password": "t", **extra,
    })


def test_soc_time_is_used_in_time_range_and_sort(monkeypatch):
    client = _client(time_field="soc_time")
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_alerts_by_time_window(
        "2026-11-13T00:00:00Z", "2026-11-13T01:00:00Z", min_level=3,
    )

    text = str(captured["query"])
    assert "soc_time" in text
    assert "'timestamp'" not in text


def test_invalid_time_field_is_rejected():
    with pytest.raises(ValueError):
        _client(time_field="not_a_time_field")
