"""BUG-03: ingestion time must drive filtering/sorting; source UtcTime is metadata."""
from datetime import datetime, timedelta, timezone

from orchestrator.evidence import normalize_event
from orchestrator.wazuh_api_client import WazuhLiveClient


def _raw_hit(identifier, ingest, utc_time=None):
    eventdata = {"sourceIp": "10.10.20.11", "Image": "nmap.exe"}
    if utc_time:
        eventdata["utcTime"] = utc_time
    source = {
        "@timestamp": ingest,
        "full_log": "src=10.10.20.11 nmap",
        "data": {"win": {"system": {}, "eventdata": eventdata}},
    }
    return {"_index": "wazuh-archives-4.x-2026.11.13", "_id": identifier, "_source": source}


def test_normalize_event_keeps_ingest_time_and_records_clock_skew():
    event = normalize_event(_raw_hit("doc-1", "2026-11-13T07:36:00Z", "2026-10-30 19:57:00.000"))

    assert event["timestamp"].startswith("2026-11-13T07:36:00")
    assert event["_ingest_timestamp"].startswith("2026-11-13T07:36:00")
    assert event["event_time"].startswith("2026-10-30T19:57:00")
    skew = datetime.fromisoformat(event["timestamp"]) - datetime.fromisoformat(event["event_time"])
    assert abs(skew - timedelta(days=13, hours=11, minutes=39)) < timedelta(seconds=1)


def test_historical_ioc_search_keeps_documents_with_utc_time_skew(monkeypatch):
    anchor = "2026-11-13T07:48:00Z"
    anchor_dt = datetime.fromisoformat(anchor.replace("Z", "+00:00"))
    hits = []
    for i in range(17):
        ingest = (anchor_dt + timedelta(minutes=i - 8)).isoformat().replace("+00:00", "Z")
        hits.append(_raw_hit(f"skewed-{i}", ingest, "2026-10-30 19:57:00.000"))
    for i in range(3):
        ingest = (anchor_dt + timedelta(minutes=i - 1)).isoformat().replace("+00:00", "Z")
        hits.append(_raw_hit(f"clean-{i}", ingest))

    def fake_query(self, dsl_query, index_pattern=None):
        self.last_query = {"truncated": False}
        return [normalize_event(hit) for hit in hits]

    monkeypatch.setattr(WazuhLiveClient, "_query_indexer", fake_query)
    client = WazuhLiveClient({"recent_hours": 1, "trigger_min_level": 10})
    events = client.search_alerts_by_ioc("10.10.20.11", target_timestamp=anchor)

    assert len(events) == 20
    assert all(event["timestamp"].startswith("2026-11-13") for event in events)
    assert sum(event.get("event_time", "").startswith("2026-10-30") for event in events) == 17
