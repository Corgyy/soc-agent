"""Regressions from large multi-source saved cases; no live provider calls."""
import json
import random
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Event
from unittest.mock import patch

from orchestrator import case_store, case_qa, evidence, nodes


def test_large_saved_evidence_reaches_report_refresh_and_qa(tmp_path, monkeypatch):
    payload = "x" * 30_000_001
    record = {"id": "large-source", "full_log": payload, "_evidence": {"index": "archive", "id": "large-source"}}
    (tmp_path / "live_case_evidence.json").write_text(json.dumps([record]), encoding="utf-8")
    captured = []
    monkeypatch.setattr(nodes, "assess_evidence", lambda rows: captured.extend(rows) or {"event_count": len(rows), "findings": []})
    monkeypatch.setattr(nodes, "deduplicate", lambda rows: rows)
    assessment = nodes._current_case_assessment({"output_dir": str(tmp_path)})
    assert assessment["event_count"] == 1 and captured[0]["full_log"] == payload
    assert case_qa.build_bundle(tmp_path)["raw_events"][0]["full_log"] == payload


def test_unrelated_file_access_proceeds_but_same_file_waits(tmp_path, monkeypatch):
    first, other = tmp_path / "first.json", tmp_path / "other.json"
    other.write_text('{"preserved":true}')
    entered, release, independent, same = Event(), Event(), Event(), Event()
    original = case_store.json.dump
    def delayed(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(*args, **kwargs)
    monkeypatch.setattr(case_store.json, "dump", delayed)
    def read_other():
        value = case_store._read_json(other)
        independent.set()
        return value
    def read_same():
        value = case_store._read_json(first)
        same.set()
        return value
    with ThreadPoolExecutor(3) as pool:
        writer = pool.submit(case_store._write_json_atomic, first, {"complete": True})
        assert entered.wait(2)
        reader = pool.submit(read_other)
        blocked = pool.submit(read_same)
        try:
            assert independent.wait(2), "Unrelated Case file was serialized behind a write"
            assert not same.wait(.05), "Same-file reader entered before atomic write finished"
        finally:
            release.set()
        writer.result()
        assert reader.result() == ({"preserved": True}, None)
        assert blocked.result() == ({"complete": True}, None)


def flow(number, port, seconds):
    return {"id": str(number), "timestamp": (datetime(2025, 4, 3, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat(),
            "agent": {"id": "varied-owner"}, "data": {"SourceIp": "172.28.3.4", "DestinationIp": "172.28.5.6", "DestinationPort": str(port)},
            "_evidence": {"index": "saved-fixture", "id": str(number)}}


def reference_scan(connections):
    flows = sorted(connections, key=lambda row: row["time"] or "")
    for offset, first in enumerate(flows):
        anchor = evidence.parse_timestamp(first["time"])
        window = [f for f in flows[offset:] if anchor and evidence.parse_timestamp(f["time"]) and
                  0 <= (evidence.parse_timestamp(f["time"]) - anchor).total_seconds() <= 300]
        ports = sorted({str(f["destination_port"]) for f in window if f["destination_port"]})
        if len(ports) >= 5:
            return ports, [f["evidence_ref"] for f in window]
    return None


def test_scan_optimization_keeps_first_window_and_all_evidence():
    rng = random.Random(1831)
    for scenario in range(12):
        records = [flow(i, 7100 + rng.randrange(4 if scenario % 3 == 0 else 9), rng.randrange(1500)) for i in range(45)]
        result = evidence.assess_evidence(records)
        expected = reference_scan(result["connections"])
        actual = [f for f in result["findings"] if f["kind"] == "port_scan_pattern"]
        assert bool(actual) == bool(expected)
        if expected:
            assert result["scan_patterns"][0]["ports"] == expected[0]
            assert actual[0]["evidence_refs"] == expected[1]


def test_single_port_traffic_does_not_reparse_timestamps_quadratically():
    records = [flow(i, 7042, i) for i in range(300)]
    with patch.object(evidence, "parse_timestamp", wraps=evidence.parse_timestamp) as parse:
        result = evidence.assess_evidence(records)
    assert len(result["connections"]) == 300 and result["scan_patterns"] == []
    assert parse.call_count < 10 * len(records)


def test_summary_cache_tracks_artifact_and_turn_changes_and_isolates_callers(tmp_path, monkeypatch):
    directory = tmp_path / "case"
    directory.mkdir()
    case_store._write_json_atomic(directory / "investigation.json", {"ioc": "original", "execution_status": "running"})
    original = case_store._build_summary
    calls = []
    def build(*args):
        calls.append(1)
        return original(*args)
    monkeypatch.setattr(case_store, "_build_summary", build)
    first = case_store._summary(directory, tmp_path)
    first["identity"]["thread_id"] = "caller-mutation"
    assert case_store._summary(directory, tmp_path)["identity"]["thread_id"] is None
    assert len(calls) == 1
    case_store._write_json_atomic(directory / "investigation.json", {"ioc": "updated", "execution_status": "completed"})
    assert case_store._summary(directory, tmp_path)["ioc"] == "updated"
    case_store._write_json_atomic(directory / "query_execution_new.json", {"query_id": "new", "results": []})
    assert case_store._summary(directory, tmp_path)["queryCount"] == 1
    (directory / "query_execution_new.json").unlink()
    assert case_store._summary(directory, tmp_path)["queryCount"] == 0
    turn = directory / "turns" / "next"
    turn.mkdir(parents=True)
    case_store._write_json_atomic(turn / "investigation.json", {"ioc": "next-turn", "created_at": "2025-01-02T00:00:00Z"})
    assert case_store._summary(directory, tmp_path)["turnCount"] == 2
    case_store._write_json_atomic(directory / "case.json", {"analyst": {"status": "closed", "notes": []}})
    assert case_store._summary(directory, tmp_path)["analystStatus"] == "closed"
    assert len(calls) == 6
