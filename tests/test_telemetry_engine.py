import os
import json
import tempfile
from datetime import datetime, timezone, timedelta
import pytest

from orchestrator.telemetry_engine import (
    TelemetryEngine,
    load_telemetry,
    query_events,
    extract_generic_entities,
    parse_event_time
)

def test_parse_event_time():
    """Kiểm tra chuẩn hóa các định dạng mốc thời gian ISO và Splunk."""
    t1 = parse_event_time("2026-10-27T11:43:05.828241+00:00")
    assert t1 is not None
    assert t1.year == 2026
    assert t1.tzinfo == timezone.utc

    t2 = parse_event_time("2016-08-25T00:38:47.283+0700")
    assert t2 is not None
    assert t2.tzinfo == timezone.utc

def test_extract_generic_entities_wazuh_pfsense():
    """Kiểm tra bóc tách thực thể phổ quát trên log Wazuh pfSense."""
    record = {
        "timestamp": "2026-10-27T11:43:05Z",
        "rule": {"id": "87701", "level": 5, "description": "pfSense firewall drop event."},
        "data": {
            "action": "block",
            "srcip": "10.170.12.50",
            "dstip": "175.16.199.1",
            "srcport": 49652,
            "dstport": 853,
            "protocol": "tcp"
        }
    }
    entities = extract_generic_entities(record)
    assert entities["src_ip"] == "10.170.12.50"
    assert entities["dst_ip"] == "175.16.199.1"
    assert entities["action"] == "block"
    assert entities["rule_level"] == 5
    assert entities["protocol"] == "tcp"

def test_extract_generic_entities_linux_auth():
    """Kiểm tra bóc tách thực thể phổ quát trên log Wazuh Linux SSH."""
    record = {
        "timestamp": "2026-10-27T11:43:05Z",
        "rule": {"id": "5710", "level": 5, "description": "sshd: Failed password"},
        "data": {
            "srcip": "173.234.31.186",
            "srcuser": "admin",
            "srcport": 38926
        }
    }
    entities = extract_generic_entities(record)
    assert entities["src_ip"] == "173.234.31.186"
    assert entities["user"] == "admin"
    assert entities["rule_level"] == 5

def test_extract_generic_entities_mordor_sysmon():
    """Kiểm tra bóc tách thực thể phổ quát trên log Wazuh Windows Mordor Sysmon."""
    record = {
        "timestamp": "2023-07-19T09:03:40Z",
        "rule": {"id": "08001", "level": 6},
        "data": {
            "win": {
                "system": {"eventID": 1},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c whoami",
                    "User": "DOMAIN\\victim",
                    "Hashes": "MD5=2A5F8E9C7D4B3A1F0E8C7D6B5A4F3E2D"
                }
            }
        }
    }
    entities = extract_generic_entities(record)
    assert entities["command"] == "cmd.exe /c whoami"
    assert entities["process_image"] == "C:\\Windows\\System32\\cmd.exe"
    assert entities["user"] == "DOMAIN\\victim"
    assert entities["event_id"] == "1"
    assert entities["hashes"]["MD5"] == "2A5F8E9C7D4B3A1F0E8C7D6B5A4F3E2D"

def test_load_and_query_standard_json_array():
    """Kiểm tra nạp mảng Standard JSON Array và truy vấn theo IOC/Time."""
    with tempfile.TemporaryDirectory() as tmpdir:
        sample_file = os.path.join(tmpdir, "sample_array.json")
        sample_data = [
            {
                "timestamp": "2026-10-27T10:00:00Z",
                "data": {"srcip": "40.80.148.42", "dstip": "192.168.1.1", "action": "block"}
            },
            {
                "timestamp": "2026-10-27T10:05:00Z",
                "data": {"srcip": "1.2.3.4", "dstip": "192.168.1.1", "action": "pass"}
            },
            {
                "timestamp": "2026-10-27T10:50:00Z",
                "data": {"srcip": "40.80.148.42", "dstip": "192.168.1.1", "action": "block"}
            }
        ]
        with open(sample_file, "w", encoding="utf-8") as f:
            json.dump(sample_data, f, indent=2)

        records = list(load_telemetry(sample_file))
        assert len(records) == 3

        # Query theo IOC
        matches_ioc = query_events(records, ioc="40.80.148.42")
        assert len(matches_ioc) == 2

        # Query theo IOC kèm Time Window
        target_t = datetime(2026, 10, 27, 10, 0, 0, tzinfo=timezone.utc)
        time_win = (target_t - timedelta(minutes=10), target_t + timedelta(minutes=10))
        matches_win = query_events(records, ioc="40.80.148.42", time_window=time_win)
        assert len(matches_win) == 1
        assert matches_win[0]["data"]["srcip"] == "40.80.148.42"

def test_load_and_query_ndjson():
    """Kiểm tra nạp định dạng NDJSON (từng dòng một) với backward compatibility."""
    with tempfile.TemporaryDirectory() as tmpdir:
        sample_file = os.path.join(tmpdir, "sample.ndjson")
        with open(sample_file, "w", encoding="utf-8") as f:
            f.write(json.dumps({"src_ip": "40.80.148.42", "dest_ip": "10.0.0.1", "timestamp": "2026-10-27T12:00:00Z"}) + "\n")
            f.write(json.dumps({"src_ip": "8.8.8.8", "dest_ip": "10.0.0.1", "timestamp": "2026-10-27T12:05:00Z"}) + "\n")

        records = list(load_telemetry(sample_file))
        assert len(records) == 2
        matches = query_events(records, ioc="40.80.148.42")
        assert len(matches) == 1
        assert matches[0]["src_ip"] == "40.80.148.42"
