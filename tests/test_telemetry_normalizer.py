import os
import json
import tempfile
import pytest

# TDD: Kiểm thử các hàm chuẩn hóa của Project Skill telemetry-normalizer
from skills.telemetry_normalizer.normalize_telemetry import (
    normalize_pfsense_line,
    normalize_linux_auth_line,
    normalize_zeek_line,
    normalize_suricata_event,
    normalize_mordor_event,
    save_as_standard_json
)

def test_normalize_pfsense_drop_event():
    """Kiểm tra bóc tách log pfSense filterlog khớp với Wazuh Rule ID 87701 (drop/block)."""
    raw_log = (
        "<134>1 2021-07-03T19:10:14.578288-05:00 pfSense.example.com filterlog 72237 - - "
        "146,,,1535324496,igb1.12,match,block,in,4,0x0,,64,43408,0,DF,6,tcp,52,"
        "40.80.148.42,192.168.250.70,56840,443,0,S,3960455768,,64240,,mss;nop;nop;sackOK;nop;wscale"
    )
    doc = normalize_pfsense_line(raw_log)
    
    assert doc is not None
    assert doc["rule"]["id"] == "87701"
    assert doc["rule"]["level"] == 5
    assert doc["rule"]["description"] == "pfSense firewall drop event."
    assert doc["data"]["srcip"] == "40.80.148.42"
    assert doc["data"]["dstip"] == "192.168.250.70"
    assert doc["data"]["srcport"] == 56840
    assert doc["data"]["dstport"] == 443
    assert doc["data"]["protocol"] == "tcp"
    assert doc["data"]["action"] == "block"

def test_normalize_pfsense_pass_event():
    """Kiểm tra bóc tách log pfSense pass event."""
    raw_log = (
        "Jul 3 19:10:14 pfSense filterlog: 115,,,1534283903,igb1.27,match,pass,in,4,0x0,,64,51896,0,DF,17,udp,69,"
        "10.170.27.9,192.168.1.1,26641,53,49"
    )
    doc = normalize_pfsense_line(raw_log)
    
    assert doc is not None
    assert doc["data"]["action"] == "pass"
    assert doc["data"]["srcip"] == "10.170.27.9"
    assert doc["data"]["dstip"] == "192.168.1.1"
    assert doc["data"]["dstport"] == 53
    assert doc["data"]["protocol"] == "udp"

def test_normalize_linux_auth_failed():
    """Kiểm tra bóc tách log Linux SSH brute-force khớp Wazuh Rule ID 5710."""
    raw_log = "Dec 10 09:32:20 lab-server sshd[12345]: Failed password for invalid user admin from 40.80.148.42 port 51234 ssh2"
    doc = normalize_linux_auth_line(raw_log)
    
    assert doc is not None
    assert doc["rule"]["id"] == "5710"
    assert doc["data"]["srcip"] == "40.80.148.42"
    assert doc["data"]["srcuser"] == "admin"
    assert doc["data"]["srcport"] == 51234

def test_normalize_zeek_line():
    """Kiểm tra bóc tách log Zeek TSV sang cấu trúc Wazuh Network Document."""
    headers = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state"]
    line = "1470843408.123\tC12345\t40.80.148.42\t49152\t192.168.250.70\t80\ttcp\thttp\t0.05\t1024\t4096\tSF"
    doc = normalize_zeek_line(line, headers, log_type="conn")
    
    assert doc is not None
    assert doc["data"]["srcip"] == "40.80.148.42"
    assert doc["data"]["dstip"] == "192.168.250.70"
    assert doc["data"]["srcport"] == 49152
    assert doc["data"]["dstport"] == 80
    assert doc["data"]["protocol"] == "tcp"
    assert doc["data"]["service"] == "http"

def test_save_as_standard_json():
    """Kiểm tra lưu trữ chuẩn Standard JSON (Mảng JSON hợp lệ, KHÔNG PHẢI NDJSON)."""
    sample_records = [
        {"timestamp": "2026-10-27T10:00:00Z", "rule": {"id": "87701"}, "data": {"srcip": "1.1.1.1"}},
        {"timestamp": "2026-10-27T10:00:01Z", "rule": {"id": "87702"}, "data": {"srcip": "2.2.2.2"}}
    ]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        temp_path = tf.name

    try:
        save_as_standard_json(sample_records, temp_path)
        
        # Bắt buộc phải đọc được bằng json.load() bình thường
        with open(temp_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            
        assert isinstance(data, list), "Định dạng bắt buộc phải là mảng JSON chuẩn (JSON Array)"
        assert len(data) == 2
        assert data[0]["data"]["srcip"] == "1.1.1.1"
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

def test_normalize_suricata_wrapped_event():
    """Kiểm tra unwrap sự kiện Suricata EVE bị bọc trong đối tượng Splunk result."""
    wrapped_event = {
        "preview": False,
        "result": {
            "_raw": '{"timestamp":"2016-08-24T11:38:47.283810-0600","src_ip":"192.168.250.20","src_port":53,"dest_ip":"192.168.250.100","dest_port":55517,"proto":"UDP","alert":{"signature":"SURICATA DNS malformed request data","signature_id":2240002,"severity":3}}',
            "src_ip": "192.168.250.20",
            "dest_ip": "192.168.250.100",
            "src_port": "53",
            "dest_port": "55517",
            "proto": "UDP",
            "alert.signature": "SURICATA DNS malformed request data",
            "alert.signature_id": "2240002"
        }
    }
    doc = normalize_suricata_event(wrapped_event)
    assert doc is not None
    assert doc["data"]["srcip"] == "192.168.250.20"
    assert doc["data"]["dstip"] == "192.168.250.100"
    assert doc["data"]["srcport"] == "53"
    assert doc["data"]["dstport"] == "55517"
    assert doc["data"]["protocol"] == "udp"
    assert doc["rule"]["id"] == "2240002"
    assert doc["rule"]["description"] == "SURICATA DNS malformed request data"
