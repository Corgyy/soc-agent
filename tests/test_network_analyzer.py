import os
import json
import tempfile
import importlib.util
import pytest

script_path = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "skills", "network-analyzer", "analyze_network.py"))
spec = importlib.util.spec_from_file_location("analyze_network", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

analyze_network = mod.analyze_network
calculate_entropy = mod.calculate_entropy
calculate_symbol_density = mod.calculate_symbol_density
get_iqr_threshold = mod.get_iqr_threshold


def test_missing_port_does_not_generate_fake_rare_port_ioc(tmp_path):
    path = tmp_path / "application.json"
    path.write_text(json.dumps([{
        "timestamp": "2026-11-02T10:00:00Z", "data": {"srcip": "198.51.100.77", "url": "/"}
    }]), encoding="utf-8")
    result = analyze_network("198.51.100.77", "None", str(path))
    assert not any("None:None" in finding.get("value", "")
                   for finding in result.get("critical_findings", []) + result.get("contextual_findings", []))

def test_math_helper_functions():
    """Kiểm tra toàn vẹn các hàm toán học: Shannon Entropy, Symbol Density, IQR Threshold."""
    # Entropy chuỗi đơn giản vs ngẫu nhiên
    low_ent = calculate_entropy("aaaaaaa")
    assert low_ent == 0.0
    high_ent = calculate_entropy("q7x!9$zL@1")
    assert high_ent > 3.0

    # Symbol density
    density = calculate_symbol_density("/test?param=1&evil=<script>")
    assert density > 0.1

    # IQR Outlier threshold
    normal_data = [10, 12, 11, 14, 13, 15, 12]
    threshold = get_iqr_threshold(normal_data)
    assert threshold > 15

def test_analyze_network_wazuh_pfsense_standard_json():
    """Kiểm tra analyze_network trên file JSON mảng pfSense với Zero-Hardcode action."""
    sample_flows = [
        {
            "timestamp": "2026-10-27T10:00:00Z",
            "agent": {"name": "pfsense-firewall"},
            "rule": {"id": "87701", "level": 5},
            "data": {
                "action": "block",
                "srcip": "10.170.12.50",
                "dstip": "175.16.199.1",
                "srcport": 49652,
                "dstport": 853,
                "protocol": "tcp"
            }
        },
        {
            "timestamp": "2026-10-27T10:01:00Z",
            "agent": {"name": "pfsense-firewall"},
            "rule": {"id": "87701", "level": 5},
            "data": {
                "action": "block",
                "srcip": "10.170.12.50",
                "dstip": "175.16.199.2",
                "srcport": 49653,
                "dstport": 443,
                "protocol": "tcp"
            }
        }
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        input_file = os.path.join(tmpdir, "pfsense_test.json")
        with open(input_file, "w", encoding="utf-8") as f:
            json.dump(sample_flows, f, indent=2)

        res = analyze_network(
            src_ip="10.170.12.50",
            target_timestamp_str="2026-10-27T10:00:00Z",
            input_file=input_file,
            window_minutes=10
        )

        assert "error" not in res
        assert res["feature_vector"]["flow_count"] == 2
        assert "175.16.199.1" in res["distinct_dest_ips"]
        assert res["feature_vector"].get("firewall_blocks_count", 0) == 2

def test_analyze_network_zeek_flows_standard_json():
    """Kiểm tra analyze_network trên log Zeek chuẩn hóa Wazuh."""
    sample_flows = [
        {
            "timestamp": "2026-10-27T10:00:00Z",
            "agent": {"name": "zeek-sensor"},
            "rule": {"id": "87600", "level": 3},
            "data": {
                "srcip": "40.80.148.42",
                "dstip": "192.168.250.70",
                "srcport": 49152,
                "dstport": 80,
                "protocol": "tcp",
                "service": "http",
                "uri": "/portal/admin_login.php?cmd=powershell%20-enc...",
                "bytes_out": 2048
            }
        }
    ]
    with tempfile.TemporaryDirectory() as tmpdir:
        input_file = os.path.join(tmpdir, "zeek_test.json")
        with open(input_file, "w", encoding="utf-8") as f:
            json.dump(sample_flows, f, indent=2)

        res = analyze_network(
            src_ip="40.80.148.42",
            target_timestamp_str="2026-10-27T10:00:00Z",
            input_file=input_file,
            window_minutes=10
        )

        assert "error" not in res
        assert res["feature_vector"]["flow_count"] == 1
        assert "192.168.250.70" in res["distinct_dest_ips"]
