import os
import json
import tempfile
import pytest
from orchestrator.graph import graph
from orchestrator.state import CaseState

def test_pipeline_e2e_wazuh_offline_lab_isolated():
    """
    Kiểm thử tích hợp đầu-cuối (E2E) trên luồng Wazuh Offline với cờ lab_isolated.
    Sử dụng tempfile.TemporaryDirectory để đảm bảo môi trường sandbox an toàn tuyệt đối.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        # Tạo mock dữ liệu nhỏ chuẩn Wazuh Standard JSON
        mock_alert = [
            {
                "timestamp": "2026-10-27T10:00:00Z",
                "rule": {"id": "2024001", "level": 10, "description": "ET WEB_SERVER Possible SQL Injection"},
                "data": {
                    "srcip": "40.80.148.42",
                    "dstip": "192.168.250.70",
                    "dstport": 80,
                    "protocol": "tcp"
                }
            }
        ]
        mock_sysmon = [
            {
                "timestamp": "2026-10-27T10:01:00Z",
                "rule": {"id": "1", "level": 8, "description": "Process Creation"},
                "data": {
                    "win": {
                        "system": {"eventID": 1},
                        "eventdata": {
                            "image": "C:\\Windows\\System32\\cmd.exe",
                            "commandLine": "cmd.exe /c powershell.exe -enc SQBFAFgA"
                        }
                    }
                }
            }
        ]
        mock_network = [
            {
                "timestamp": "2026-10-27T10:02:00Z",
                "rule": {"id": "87701", "level": 5, "description": "pfSense block"},
                "data": {
                    "action": "block",
                    "srcip": "40.80.148.42",
                    "dstip": "192.168.250.70",
                    "dstport": 443,
                    "protocol": "tcp"
                }
            }
        ]

        alert_file = os.path.join(tmpdir, "alerts.json")
        sysmon_file = os.path.join(tmpdir, "sysmon.json")
        net_file = os.path.join(tmpdir, "network.json")

        with open(alert_file, "w", encoding="utf-8") as f: json.dump(mock_alert, f)
        with open(sysmon_file, "w", encoding="utf-8") as f: json.dump(mock_sysmon, f)
        with open(net_file, "w", encoding="utf-8") as f: json.dump(mock_network, f)

        initial_state: CaseState = {
            "ioc": "40.80.148.42",
            "mode": "botsv1_offline",
            "dataset_mode": "lab_isolated",
            "alert_file": alert_file,
            "sysmon_file": sysmon_file,
            "network_file": net_file,
            "output_dir": tmpdir,
            "attacker_ip": None,
            "victim_ip": None,
            "target_timestamp": None,
            "time_window_minutes": 10,
            "triage_context": None,
            "initial_recon": None,
            "host_evidence": None,
            "network_evidence": None,
            "correlation_results": None,
            "pivot_manifest": None,
            "pivot_summary": None,
            "attack_timeline": None,
            "final_report_path": None,
            "final_report_md": None,
            "verification_chain": [],
            "status": "INITIALIZED",
            "errors": []
        }

        final_state = graph.invoke(initial_state)

        # 1. Trạng thái hoàn thành
        assert final_state["status"] == "COMPLETED"
        assert final_state["attacker_ip"] == "40.80.148.42"
        assert final_state["victim_ip"] == "192.168.250.70"

        # 2. File báo cáo IR tồn tại và có nội dung
        assert final_state["final_report_path"] is not None
        assert os.path.exists(final_state["final_report_path"])
        assert os.path.exists(final_state["final_report_html_path"])
        assert "BOTSv1 Offline" in open(final_state["final_report_html_path"], encoding="utf-8").read()
        with open(final_state["final_report_path"], "r", encoding="utf-8") as f:
            content = f.read()
            assert "# BÁO CÁO ĐIỀU TRA SỰ CỐ AN NINH MẠNG" in content
            assert "40.80.148.42" in content

        # 3. Chuỗi kiểm chứng (Verification Chain) ghi nhận đủ các pha
        phases = [v.get("phase") for v in final_state["verification_chain"]]
        assert any("Phase 0" in p for p in phases)
        assert any("Phase 2" in p for p in phases)
        assert any("Phase 3" in p for p in phases)
        assert any("Phase 5" in p for p in phases)
