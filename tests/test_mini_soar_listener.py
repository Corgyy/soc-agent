import importlib.util
from pathlib import Path
import pytest
from unittest.mock import MagicMock

listener_path = Path(__file__).resolve().parents[1] / "scripts" / "wazuh_alert_listener.py"
spec = importlib.util.spec_from_file_location("wazuh_alert_listener", str(listener_path))
listener = importlib.util.module_from_spec(spec)
spec.loader.exec_module(listener)

group_alerts_into_cases = listener.group_alerts_into_cases
dispatch_investigation = listener.dispatch_investigation
ACTIVE_CASES = listener.ACTIVE_CASES


def test_group_alerts_into_cases():
    """Kiểm thử cơ chế gom nhóm Alert theo thực thể agent.id và cấu trúc Parent-Child."""
    client = MagicMock()
    client._query_indexer.return_value = []

    alerts = [
        {
            "id": "alert_01",
            "timestamp": "2026-11-08T13:00:00Z",
            "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
            "rule": {"level": 12, "description": "High Severity HTA Execution"},
            "data": {"srcip": "10.10.40.10"}
        },
        {
            "id": "alert_02",
            "timestamp": "2026-11-08T13:05:00Z",
            "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
            "rule": {"level": 7, "description": "Child PowerShell Execution"},
            "data": {"srcip": "10.10.40.10"}
        },
        {
            "id": "alert_03",
            "timestamp": "2026-11-08T13:02:00Z",
            "agent": {"id": "002", "name": "linux-srv", "ip": "10.10.20.11"},
            "rule": {"level": 10, "description": "SSH Brute Force"},
            "data": {"srcip": "10.10.50.25"}
        }
    ]

    cases = group_alerts_into_cases(alerts, client, max_cap=50)

    # Phải sinh ra đúng 2 Case độc lập cho 2 agent_id khác nhau
    assert len(cases) == 2
    case_005 = next(c for c in cases if c["agent_id"] == "005")
    case_002 = next(c for c in cases if c["agent_id"] == "002")

    assert case_005["target_host"] == "windows01"
    assert case_005["victim_ip"] == "10.10.40.10"
    assert case_005["trigger_alert"]["id"] == "alert_01"  # Level 12 phải làm trigger
    assert case_005["alert_count"] >= 1

    assert case_002["target_host"] == "linux-srv"
    assert case_002["trigger_alert"]["id"] == "alert_03"


def test_active_cases_race_condition_lock(tmp_path, monkeypatch):
    """Kiểm thử cơ chế Active Case Registry chặn đứng xung đột tạo 2 ca song song trên cùng 1 agent."""
    ACTIVE_CASES.clear()

    case_data = {
        "case_id": "CASE-TEST-001",
        "agent_id": "005",
        "target_host": "windows01",
        "victim_ip": "10.10.40.10",
        "trigger_alert": {"id": "a1"},
        "child_alerts": [{"id": "a1"}],
        "alert_count": 1
    }

    # Giả lập graph.invoke
    mock_graph = MagicMock()
    mock_graph.invoke.return_value = {"status": "REQUIRES_REVIEW", "final_report_path": "/tmp/rep.md"}
    monkeypatch.setattr(listener, "graph", mock_graph)

    # 1. Dispatch ca thứ nhất
    res1 = dispatch_investigation(case_data, output_base_dir=str(tmp_path))
    assert res1 is not None
    assert ACTIVE_CASES["005"]["status"] == "COMPLETED"

    # 2. Giả lập ca đang chạy (IN_PROGRESS)
    ACTIVE_CASES["005"]["status"] = "IN_PROGRESS"

    # 3. Dispatch ca thứ hai khi ca cũ chưa xong -> Bắt buộc bị từ chối (None)
    res2 = dispatch_investigation(case_data, output_base_dir=str(tmp_path))
    assert res2 is None  # Bị chặn bởi Active Case Lock
