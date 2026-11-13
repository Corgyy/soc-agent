import os
import sys
import inspect
import tempfile
from functools import wraps
import pytest

# Ensure repo root is on path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from orchestrator.analyst_debugger import AnalystDebugger, debugger
from orchestrator.code_tracer import audit_step, get_code_metadata, _LINE_CACHE


class TestAuditIntegrity:

    def setup_method(self):
        debugger.reset()
        _LINE_CACHE.clear()

    def test_code_tracer_extracts_real_function_and_docstring(self):
        """Kiểm tra @audit_step trích xuất đúng file, dòng code và docstring của hàm thật."""
        @audit_step("Phase 1: Test Phase", "Mục đích kiểm thử tracer")
        def sample_worker_func(x: int) -> int:
            """Hàm nhân đôi giá trị để kiểm thử docstring."""
            return x * 2

        res = sample_worker_func(5)
        assert res == 10

        facts = debugger.code_execution_facts
        assert len(facts) == 1
        fact = facts[0]
        assert fact["phase"] == "Phase 1: Test Phase"
        assert fact["func"] == "sample_worker_func"
        assert "Dòng " in fact["lines"]
        assert "Hàm nhân đôi giá trị" in fact["docstring"]
        assert fact["intent"] == "Mục đích kiểm thử tracer"

    def test_code_tracer_unwraps_stacked_decorators(self):
        """Kiểm tra @audit_step bóc tách đúng hàm gốc khi có decorator khác bọc ngoài (như @traceable)."""
        def dummy_outer_decorator(f):
            @wraps(f)
            def wrapper(*args, **kwargs):
                return f(*args, **kwargs)
            return wrapper

        @dummy_outer_decorator
        @audit_step("Phase 2: Stacked", "Kiểm tra unwrap decorator")
        def inner_target_func():
            """Docstring của hàm đích."""
            return "ok"

        assert inner_target_func() == "ok"
        facts = debugger.code_execution_facts
        assert len(facts) == 1
        assert facts[0]["func"] == "inner_target_func"
        assert "Docstring của hàm đích" in facts[0]["docstring"]

    def test_code_tracer_handles_missing_source_gracefully(self):
        """Kiểm tra @audit_step không ném lỗi (Zero-Crash) nếu mã nguồn không thể truy xuất."""
        # Tạo một hàm động qua exec
        scope = {}
        exec("def dynamic_func():\n    return 42", scope)
        dyn_func = scope["dynamic_func"]

        decorated = audit_step("Phase Dynamic", "Kiểm thử dynamic func")(dyn_func)
        result = decorated()
        assert result == 42

        facts = debugger.code_execution_facts
        assert len(facts) == 1
        assert facts[0]["func"] == "dynamic_func"
        assert "Dynamic" in facts[0]["lines"]

    def test_code_tracer_uses_cache(self, monkeypatch):
        """Kiểm tra @audit_step dùng cache, không đọc lại đĩa trong các lần gọi sau."""
        call_count = {"count": 0}
        orig_getsourcelines = inspect.getsourcelines

        def spy_getsourcelines(*args, **kwargs):
            call_count["count"] += 1
            return orig_getsourcelines(*args, **kwargs)

        monkeypatch.setattr(inspect, "getsourcelines", spy_getsourcelines)

        @audit_step("Phase Cached", "Test caching")
        def cached_test_func():
            return 1

        # Lần gọi 1
        cached_test_func()
        initial_calls = call_count["count"]

        # Lần gọi 2, 3, 4
        for _ in range(5):
            cached_test_func()

        # Số lần inspect.getsourcelines không được tăng thêm
        assert call_count["count"] == initial_calls

    def test_analyst_debugger_records_siem_query(self):
        """Kiểm tra AnalystDebugger ghi nhận truy vấn SIEM API chuẩn hóa."""
        entry = debugger.record_siem_query(
            endpoint="https://localhost:9200/wazuh-alerts-*/_search",
            method="POST",
            query_filter="data.srcip: 192.168.1.50 AND rule.id: 100100",
            doc_count=12,
            duration_ms=45.2,
            actor="WazuhLiveClient"
        )
        assert entry["doc_count"] == 12
        assert len(debugger.siem_query_log) == 1

        # Phải xuất hiện trong timeline
        timeline_events = [e for e in debugger.timeline_events if e["event_type"] == "SIEM_QUERY"]
        assert len(timeline_events) == 1
        assert "12 bản ghi" in timeline_events[0]["result_summary"]

    def test_deterministic_architecture_audit_export(self):
        """Kiểm tra xuất báo cáo kiến trúc Markdown tất định 100% không phụ thuộc LLM."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            debugger.record_code_execution_fact(
                phase="Giai đoạn 1: Sàng lọc Triage",
                file_path="orchestrator/nodes.py",
                func_name="triage_node",
                line_range="Dòng 145 - 210",
                intent="Sàng lọc các cảnh báo liên quan đến IOC",
                docstring="Thực hiện sàng lọc cảnh báo và xác định IP nạn nhân."
            )
            debugger.record_siem_query(
                endpoint="https://localhost:9200/_search",
                method="GET",
                query_filter="rule.id: 100101",
                doc_count=3,
                duration_ms=25.0
            )

            report_path = debugger.export_architecture_audit_report(output_dir=tmp_dir, ioc="10.0.0.5")
            assert os.path.exists(report_path)

            with open(report_path, "r", encoding="utf-8") as f:
                content = f.read()

            assert "BÁO CÁO KIỂM TOÁN KIẾN TRÚC MÃ NGUỒN" in content
            assert "Giai đoạn 1: Sàng lọc Triage" in content
            assert "triage_node" in content
            assert "Dòng 145 - 210" in content
            assert "orchestrator/nodes.py" in content
            assert "https://localhost:9200/_search" in content

    def test_triage_node_audit_skips_sysmon_when_alerts_present(self, monkeypatch):
        """Kiểm tra triage_node chỉ ghi nhận alert_file và SKIP sysmon_file khi có cảnh báo IDS."""
        from orchestrator.nodes import triage_node
        
        # Mock run_alert_triage để trả về kết quả từ Alerts
        mock_result = {
            "source_data": "Alerts",
            "source_used": "Alerts",
            "matched_records_count": 15,
            "inferred_entities": {"attacker_ip": "1.2.3.4", "victim_ip": "10.0.0.1"},
            "timeline": {"first_seen": "2026-10-26 12:00:00", "recommended_window_minutes": 10},
            "top_signatures": []
        }
        monkeypatch.setattr("orchestrator.nodes.run_alert_triage", lambda **kwargs: mock_result)

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "ioc": "1.2.3.4",
                "alert_file": os.path.join(tmp_dir, "alerts.json"),
                "sysmon_file": os.path.join(tmp_dir, "sysmon.json"),
                "output_dir": tmp_dir,
                "dataset_mode": "standard"
            }
            # Tạo file giả lập
            with open(state["alert_file"], "w") as f:
                f.write("{}")
            with open(state["sysmon_file"], "w") as f:
                f.write("{}")

            triage_node(state)

            files_read = [f["file_path"] for f in debugger.file_access_log if f["operation"] == "READ"]
            clean_alert = state["alert_file"].replace("\\", "/")
            clean_sysmon = state["sysmon_file"].replace("\\", "/")

            assert clean_alert in files_read
            assert clean_sysmon not in files_read  # KHÔNG được xuất hiện trong log đọc

            skipped_events = [e for e in debugger.timeline_events if e["event_type"] == "FILE_SKIPPED"]
            assert len(skipped_events) == 1
            assert "sysmon.json" in skipped_events[0]["action"]

    def test_triage_node_audit_logs_sysmon_on_fallback(self, monkeypatch):
        """Kiểm tra triage_node ghi nhận đọc cả sysmon_file khi xảy ra fallback thực tế."""
        from orchestrator.nodes import triage_node

        mock_result = {
            "source_data": "Sysmon",
            "source_used": "Sysmon",
            "matched_records_count": 3,
            "inferred_entities": {"attacker_ip": "1.2.3.4", "victim_ip": "10.0.0.1"},
            "timeline": {"first_seen": "2026-10-26 12:00:00", "recommended_window_minutes": 10},
            "top_signatures": []
        }
        monkeypatch.setattr("orchestrator.nodes.run_alert_triage", lambda **kwargs: mock_result)

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "ioc": "1.2.3.4",
                "alert_file": os.path.join(tmp_dir, "alerts.json"),
                "sysmon_file": os.path.join(tmp_dir, "sysmon.json"),
                "output_dir": tmp_dir,
                "dataset_mode": "standard"
            }
            with open(state["alert_file"], "w") as f:
                f.write("{}")
            with open(state["sysmon_file"], "w") as f:
                f.write("{}")

            triage_node(state)

            files_read = [f["file_path"] for f in debugger.file_access_log if f["operation"] == "READ"]
            clean_alert = state["alert_file"].replace("\\", "/")
            clean_sysmon = state["sysmon_file"].replace("\\", "/")

            assert clean_alert in files_read
            assert clean_sysmon in files_read  # Bắt buộc phải có trong log đọc khi Fallback

    def test_report_node_exports_architecture_audit(self, monkeypatch):
        """Kiểm tra report_node tự động sinh EXECUTION_ARCHITECTURE_AUDIT.md và trả về đường dẫn trong state."""
        from orchestrator.nodes import report_node

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "ioc": "40.80.148.42",
                "attacker_ip": "40.80.148.42",
                "victim_ip": "10.0.0.5",
                "output_dir": tmp_dir,
                "mode": "botsv1_offline"
            }
            # Mock generate_ai_analysis để chạy offline nhanh
            monkeypatch.setattr("orchestrator.nodes.generate_ai_analysis", lambda **kwargs: None)

            res = report_node(state)
            assert "architecture_audit_path" in res
            arch_path = res["architecture_audit_path"]
            assert arch_path is not None
            assert os.path.exists(arch_path)
            assert "EXECUTION_ARCHITECTURE_AUDIT.md" in arch_path

    def test_wazuh_check_connection_recorded_by_audit_step(self, monkeypatch):
        """Kiểm tra check_connection của WazuhLiveClient được @audit_step ghi nhận."""
        from orchestrator.wazuh_api_client import WazuhLiveClient

        client = WazuhLiveClient(cfg={"timeout": 1})
        # Mock requests.get and requests.post
        class MockResp:
            status_code = 200
            def json(self):
                return {"cluster_name": "test-wazuh", "data": {"token": "fake-jwt"}}

        import requests
        monkeypatch.setattr(requests, "get", lambda *args, **kwargs: MockResp())
        monkeypatch.setattr(requests, "post", lambda *args, **kwargs: MockResp())

        client.check_connection()

        facts = [f for f in debugger.code_execution_facts if f["func"] == "check_connection"]
        assert len(facts) == 1
        assert "Phase 1: Khởi tạo & Kiểm tra Kết nối" in facts[0]["phase"]
