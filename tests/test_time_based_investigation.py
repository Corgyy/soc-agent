import os
import sys
import tempfile
import json
from datetime import datetime, timezone, timedelta
import pytest

# Ensure repo root is in sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from orchestrator.wazuh_api_client import WazuhLiveClient
from orchestrator.analyst_debugger import debugger


class TestTimeBasedInvestigation:

    def setup_method(self):
        debugger.reset()

    # =========================================================================
    # 1. TEST BÀI TOÁN 1: ĐIỀU TRA QUÁ KHỨ (HISTORICAL ANCHORING)
    # =========================================================================
    def test_search_alerts_by_ioc_with_target_timestamp(self, monkeypatch):
        """
        Kiểm tra tìm kiếm sự cố quá khứ theo target_timestamp:
        Hệ thống PHẢI neo anchor vào target_timestamp thay vì datetime.now().
        """
        client = WazuhLiveClient(cfg={"timeout": 1})
        target_ioc = "40.80.148.42"
        past_target_time = "2026-10-15T14:30:00Z"

        captured_queries = []

        def fake_query_indexer(dsl_query, index_pattern=None):
            captured_queries.append(dsl_query)
            # Trả về 1 alert khớp thời gian quá khứ
            return [{
                "id": "past-alert-1",
                "timestamp": "2026-10-15T14:28:00Z",
                "data": {"srcip": target_ioc},
                "rule": {"description": "Historical Exploit Attempt"}
            }]

        monkeypatch.setattr(client, "_query_indexer", fake_query_indexer)

        hits = client.search_alerts_by_ioc(target_ioc, target_timestamp=past_target_time)

        assert len(hits) == 1
        assert hits[0]["id"] == "past-alert-1"

        # Kiểm tra query gửi đến Indexer phải có khoảng thời gian quanh 15/10/2026
        assert len(captured_queries) > 0
        filters = captured_queries[0]["query"]["bool"]["filter"]
        time_filter = [f for f in filters if "range" in f and "timestamp" in f["range"]][0]
        range_val = time_filter["range"]["timestamp"]
        
        assert "2026-10-15" in range_val["gte"]
        assert "2026-10-15" in range_val["lte"]

    # =========================================================================
    # 2. TEST BÀI TOÁN 2: TÌM KIẾM THEO TIME-WINDOW (ZERO-IOC HUNTING)
    # =========================================================================
    def test_search_alerts_by_time_window_zero_ioc(self, monkeypatch):
        """
        Kiểm tra hàm search_alerts_by_time_window:
        Cho phép tìm kiếm chỉ dựa vào start_time, end_time và ngưỡng level,
        không cần truyền IOC.
        """
        client = WazuhLiveClient(cfg={"timeout": 1, "severity_threshold": 7})
        start_time = "2026-10-15T14:00:00Z"
        end_time = "2026-10-15T15:00:00Z"

        captured_queries = []

        def fake_query_indexer(dsl_query, index_pattern=None):
            captured_queries.append(dsl_query)
            return [
                {"id": "alert-1", "rule": {"level": 12}, "data": {"srcip": "185.220.101.5"}, "timestamp": "2026-10-15T14:15:00Z"},
                {"id": "alert-2", "rule": {"level": 8}, "data": {"srcip": "185.220.101.5"}, "timestamp": "2026-10-15T14:10:00Z"}
            ]

        monkeypatch.setattr(client, "_query_indexer", fake_query_indexer)

        results = client.search_alerts_by_time_window(start_time, end_time, min_level=8)

        assert len(results) == 2
        assert len(captured_queries) == 1
        query_filter = captured_queries[0]["query"]["bool"]["filter"]
        
        # Kiểm tra điều kiện lọc
        level_filter = [f for f in query_filter if "range" in f and "rule.level" in f["range"]][0]
        assert level_filter["range"]["rule.level"]["gte"] == 8

    # =========================================================================
    # 3. TEST BÀI TOÁN 2: TRIAGE NODE TỰ ĐỘNG PHÁT HIỆN IOC TRONG TIME-FIRST
    # =========================================================================
    def test_triage_node_time_first_hunting_auto_resolves_ioc(self, monkeypatch):
        """
        Kiểm tra triage_node khi người dùng KHÔNG NHẬP IOC (ioc=None hoặc ""),
        chỉ nhập target_timestamp: Node phải tự động dò quét OpenSearch,
        trích xuất IP tấn công nguy hiểm nhất làm IOC và chạy tiếp đồ thị bình thường.
        """
        from orchestrator.nodes import triage_node
        from orchestrator.wazuh_api_client import WazuhLiveClient

        past_ts = "2026-10-15T14:30:00Z"
        mock_hunting_hits = [
            {
                "id": "hunt-alert-root",
                "timestamp": "2026-10-15T14:29:00Z",
                "agent": {"id": "005", "name": "db-server"},
                "data": {"srcip": "198.51.100.77", "dstip": "10.0.0.5"},
                "rule": {"id": 100100, "level": 12, "description": "Mshta execution"}
            }
        ]

        monkeypatch.setattr(WazuhLiveClient, "search_alerts_by_time_window", lambda self, *args, **kwargs: mock_hunting_hits)

        with tempfile.TemporaryDirectory() as tmp_dir:
            # State KHÔNG có IOC
            state = {
                "ioc": None,
                "target_timestamp": past_ts,
                "time_window_minutes": 20,
                "mode": "wazuh_live",
                "output_dir": tmp_dir
            }

            res = triage_node(state)

            # Node phải tự động nhận diện được attacker_ip và ioc từ cảnh báo tìm thấy
            assert res is not None
            assert res.get("attacker_ip") == "198.51.100.77" or res.get("ioc") == "198.51.100.77"
            assert res.get("matched_records_count") == 1

    # =========================================================================
    # 4. TEST BÀI TOÁN 3: ĐỌC NGƯỠNG ĐỘNG (KHÔNG CỐ ĐỊNH LEVEL 10)
    # =========================================================================
    def test_dynamic_severity_threshold_reads_config_and_env(self, monkeypatch):
        """
        Kiểm tra cơ chế đọc ngưỡng động:
        Không được hardcode số 10. Mặc định đọc từ config.json hoặc biến môi trường WAZUH_MIN_ALERT_LEVEL.
        """
        import importlib.util
        listener_path = os.path.join(REPO_ROOT, "scripts", "wazuh_alert_listener.py")
        spec = importlib.util.spec_from_file_location("wazuh_alert_listener", listener_path)
        listener = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(listener)

        # Mặc định đọc từ config.json (severity_threshold = 7)
        default_lvl = listener.get_default_min_level()
        assert default_lvl == 7  # Khớp với config.json, KHÔNG PHẢI hardcode 10!

        # Ưu tiên biến môi trường WAZUH_MIN_ALERT_LEVEL nếu có
        monkeypatch.setenv("WAZUH_MIN_ALERT_LEVEL", "5")
        assert listener.get_default_min_level() == 5
