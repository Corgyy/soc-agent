import os
import sys
import tempfile
import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from orchestrator.wazuh_api_client import WazuhLiveClient, load_wazuh_config
from orchestrator.analyst_debugger import debugger
from orchestrator.nodes import triage_node
from orchestrator.graph import route_after_triage
import scripts.wazuh_alert_listener as listener


class TestTieredThresholding:

    def setup_method(self):
        debugger.reset()

    # =========================================================================
    # 1. TEST CASE 1: CHẶN CẢNH BÁO MỨC THẤP (TIER 1 TRIGGER THRESHOLD)
    # =========================================================================
    def test_low_severity_alerts_classified_informational_fast_path(self, monkeypatch):
        """
        Giả lập Wazuh trả về các cảnh báo chỉ có mức cao nhất là Level 6 (< trigger_min_level 10):
        Hệ thống PHẢI đánh dấu INFORMATIONAL_ONLY, đặt investigation_tier='fast_path',
        và route_after_triage điều hướng sang fast_path (0 LLM Token).
        """
        low_sev_hits = [
            {
                "id": "alert-info-1",
                "timestamp": "2026-11-13T10:00:00Z",
                "agent": {"id": "001", "name": "workstation-1"},
                "data": {"srcip": "10.0.0.99", "dstip": "10.0.0.5"},
                "rule": {"id": 100050, "level": 6, "description": "User login success"}
            },
            {
                "id": "alert-info-2",
                "timestamp": "2026-11-13T10:01:00Z",
                "agent": {"id": "001", "name": "workstation-1"},
                "data": {"srcip": "10.0.0.99", "dstip": "10.0.0.5"},
                "rule": {"id": 100051, "level": 4, "description": "Port scan sweep pass"}
            }
        ]

        monkeypatch.setattr(WazuhLiveClient, "search_alerts_by_ioc", lambda self, ioc, **kwargs: low_sev_hits)

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "ioc": "10.0.0.99",
                "mode": "wazuh_live",
                "trigger_min_level": 10,
                "correlation_min_level": 5,
                "output_dir": tmp_dir
            }

            res = triage_node(state)

            assert res is not None
            assert res.get("triage_context", {}).get("status") == "INFORMATIONAL_ONLY"
            assert res.get("investigation_tier") == "fast_path"

            # Kiểm tra route_after_triage rẽ sang fast_path
            next_step = route_after_triage({**state, **res})
            assert next_step == "fast_path"

    # =========================================================================
    # 2. TEST CASE 2: KÉO TRỌN VẸN CHỨNG CỨ DO THÁM LEVEL 7 Ở TIER 2
    # =========================================================================
    def test_tier2_correlation_pulls_recon_alerts_level_7(self, monkeypatch):
        """
        Giả lập 1 cảnh báo Root Trigger mức Level 12 (HTA) và các cảnh báo liên đới
        mức Level 7 (SSH Brute Force, Whoami Recon).
        group_alerts_into_cases ở Tier 2 PHẢI giữ trọn vẹn các cảnh báo Level 7.
        """
        client = WazuhLiveClient(cfg={"trigger_min_level": 10, "correlation_min_level": 5})

        root_alert = {
            "id": "root-hta",
            "timestamp": "2026-11-13T12:00:00Z",
            "agent": {"id": "007", "name": "finance-pc"},
            "data": {"srcip": "198.51.100.44", "dstip": "10.0.0.7"},
            "rule": {"id": 100100, "level": 12, "description": "Mshta execution"}
        }

        correlated_events = [
            root_alert,
            {
                "id": "recon-ssh",
                "timestamp": "2026-11-13T11:55:00Z",
                "agent": {"id": "007", "name": "finance-pc"},
                "data": {"srcip": "198.51.100.44", "dstip": "10.0.0.7"},
                "rule": {"id": 100070, "level": 7, "description": "SSH Failed login (Brute-force)"}
            },
            {
                "id": "recon-whoami",
                "timestamp": "2026-11-13T12:02:00Z",
                "agent": {"id": "007", "name": "finance-pc"},
                "data": {"srcip": "198.51.100.44", "dstip": "10.0.0.7"},
                "rule": {"id": 100071, "level": 7, "description": "whoami execution"}
            }
        ]

        # Fake _query_indexer trả về các sự kiện liên đới
        monkeypatch.setattr(client, "_query_indexer", lambda *args, **kwargs: correlated_events)

        cases = listener.group_alerts_into_cases([root_alert], client, correlation_min_level=5)

        assert len(cases) == 1
        child_ids = [c["id"] for c in cases[0]["child_alerts"]]
        assert "recon-ssh" in child_ids
        assert "recon-whoami" in child_ids
        assert len(cases[0]["child_alerts"]) == 3

    # =========================================================================
    # 3. TEST CASE 3: LỌC BỎ LOG RÁC DƯỚI LEVEL 5 Ở TIER 2
    # =========================================================================
    def test_tier2_filters_out_noise_logs_below_level_5(self, monkeypatch):
        """
        Giả lập máy trạm sinh ra các bản ghi mức Level 2-3 (Noise / Network connect bình thường).
        Bộ lọc Tier 2 (correlation_min_level=5) PHẢI loại bỏ các log này,
        không để chúng làm loãng hoặc tràn ca điều tra.
        """
        client = WazuhLiveClient(cfg={"trigger_min_level": 10, "correlation_min_level": 5})

        root_alert = {
            "id": "root-ransomware",
            "timestamp": "2026-11-13T14:00:00Z",
            "agent": {"id": "009", "name": "db-prod"},
            "data": {"srcip": "203.0.113.88", "dstip": "10.0.0.9"},
            "rule": {"id": 100150, "level": 14, "description": "Ransomware canary triggered"}
        }

        correlated_events = [
            root_alert,
            {
                "id": "noise-1",
                "timestamp": "2026-11-13T14:01:00Z",
                "agent": {"id": "009", "name": "db-prod"},
                "data": {"srcip": "203.0.113.88", "dstip": "10.0.0.9"},
                "rule": {"id": 100020, "level": 3, "description": "Normal connection closed"}
            },
            {
                "id": "noise-2",
                "timestamp": "2026-11-13T14:02:00Z",
                "agent": {"id": "009", "name": "db-prod"},
                "data": {"srcip": "203.0.113.88", "dstip": "10.0.0.9"},
                "rule": {"id": 100021, "level": 2, "description": "DNS Query lookup"}
            }
        ]

        monkeypatch.setattr(client, "_query_indexer", lambda *args, **kwargs: correlated_events)

        cases = listener.group_alerts_into_cases([root_alert], client, correlation_min_level=5)

        assert len(cases) == 1
        child_ids = [c["id"] for c in cases[0]["child_alerts"]]
        assert "noise-1" not in child_ids
        assert "noise-2" not in child_ids
        # Chỉ có root_alert được giữ lại
        assert len(cases[0]["child_alerts"]) == 1
