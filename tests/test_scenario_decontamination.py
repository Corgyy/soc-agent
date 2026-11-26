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


class TestScenarioDecontamination:

    def setup_method(self):
        debugger.reset()

    # =========================================================================
    # 1. TEST VẤN ĐỀ 1: PHÂN CỤM THEO ĐỢT TẤN CÔNG (ATTACK WAVE CLUSTERING)
    # =========================================================================
    def test_attack_wave_clustering_splits_events_exceeding_24h(self, monkeypatch):
        """
        Kiểm tra cơ chế ngắt đợt tấn công (Attack Wave Clustering):
        Nếu cùng 1 IOC có 2 đợt cảnh báo cách nhau > 24 giờ (ví dụ 11 ngày),
        hệ thống phải ngắt thành 2 wave và chỉ trả về wave gần nhất (Active Wave).
        """
        client = WazuhLiveClient(cfg={"timeout": 1, "recent_hours": 1})
        target_ioc = "40.80.148.42"

        # Đợt 1: Ngày 01/11 (Quét thăm dò Nmap)
        wave1_time = "2026-11-01T10:00:00.000Z"
        # Đợt 2: Ngày 12/11 (Tấn công Web HTA - cách nhau 11 ngày)
        wave2_time1 = "2026-11-12T14:00:00.000Z"
        wave2_time2 = "2026-11-12T14:05:00.000Z"

        mock_raw_hits = [
            {"id": "alert-1", "timestamp": wave1_time, "data": {"srcip": target_ioc}, "rule": {"description": "Nmap scan"}},
            {"id": "alert-2", "timestamp": wave2_time1, "data": {"srcip": target_ioc}, "rule": {"description": "Mshta execution"}},
            {"id": "alert-3", "timestamp": wave2_time2, "data": {"srcip": target_ioc}, "rule": {"description": "PowerShell encoded"}}
        ]

        # Mock _query_indexer trả về toàn bộ 3 cảnh báo
        monkeypatch.setattr(client, "_query_indexer", lambda *args, **kwargs: mock_raw_hits)

        active_hits = client.search_alerts_by_ioc(target_ioc)

        # PHẢI ngắt thành 2 wave và chỉ lấy đợt 2 (2 bản ghi gần nhất)
        assert len(active_hits) == 2
        assert active_hits[0]["id"] == "alert-2"
        assert active_hits[1]["id"] == "alert-3"

        # Metadata trong last_search phải phản ánh chính xác số wave phát hiện
        assert client.last_search.get("total_waves_detected") == 2
        assert client.last_search.get("active_wave_count") == 2

    # =========================================================================
    # 2. TEST VẤN ĐỀ 2: GOM NHÓM TRIAD TRONG MINI-SOAR LISTENER
    # =========================================================================
    def test_group_alerts_into_cases_triad_partitioning(self, monkeypatch):
        """
        Kiểm tra phân tách ca điều tra theo Bộ ba (agent_id, src_ip):
        Khi 2 kẻ tấn công khác nhau cùng nhắm vào 1 máy trạm trong cùng khung giờ,
        Mini-SOAR Listener phải tạo thành 2 Case độc lập.
        """
        import importlib.util
        listener_path = os.path.join(REPO_ROOT, "scripts", "wazuh_alert_listener.py")
        spec = importlib.util.spec_from_file_location("wazuh_alert_listener", listener_path)
        listener = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(listener)

        mock_alerts = [
            # Kẻ tấn công A: 10.10.50.25 tấn công máy 005
            {
                "id": "a-1",
                "timestamp": "2026-11-13T10:00:00Z",
                "agent": {"id": "005", "name": "victim-pc"},
                "data": {"srcip": "10.10.50.25", "dstip": "192.168.1.100"},
                "rule": {"id": 100200, "level": 10, "description": "SSH Brute-force"}
            },
            # Kẻ tấn công B: 198.51.100.4 quét web máy 005
            {
                "id": "b-1",
                "timestamp": "2026-11-13T10:01:00Z",
                "agent": {"id": "005", "name": "victim-pc"},
                "data": {"srcip": "198.51.100.4", "dstip": "192.168.1.100"},
                "rule": {"id": 100300, "level": 12, "description": "Web directory scan"}
            }
        ]

        class DummyClient:
            def _query_indexer(self, *args, **kwargs):
                return []

        cases = listener.group_alerts_into_cases(mock_alerts, client=DummyClient())

        # BẮT BUỘC phải tạo 2 ca điều tra riêng biệt cho 2 IP tấn công
        assert len(cases) == 2
        case_attackers = {c["attacker_ip"] for c in cases}
        assert "10.10.50.25" in case_attackers
        assert "198.51.100.4" in case_attackers

        # Mỗi case chỉ chứa alert của chính attacker đó
        for c in cases:
            for child in c["child_alerts"]:
                child_src = child.get("data", {}).get("srcip")
                assert child_src == c["attacker_ip"]

    # =========================================================================
    # 3. TEST VẤN ĐỀ 3: BỘ LỌC CÔ LẬP NẠN NHÂN (VICTIM SCOPING FILTER)
    # =========================================================================
    def test_primary_victim_does_not_discard_other_relevant_hosts(self, monkeypatch):
        """
        Kiểm tra Bộ lọc Phạm vi Nạn nhân trong triage_node:
        Khi 1 IP nguồn (NAT/VPN) tấn công nhiều máy (Máy 001 và Máy 002),
        sau khi xác định Máy 001 là nạn nhân chính, các alert của Máy 002 phải bị loại bỏ.
        """
        from orchestrator.nodes import triage_node
        from orchestrator.wazuh_api_client import WazuhLiveClient

        attacker_ip = "40.80.148.42"
        # 3 cảnh báo: 2 cảnh báo trên máy 001, 1 cảnh báo trên máy 002
        multi_victim_hits = [
            {
                "id": "hit-1",
                "timestamp": "2026-11-13T12:00:00Z",
                "agent": {"id": "001", "name": "Primary-Host"},
                "data": {"srcip": attacker_ip, "dstip": "10.0.0.1"},
                "rule": {"id": 100100, "level": 12, "description": "HTA execution"}
            },
            {
                "id": "hit-2",
                "timestamp": "2026-11-13T12:01:00Z",
                "agent": {"id": "001", "name": "Primary-Host"},
                "data": {"srcip": attacker_ip, "dstip": "10.0.0.1"},
                "rule": {"id": 100101, "level": 10, "description": "PowerShell enc"}
            },
            {
                "id": "hit-3",
                "timestamp": "2026-11-13T12:02:00Z",
                "agent": {"id": "002", "name": "Other-Host"},
                "data": {"srcip": attacker_ip, "dstip": "10.0.0.2"},
                "rule": {"id": 100102, "level": 8, "description": "whoami"}
            }
        ]

        monkeypatch.setattr(WazuhLiveClient, "search_alerts_by_ioc", lambda self, ioc: multi_victim_hits)

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "ioc": attacker_ip,
                "output_dir": tmp_dir,
                "mode": "wazuh_live"
            }
            triage_node(state)

            evidence_file = os.path.join(tmp_dir, "live_case_evidence.json")
            assert os.path.exists(evidence_file)

            with open(evidence_file, "r", encoding="utf-8") as f:
                scoped_events = json.load(f)

            # Máy 001 có nhiều hit hơn và level cao hơn nên là Primary Victim.
            # Sự kiện của Máy 002 PHẢI bị loại khỏi scoped_events.
            agent_ids = [e.get("agent", {}).get("id") for e in scoped_events]
            assert "001" in agent_ids
            assert "002" in agent_ids  # Retain related hosts; primary is a display role.
            assert len(scoped_events) == 3

    # =========================================================================
    # 4. TEST VẤN ĐỀ 4: RÀNG BUỘC PROCESS TREE GUARDRAIL TRONG LLM PROMPT
    # =========================================================================
    def test_llm_prompt_contains_process_tree_guardrail(self, monkeypatch):
        """
        Kiểm tra prompt của generate_ai_analysis có chứa ràng buộc chống ảo giác
        và cấm tự ý xâu chuỗi các tiến trình không có quan hệ cha-con.
        """
        from orchestrator.llm import generate_ai_analysis

        captured_messages = []

        class DummyLLM:
            def invoke(self, messages):
                captured_messages.extend(messages)
                class Resp:
                    content = "Mocked AI assessment"
                return Resp()

        # Mock LLM instance inside llm.py
        import orchestrator.llm as llm_module
        monkeypatch.setattr(llm_module, "get_deepseek_llm", lambda **kwargs: DummyLLM())

        res = generate_ai_analysis(
            ioc="40.80.148.42",
            attacker_ip="40.80.148.42",
            victim_ip="10.0.0.1",
            target_timestamp="2026-11-13T12:00:00Z",
            triage_data={},
            recon_data={},
            log_data={},
            net_data={},
            manifest_data={},
            pivot_summary={}
        )

        assert res == "Mocked AI assessment"
        assert len(captured_messages) >= 2

        # Kiểm tra SystemMessage và HumanMessage có chứa ràng buộc chống trộn lẫn
        system_content = captured_messages[0].content
        prompt_content = captured_messages[1].content

        assert "RÀNG BUỘC CHỐNG TRỘN LẪN KỊCH BẢN" in prompt_content
        assert "Cha - Con" in prompt_content or "ParentProcess" in prompt_content

    # =========================================================================
    # 5. TEST VẤN ĐỀ 5: ƯU TIÊN WAVE THEO TARGET_TIMESTAMP (CHỐNG LỆCH 14 NGÀY)
    # =========================================================================
    def test_attack_wave_clustering_anchored_to_target_timestamp_picks_closest_wave(self, monkeypatch):
        """
        Kiểm tra cơ chế neo mốc thời gian khi có target_timestamp:
        Nếu Wave 1 xảy ra ngày 30/10 (Level 12 - Exfiltration) và Wave 2 xảy ra ngày 13/11 (Level 7 - Recon/Scan),
        khi người dùng yêu cầu target_timestamp="2026-11-13T10:00:00Z", hệ thống BẮT BUỘC phải chọn Wave 2,
        KHÔNG ĐƯỢC chọn Wave 1 dù Wave 1 có rule level cao hơn.
        """
        client = WazuhLiveClient(cfg={"timeout": 1, "recent_hours": 1, "trigger_min_level": 10})
        target_ioc = "10.10.50.25"
        target_ts = "2026-11-13T10:00:00Z"

        mock_raw_hits = [
            # Wave 1: Ngày 30/10/2026 (Exfiltration - Level 12)
            {
                "id": "alert-oct30",
                "timestamp": "2026-10-30T18:49:27.781000+00:00",
                "data": {"srcip": target_ioc, "dstip": "10.10.40.10"},
                "rule": {"id": 100100, "level": 12, "description": "Detect exfiltration"}
            },
            # Wave 2: Ngày 13/11/2026 (Recon/Scan - Level 7)
            {
                "id": "alert-nov13-1",
                "timestamp": "2026-11-13T10:05:00.000000+00:00",
                "data": {"srcip": target_ioc, "dstip": "10.10.20.11"},
                "rule": {"id": 100200, "level": 7, "description": "Port scanning"}
            },
            {
                "id": "alert-nov13-2",
                "timestamp": "2026-11-13T10:10:00.000000+00:00",
                "data": {"srcip": target_ioc, "dstip": "10.10.20.11"},
                "rule": {"id": 100201, "level": 7, "description": "SSH attempt"}
            }
        ]

        monkeypatch.setattr(client, "_query_indexer", lambda *args, **kwargs: mock_raw_hits)

        active_hits = client.search_alerts_by_ioc(target_ioc, target_timestamp=target_ts)

        # PHẢI chọn Wave 2 của ngày 13/11
        assert len(active_hits) == 2
        hit_ids = [h["id"] for h in active_hits]
        assert "alert-nov13-1" in hit_ids
        assert "alert-nov13-2" in hit_ids
        assert "alert-oct30" not in hit_ids

    # =========================================================================
    # 6. TEST VẤN ĐỀ 6: BẢO VỆ TARGET_TIMESTAMP TRONG TRIAGE_NODE
    # =========================================================================
    def test_triage_node_protects_user_target_timestamp(self, monkeypatch):
        """
        Kiểm tra triage_node không được ghi đè target_timestamp của người dùng
        bằng timeline.first_seen của alert.
        """
        from orchestrator.nodes import triage_node

        attacker_ip = "10.10.50.25"
        user_specified_ts = "2026-11-13T10:00:00Z"

        mock_hits = [
            {
                "id": "hit-old",
                "timestamp": "2026-10-30T18:49:27.781000+00:00",
                "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
                "data": {"srcip": attacker_ip, "dstip": "10.10.40.10"},
                "rule": {"id": 100100, "level": 12, "description": "Old alert"}
            }
        ]

        monkeypatch.setattr(WazuhLiveClient, "search_alerts_by_ioc", lambda self, ioc, target_timestamp=None: mock_hits)

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "ioc": attacker_ip,
                "target_timestamp": user_specified_ts,
                "output_dir": tmp_dir,
                "mode": "wazuh_live"
            }
            res = triage_node(state)

            # target_timestamp trong state đầu ra BẮT BUỘC giữ nguyên mốc người dùng yêu cầu
            assert res["target_timestamp"] == user_specified_ts

    # =========================================================================
    # 7. TEST VẤN ĐỀ 7: HOST_NODE TRUYỀN ĐÚNG TARGET_TIMESTAMP (KHÔNG TRUYỀN 'None')
    # =========================================================================
    def test_host_node_passes_real_target_timestamp_in_live_mode(self, monkeypatch):
        """
        Kiểm tra host_node trong chế độ wazuh_live truyền đúng target_timestamp
        vào run_log_collector thay vì truyền chuỗi hardcode 'None'.
        """
        from orchestrator.nodes import host_node
        import orchestrator.nodes as nodes_module

        captured_args = {}

        def mock_run_log_collector(**kwargs):
            captured_args.update(kwargs)
            return {"suspicious_processes": [], "file_creation_events": [], "auth_anomalies": []}

        monkeypatch.setattr(nodes_module, "run_log_collector", mock_log_collector_spy := mock_run_log_collector)
        monkeypatch.setattr(WazuhLiveClient, "enrich_endpoint_telemetry", lambda *args, **kwargs: [])

        with tempfile.TemporaryDirectory() as tmp_dir:
            state = {
                "victim_ip": "10.10.40.10",
                "target_timestamp": "2026-11-13T10:00:00Z",
                "time_window_minutes": 15,
                "output_dir": tmp_dir,
                "mode": "wazuh_live"
            }
            host_node(state)

            assert captured_args.get("target_timestamp") == "2026-11-13T10:00:00Z"
            assert captured_args.get("target_timestamp") != "None"

