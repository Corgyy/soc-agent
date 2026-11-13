"""
Module Mini-SOAR Alert Aggregator & Background Listener Daemon.
Tự động quét các cảnh báo có độ ưu tiên cao từ Wazuh SIEM, gom nhóm thông minh theo thực thể (agent.id)
và cửa sổ thời gian trượt (Sliding Time-Window), sau đó tự động kích hoạt điều tra qua LangGraph StateGraph.
Tích hợp Active Case Registry chống Race Condition và Storm Cap Guard kiểm soát bão cảnh báo.
"""

import argparse
from datetime import datetime, timezone, timedelta
import json
import logging
import os
from pathlib import Path
import sys
import time
from typing import Dict, Any, List, Optional, Tuple

# Thêm thư mục gốc dự án vào sys.path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orchestrator.graph import graph
from orchestrator.wazuh_api_client import WazuhLiveClient, load_wazuh_config
from orchestrator.analyst_debugger import debugger

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (Mini-SOAR) %(message)s"
)
logger = logging.getLogger("MiniSOAR")

# Bảng theo dõi trạng thái các ca đang điều tra (Active Case Registry)
# Khóa chống Race Condition: Ngăn chặn việc spawn nhiều graph song song cho cùng 1 máy trạm
ACTIVE_CASES: Dict[str, Dict[str, Any]] = {}


def get_default_min_level() -> int:
    """Đọc mức độ nghiêm trọng tối thiểu từ config.json hoặc biến môi trường WAZUH_MIN_ALERT_LEVEL."""
    env_val = os.getenv("WAZUH_MIN_ALERT_LEVEL")
    if env_val:
        try:
            return int(env_val)
        except ValueError:
            pass
    cfg = load_wazuh_config()
    return int(cfg.get("severity_threshold", 7))


def fetch_high_severity_alerts(
    client: WazuhLiveClient,
    min_level: Optional[int] = None,
    lookback_minutes: int = 15
) -> List[Dict[str, Any]]:
    """Truy vấn OpenSearch Indexer lấy các alert mới có rule.level >= min_level (Tier 1: Root Trigger)."""
    cfg = getattr(client, "cfg", {})
    if not isinstance(cfg, dict):
        cfg = {}
    trigger_level = min_level if isinstance(min_level, (int, float)) else cfg.get("trigger_min_level", get_default_min_level())
    if not isinstance(trigger_level, (int, float)):
        trigger_level = 10
    now = datetime.now(timezone.utc)
    start_time = (now - timedelta(minutes=lookback_minutes)).isoformat()
    end_time = now.isoformat()

    query = {
        "size": 100,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": start_time, "lte": end_time}}},
                    {"range": {"rule.level": {"gte": trigger_level}}}
                ]
            }
        },
        "sort": [{"timestamp": {"order": "desc"}}]
    }

    try:
        # Chỉ quét trên index alerts
        events = client._query_indexer(query, index_pattern="wazuh-alerts-*")
        return [e for e in events if e.get("rule", {}).get("level", 0) >= trigger_level]
    except Exception as e:
        logger.error(f"Lỗi khi truy vấn Wazuh alerts: {e}")
        return []


def group_alerts_into_cases(
    alerts: List[Dict[str, Any]],
    client: WazuhLiveClient,
    sliding_window_minutes: int = 15,
    max_cap: int = 50,
    correlation_min_level: Optional[int] = None
) -> List[Dict[str, Any]]:
    """
    Gom nhóm cảnh báo theo 4 trục:
    1. Thực thể agent.id (ID máy nạn nhân)
    2. Cửa sổ thời gian trượt (Sliding Time-Window)
    3. Cấu trúc Parent-Child (Alert level cao nhất làm Root Trigger)
    4. Storm Cap Guard (Tối đa max_cap alert để bảo vệ RAM và Context Window)
    5. Tier 2 Child Correlation: Gom sự kiện liên đới có rule.level >= corr_level (mặc định 5)
    """
    cfg = getattr(client, "cfg", {})
    if not isinstance(cfg, dict):
        cfg = {}
    corr_level = correlation_min_level if isinstance(correlation_min_level, (int, float)) else cfg.get("correlation_min_level", 5)
    if not isinstance(corr_level, (int, float)):
        corr_level = 5
    grouped_by_triad: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

    for alert in alerts:
        agent_id = alert.get("agent", {}).get("id")
        if not agent_id or agent_id == "000":  # Bỏ qua agent của chính Wazuh Manager nếu không có mục tiêu
            continue
        data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
        src_ip = data.get("srcip") or data.get("src_ip") or data.get("SourceIp") or alert.get("src_ip") or "local_or_internal"
        triad_key = (agent_id, src_ip)
        grouped_by_triad.setdefault(triad_key, []).append(alert)

    cases = []
    for (agent_id, src_ip), triad_alerts in grouped_by_triad.items():
        # Sắp xếp theo mức độ nghiêm trọng giảm dần để lấy alert nguy hiểm nhất làm Trigger
        sorted_alerts = sorted(
            triad_alerts,
            key=lambda a: a.get("rule", {}).get("level", 0),
            reverse=True
        )
        trigger_alert = sorted_alerts[0]
        event_time = trigger_alert.get("timestamp") or datetime.now(timezone.utc).isoformat()

        # Truy vấn mở rộng các sự kiện liên đới trên cùng agent trong khung giờ trượt (+/- 15 phút) ở Tier 2
        child_query = {
            "size": max_cap,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"agent.id": agent_id}},
                        {
                            "range": {
                                "timestamp": {
                                    "gte": f"{event_time}||-{sliding_window_minutes}m",
                                    "lte": f"{event_time}||+{sliding_window_minutes}m"
                                }
                            }
                        },
                        {"range": {"rule.level": {"gte": corr_level}}}
                    ]
                }
            },
            "sort": [{"rule.level": {"order": "desc"}}, {"timestamp": {"order": "desc"}}]
        }

        try:
            correlated = client._query_indexer(child_query, index_pattern="wazuh-alerts-*")
        except Exception:
            correlated = triad_alerts

        # Deduplicate alerts và lọc chống lẫn lộn IP nguồn khác nhau, lọc bỏ log < corr_level (Tier 2)
        seen_ids = set()
        dedup_children = []
        for a in [trigger_alert] + correlated:
            aid = a.get("id") or a.get("_id")
            a_data = a.get("data", {}) if isinstance(a.get("data"), dict) else {}
            a_src = a_data.get("srcip") or a_data.get("src_ip") or a_data.get("SourceIp") or a.get("src_ip")
            if src_ip != "local_or_internal" and a_src and a_src != src_ip:
                continue  # Bỏ qua alert của kẻ tấn công khác (Multi-Attacker Bleeding Guard)
            a_lvl = a.get("rule", {}).get("level", 0)
            if a_lvl < corr_level and a != trigger_alert:
                continue  # Bỏ qua alert dưới ngưỡng Tier 2
            if aid and aid not in seen_ids:
                seen_ids.add(aid)
                dedup_children.append(a)

        target_host = trigger_alert.get("agent", {}).get("name", f"Agent-{agent_id}")
        t_data = trigger_alert.get("data", {}) if isinstance(trigger_alert.get("data"), dict) else {}
        victim_ip = (
            t_data.get("dstip")
            or t_data.get("DestinationIp")
            or trigger_alert.get("agent", {}).get("ip")
            or "Unknown"
        )
        clean_src = src_ip.replace(".", "_")
        case_id = f"CASE-{agent_id}-{clean_src}-{int(time.time())}"
        case_data = {
            "case_id": case_id,
            "agent_id": agent_id,
            "target_host": target_host,
            "attacker_ip": src_ip if src_ip != "local_or_internal" else "Unknown",
            "victim_ip": victim_ip,
            "trigger_min_level": client.cfg.get("trigger_min_level", 10) if isinstance(getattr(client, "cfg", None), dict) else 10,
            "correlation_min_level": corr_level,
            "trigger_alert": trigger_alert,
            "child_alerts": dedup_children[:max_cap],
            "alert_count": len(dedup_children)
        }
        cases.append(case_data)

    return cases


def dispatch_investigation(case_data: Dict[str, Any], output_base_dir: str = "./reports") -> Optional[Dict[str, Any]]:
    """Khởi chạy LangGraph StateGraph điều tra tự động cho Case Object đã đóng gói."""
    agent_id = case_data["agent_id"]
    case_id = case_data["case_id"]

    # 1. Kiểm tra khóa chống Race Condition
    if agent_id in ACTIVE_CASES and ACTIVE_CASES[agent_id].get("status") == "IN_PROGRESS":
        logger.warning(
            f"Bỏ qua khởi tạo ca mới: Máy trạm agent.id={agent_id} đang có ca "
            f"{ACTIVE_CASES[agent_id]['case_id']} đang được xử lý."
        )
        return None

    case_dir = os.path.join(output_base_dir, case_id)
    os.makedirs(case_dir, exist_ok=True)

    ACTIVE_CASES[agent_id] = {
        "case_id": case_id,
        "status": "IN_PROGRESS",
        "start_time": time.time(),
        "case_dir": case_dir
    }

    logger.info(f"🚀 BẮT ĐẦU ĐIỀU TRA TỰ ĐỘNG: {case_id} (Host: {case_data['target_host']}, Alerts: {case_data['alert_count']})")
    debugger.reset()

    try:
        attacker_ioc = case_data.get("attacker_ip")
        primary_ioc = attacker_ioc if attacker_ioc and attacker_ioc not in ("Unknown", "local_or_internal") else case_data["victim_ip"]

        initial_state = {
            "ioc": primary_ioc,
            "attacker_ip": attacker_ioc if attacker_ioc != "local_or_internal" else None,
            "victim_ip": case_data.get("victim_ip"),
            "trigger_min_level": case_data.get("trigger_min_level"),
            "correlation_min_level": case_data.get("correlation_min_level"),
            "case_data": case_data,
            "mode": "wazuh_live",
            "output_dir": case_dir,
            "verification_chain": [],
            "queries_history": [],
            "errors": []
        }
        result = graph.invoke(initial_state)

        status = result.get("status", "COMPLETED")
        logger.info(f"✅ HOÀN TẤT ĐIỀU TRA: {case_id} -> Trạng thái: {status}")
        ACTIVE_CASES[agent_id]["status"] = "COMPLETED"
        ACTIVE_CASES[agent_id]["final_status"] = status
        ACTIVE_CASES[agent_id]["report_path"] = result.get("final_report_path")
        return result
    except Exception as e:
        logger.error(f"❌ LỖI TRONG QUÁ TRÌNH ĐIỀU TRA {case_id}: {e}", exc_info=True)
        ACTIVE_CASES[agent_id]["status"] = "FAILED"
        ACTIVE_CASES[agent_id]["error"] = str(e)
        return None


def run_daemon_loop(interval: int = 30, min_level: Optional[int] = None, output_dir: str = "./reports", poll_once: bool = False):
    """Vòng lặp chạy nền định kỳ lắng nghe sự cố."""
    client = WazuhLiveClient()
    threshold = min_level if min_level is not None else client.cfg.get("trigger_min_level", get_default_min_level())
    logger.info(f"Khởi động Mini-SOAR Daemon (Interval={interval}s, MinSeverityLevel={threshold})...")

    while True:
        try:
            alerts = fetch_high_severity_alerts(client, min_level=threshold)
            if alerts:
                logger.info(f"Phát hiện {len(alerts)} cảnh báo mới có độ nghiêm trọng >= {threshold}.")
                cases = group_alerts_into_cases(alerts, client)
                for case_data in cases:
                    case_data["trigger_min_level"] = threshold
                    dispatch_investigation(case_data, output_base_dir=output_dir)
            else:
                logger.debug("Không có cảnh báo mới.")
        except Exception as e:
            logger.error(f"Lỗi trong vòng lặp Mini-SOAR: {e}")

        if poll_once:
            logger.info("Chế độ poll_once kết thúc.")
            break

        time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(description="Mini-SOAR Alert Aggregator & Background Listener Daemon")
    parser.add_argument("--interval", type=int, default=30, help="Chu kỳ quét Indexer (giây, mặc định 30)")
    parser.add_argument("--min-level", type=int, default=None, help="Mức độ nghiêm trọng tối thiểu để kích hoạt (mặc định lấy từ trigger_min_level trong config/env: 10)")
    parser.add_argument("--output-dir", default="./reports", help="Thư mục xuất báo cáo ca điều tra")
    parser.add_argument("--poll-once", action="store_true", help="Chỉ quét 1 lần duy nhất rồi thoát (phục vụ test/batch)")
    args = parser.parse_args()

    run_daemon_loop(
        interval=args.interval,
        min_level=args.min_level,
        output_dir=args.output_dir,
        poll_once=args.poll_once
    )


if __name__ == "__main__":
    main()
