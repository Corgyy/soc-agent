import os
import sys

if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

import json
import time

repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

from datetime import datetime, timezone
from typing import Dict, Any, Optional

from orchestrator.adapters import (
    run_alert_triage,
    run_log_collector,
    run_network_analyzer,
    run_correlation_analyzer
)

def run_benchmark(skill: str = "all", output_dir: str = "./reports") -> Dict[str, Any]:
    """
    Mode 1: Benchmark Runner
    Đánh giá độc lập hiệu năng và độ chính xác của từng Skill trên kho data/logs_json/.
    Không xâu chuỗi E2E vì các tệp mẫu là độc lập (pfSense, Zeek CTU-13, Linux Auth, Mordor Sysmon).
    """
    os.makedirs(output_dir, exist_ok=True)
    scorecard_path = os.path.join(output_dir, "BENCHMARK_SCORECARD.md")
    
    start_total = time.time()
    results = {}
    
    # 1. Benchmark Alert Triage Skill
    if skill in ["all", "triage"]:
        print("[*] Đang benchmark Skill: alert-triage (Suricata IDS)...")
        t0 = time.time()
        suri_file = "./data/logs_json/suricata_alerts_standard.json"
        triage_out = os.path.join(output_dir, "benchmark_triage.json")
        triage_res = run_alert_triage(
            ioc="192.168.250.20",
            alert_file=suri_file,
            sysmon_file="nonexistent.json",
            output_file=triage_out
        )
        elapsed_triage = time.time() - t0
        matched = triage_res.get("matched_records_count", 0)
        results["alert_triage"] = {
            "status": "PASS" if matched > 0 else "FAIL",
            "time_sec": round(elapsed_triage, 3),
            "matched_alerts": matched,
            "inferred_entities": triage_res.get("inferred_entities", {}),
            "top_signatures": triage_res.get("top_signatures", [])[:3]
        }

    # 2. Benchmark Log Collector Skill (Host Forensics)
    if skill in ["all", "host"]:
        print("[*] Đang benchmark Skill: log-collector (Mordor Sysmon & Linux Auth)...")
        t0 = time.time()
        mordor_file = "./data/logs_json/mordor_sysmon_standard.json"
        linux_auth_file = "./data/logs_json/linux_auth_standard.json"
        host_out = os.path.join(output_dir, "benchmark_host.json")
        
        # Test on Mordor Sysmon
        host_res = run_log_collector(
            dest_ip="192.168.250.70",
            target_timestamp="",
            window_minutes=60,
            sysmon_file=mordor_file,
            output_file=host_out
        )
        elapsed_host = time.time() - t0
        
        # Test Linux Auth directly for brute force entropy
        auth_res = run_log_collector(
            dest_ip="183.62.140.253",
            target_timestamp="",
            window_minutes=60,
            sysmon_file=linux_auth_file,
            output_file=os.path.join(output_dir, "benchmark_auth.json")
        )
        
        procs = len(host_res.get("suspicious_processes", []))
        f_events = len(host_res.get("file_creation_events", []))
        auth_anomalies = len(auth_res.get("auth_anomalies", []))
        
        results["log_collector"] = {
            "status": "PASS" if procs > 0 or auth_anomalies > 0 else "FAIL",
            "time_sec": round(elapsed_host, 3),
            "suspicious_processes_detected": procs,
            "file_creations_detected": f_events,
            "ssh_brute_force_anomalies": auth_anomalies
        }

    # 3. Benchmark Network Analyzer Skill (Network Forensics)
    if skill in ["all", "network"]:
        print("[*] Đang benchmark Skill: network-analyzer (pfSense & Zeek Flows)...")
        t0 = time.time()
        pfsense_file = "./data/logs_json/pfsense_standard.json"
        zeek_file = "./data/logs_json/zeek_flows_standard.json"
        net_out = os.path.join(output_dir, "benchmark_network.json")
        
        # Test on pfSense
        pf_res = run_network_analyzer(
            src_ip="10.170.12.50",
            target_timestamp="",
            window_minutes=60,
            network_file=pfsense_file,
            output_file=net_out
        )
        elapsed_net = time.time() - t0
        
        # Test on Zeek Flows
        zeek_res = run_network_analyzer(
            src_ip="147.32.84.138",
            target_timestamp="",
            window_minutes=60,
            network_file=zeek_file,
            output_file=os.path.join(output_dir, "benchmark_zeek.json")
        )
        
        pf_blocks = pf_res.get("feature_vector", {}).get("firewall_blocks_count", 0)
        zeek_flows = zeek_res.get("feature_vector", {}).get("flow_count", 0)
        critical_arts = len(zeek_res.get("critical_findings", []))
        
        results["network_analyzer"] = {
            "status": "PASS" if pf_blocks > 0 or zeek_flows > 0 else "FAIL",
            "time_sec": round(elapsed_net, 3),
            "pfsense_firewall_blocks": pf_blocks,
            "zeek_flows_analyzed": zeek_flows,
            "critical_artifacts": critical_arts
        }

    total_time = round(time.time() - start_total, 3)

    # 4. Xuất Báo Cáo BENCHMARK_SCORECARD.md
    lines = [
        "# BẢNG ĐÁNH GIÁ NĂNG LỰC SKILL (SOC AGENT BENCHMARK SCORECARD)",
        f"**Thời gian thực hiện:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
        f"**Chế độ chạy:** `Mode 1 - Skill Benchmark Sandbox`  ",
        f"**Kho dữ liệu đánh giá:** `./data/logs_json/` (Chuẩn hóa Wazuh Document Schema)  ",
        f"**Tổng thời gian kiểm thử:** {total_time} giây  ",
        "",
        "---",
        "",
        "## 1. TỔNG QUAN KẾT QUẢ ĐÁNH GIÁ (EXECUTIVE SUMMARY)",
        "| Skill Được Đánh Giá | Nguồn Dữ Liệu Kiểm Thử | Thời Gian | Chỉ Số Phát Hiện Chính | Trạng Thái |",
        "| :--- | :--- | :---: | :--- | :---: |"
    ]

    if "alert_triage" in results:
        t = results["alert_triage"]
        lines.append(f"| `alert-triage` | `suricata_alerts_standard.json` | {t['time_sec']}s | {t['matched_alerts']} cảnh báo khớp (RFC1918 Attacker/Victim) | **{t['status']}** |")
    
    if "log_collector" in results:
        h = results["log_collector"]
        lines.append(f"| `log-collector` | `mordor_sysmon_standard.json` + `linux_auth` | {h['time_sec']}s | {h['suspicious_processes_detected']} tiến trình nghi vấn, {h['ssh_brute_force_anomalies']} brute-force | **{h['status']}** |")

    if "network_analyzer" in results:
        n = results["network_analyzer"]
        lines.append(f"| `network-analyzer` | `pfsense_standard.json` + `zeek_flows` | {n['time_sec']}s | {n['pfsense_firewall_blocks']} firewall blocks, {n['zeek_flows_analyzed']} zeek flows | **{n['status']}** |")

    lines.extend([
        "",
        "---",
        "",
        "## 2. CHI TIẾT KẾT QUẢ TỪNG SKILL",
        ""
    ])

    if "alert_triage" in results:
        t = results["alert_triage"]
        lines.extend([
            "### 2.1. Skill: `alert-triage`",
            f"- **Kẻ tấn công xác định:** `{t['inferred_entities'].get('attacker_ip')}`",
            f"- **Nạn nhân xác định:** `{t['inferred_entities'].get('victim_ip')}`",
            "- **Chữ ký cảnh báo nổi bật:**",
        ])
        for sig in t.get("top_signatures", []):
            lines.append(f"  - `{sig.get('signature')}`: {sig.get('count')} lần")
        lines.append("")

    if "log_collector" in results:
        h = results["log_collector"]
        lines.extend([
            "### 2.2. Skill: `log-collector` (Host Forensics)",
            f"- **Số tiến trình độc hại / bất thường bóc tách:** {h['suspicious_processes_detected']}",
            f"- **Số sự kiện tạo file ghi nhận:** {h['file_creations_detected']}",
            f"- **Hành vi Brute-force mật khẩu (Entropy toán học):** {h['ssh_brute_force_anomalies']} nguồn tấn công",
            ""
        ])

    if "network_analyzer" in results:
        n = results["network_analyzer"]
        lines.extend([
            "### 2.3. Skill: `network-analyzer` (Network Forensics)",
            f"- **Số gói tin bị pfSense Firewall chặn:** {n['pfsense_firewall_blocks']}",
            f"- **Số luồng mạng Zeek CTU-13 phân tích:** {n['zeek_flows_analyzed']}",
            f"- **Số lượng Artifacts bất thường (8 giải thuật thống kê):** {n['critical_artifacts']}",
            ""
        ])

    lines.extend([
        "---",
        "*(Báo cáo được khởi tạo tự động bởi SOC Agent Benchmark Runner)*"
    ])

    with open(scorecard_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"\n[+] Benchmark hoàn tất trong {total_time} giây. Kết quả lưu tại: {scorecard_path}")
    from orchestrator.report_data import attach_html_output
    return attach_html_output({"ioc": "BENCHMARK_ALL", "mode": "benchmark", "output_dir": output_dir}, {
        "status": "COMPLETED",
        "total_time_sec": total_time,
        "scorecard_file": scorecard_path,
        "details": results
    })

if __name__ == "__main__":
    skill_arg = sys.argv[1] if len(sys.argv) > 1 else "all"
    run_benchmark(skill=skill_arg)
