import os
import sys

if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

import json
import argparse
from datetime import datetime, timezone
from orchestrator.graph import graph
from orchestrator.state import CaseState

def load_config():
    config_path = "config.json"
    defaults = {
        "alerts": "./data/alerts_trigger_botsv1.json",
        "sysmon": "./data/sysmon_logs_botsv1.json",
        "network": "./data/network_streams_botsv1.json",
        "reports_dir": "./reports"
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                paths = cfg.get("default_paths", {})
                return {
                    "alerts": paths.get("alerts", defaults["alerts"]),
                    "sysmon": paths.get("sysmon", defaults["sysmon"]),
                    "network": paths.get("network", defaults["network"]),
                    "reports_dir": paths.get("reports_dir", defaults["reports_dir"])
                }
        except Exception:
            pass
    return defaults

def main():
    cfg = load_config()
    parser = argparse.ArgumentParser(description="SOC Incident Response Orchestrator (LangGraph)")
    parser.add_argument("--ioc", required=True, help="Target Indicator of Compromise (IP, Hash, Domain)")
    parser.add_argument("--alert-file", default=cfg["alerts"], help="Path to alerts file")
    parser.add_argument("--sysmon-file", default=cfg["sysmon"], help="Path to sysmon file")
    parser.add_argument("--network-file", default=cfg["network"], help="Path to network file")
    parser.add_argument("--output-dir", default=cfg["reports_dir"], help="Path to output directory")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    print("=" * 70)
    print("🚀 BẮT ĐẦU ĐIỀU TRA SỰ CỐ AN NINH MẠNG (LANGGRAPH STATEGRAPH)")
    print(f"[*] Target IOC:       {args.ioc}")
    print(f"[*] Alert File:       {args.alert_file}")
    print(f"[*] Sysmon File:      {args.sysmon_file}")
    print(f"[*] Network File:     {args.network_file}")
    print(f"[*] Output Directory: {args.output_dir}")
    print("=" * 70)

    initial_state: CaseState = {
        "ioc": args.ioc,
        "alert_file": args.alert_file,
        "sysmon_file": args.sysmon_file,
        "network_file": args.network_file,
        "output_dir": args.output_dir,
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

    start_time = datetime.now()
    
    # Thực thi đồ thị
    final_state = graph.invoke(initial_state)

    elapsed = (datetime.now() - start_time).total_seconds()

    print("\n" + "=" * 70)
    print("✅ HOÀN THÀNH ĐIỀU TRA QUA LANGGRAPH STATEGRAPH")
    print(f"[*] Tổng thời gian thực thi: {elapsed:.2f} giây")
    print(f"[*] Kẻ tấn công (Attacker IP): {final_state.get('attacker_ip')}")
    print(f"[*] Máy nạn nhân (Victim IP):  {final_state.get('victim_ip')}")
    print(f"[*] Mốc thời gian sự cố:      {final_state.get('target_timestamp')}")
    print(f"[*] Báo cáo lưu tại:          {final_state.get('final_report_path')}")
    print(f"[*] Chuỗi kiểm chứng (Verification Steps): {len(final_state.get('verification_chain', []))} bước")
    
    if final_state.get("errors"):
        print(f"[!] Cảnh báo/Lỗi trong quá trình: {final_state['errors']}")
    print("=" * 70)

if __name__ == "__main__":
    main()
