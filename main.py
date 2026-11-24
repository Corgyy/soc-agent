import os
import sys

# Nạp biến môi trường từ .env sớm nhất có thể
try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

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
from orchestrator.observability import get_run_config
from orchestrator.analyst_debugger import debugger
from orchestrator.schemas import validate_case_input
from orchestrator.run_paths import effective_output_dir

def load_config():
    config_path = "config.json"
    defaults = {
        "alerts": "./data/alerts_trigger_botsv1.json",
        "sysmon": "./data/sysmon_logs_botsv1.json",
        "network": "./data/network_streams_botsv1.json",
        "reports_dir": "./reports"
    }
    bench_defaults = {
        "alerts": "./data/logs_json/suricata_alerts_standard.json",
        "sysmon": "./data/logs_json/mordor_sysmon_standard.json",
        "network": "./data/logs_json/zeek_flows_standard.json",
        "reports_dir": "./reports"
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                paths = cfg.get("default_paths", {})
                b_paths = cfg.get("benchmark_paths", cfg.get("wazuh_paths", {}))
                return {
                    "botsv1": {
                        "alerts": paths.get("alerts", defaults["alerts"]),
                        "sysmon": paths.get("sysmon", defaults["sysmon"]),
                        "network": paths.get("network", defaults["network"]),
                        "reports_dir": paths.get("reports_dir", defaults["reports_dir"])
                    },
                    "benchmark": {
                        "alerts": b_paths.get("alerts", bench_defaults["alerts"]),
                        "sysmon": b_paths.get("sysmon", bench_defaults["sysmon"]),
                        "network": b_paths.get("network", bench_defaults["network"]),
                        "reports_dir": b_paths.get("reports_dir", bench_defaults["reports_dir"])
                    }
                }
        except Exception:
            pass
    return {"botsv1": defaults, "benchmark": bench_defaults}

def main():
    cfg = load_config()
    parser = argparse.ArgumentParser(description="SOC Incident Response Orchestrator (LangGraph - 3 Modes)")
    parser.add_argument("--ioc", default=None, help="Target Indicator of Compromise (IP, Hash, Domain)")
    parser.add_argument("--target-timestamp", default=None, help="Mốc thời gian sự cố cần điều tra (ISO-8601, ví dụ: 2026-10-15T14:30:00Z)")
    parser.add_argument("--time-window", type=int, default=15, help="Bán kính cửa sổ thời gian điều tra (+/- phút, mặc định 15)")
    parser.add_argument("--min-level", type=int, default=None, help="Ngưỡng mức độ nghiêm trọng cảnh báo tối thiểu (mặc định lấy từ config)")
    parser.add_argument("--trigger-min-level", type=int, default=None, help="Ngưỡng kích hoạt mở ca điều tra (Tier 1, mặc định 10)")
    parser.add_argument("--correlation-min-level", type=int, default=None, help="Ngưỡng gom sự kiện liên đới (Tier 2, mặc định 5)")
    parser.add_argument(
        "--mode", 
        choices=["benchmark", "botsv1_offline", "wazuh_offline", "wazuh_live"], 
        default="botsv1_offline", 
        help="Chế độ chạy: 'benchmark' (Skill Sandbox), 'botsv1_offline' (Ground-Truth Incident), hoặc 'wazuh_live' (Live SIEM)"
    )
    parser.add_argument("--skill", choices=["all", "triage", "host", "network"], default="all", help="Skill cụ thể cần test khi chạy --mode benchmark")
    parser.add_argument("--dataset-mode", choices=["standard", "lab_isolated"], default="standard", help="Bộ lọc thời gian: 'standard' (+/- window) hoặc 'lab_isolated' (all-time pattern)")
    parser.add_argument("--alert-file", default=None, help="Đường dẫn tệp alert tùy biến")
    parser.add_argument("--sysmon-file", default=None, help="Đường dẫn tệp sysmon tùy biến")
    parser.add_argument("--network-file", default=None, help="Đường dẫn tệp network tùy biến")
    parser.add_argument("--rule-id", default=None, help="Truy vấn Wazuh theo rule.id")
    parser.add_argument("--document-id", default=None, help="Truy vấn OpenSearch theo _id")
    parser.add_argument("--document-index", default=None, help="Index cụ thể cho --document-id")
    parser.add_argument("--source-ip", default=None, help="Structured query: source IP")
    parser.add_argument("--dest-ip", default=None, help="Structured query: destination IP")
    parser.add_argument("--port", type=int, default=None, help="Structured query: destination port")
    parser.add_argument("--output-dir", default=None, help="Thư mục xuất báo cáo (mặc định ./reports)")
    args = parser.parse_args()

    output_dir = args.output_dir or "./reports"
    os.makedirs(output_dir, exist_ok=True)

    # =========================================================================
    # CHẾ ĐỘ 1: BENCHMARK ĐỘC LẬP TỪNG SKILL TRÊN KHO MẪU data/logs_json/
    # =========================================================================
    if args.mode == "benchmark":
        print("=" * 70)
        print("🎯 BẮT ĐẦU BENCHMARK NĂNG LỰC SKILL (MODE 1: BENCHMARK SANDBOX)")
        print(f"[*] Target Skill:     {args.skill}")
        print(f"[*] Benchmark Data:   ./data/logs_json/")
        print(f"[*] Output Directory: {output_dir}")
        print("=" * 70)
        from orchestrator.benchmark_runner import run_benchmark
        res = run_benchmark(skill=args.skill, output_dir=output_dir)
        if res.get("final_report_html_path"):
            print(f"[*] HTML bổ sung: {res['final_report_html_path']}")
        print("=" * 70)
        return

    # Đối với điều tra sự cố, cần ít nhất một selector hoặc mốc thời gian.
    selectors = (args.rule_id, args.document_id, args.source_ip, args.dest_ip, args.port)
    if not args.ioc and not getattr(args, "target_timestamp", None) and not any(selectors):
        print("[!] Lỗi: Cần cung cấp --ioc, --target-timestamp, --rule-id, --document-id hoặc structured query (--source-ip/--dest-ip/--port).")
        sys.exit(1)

    normalized_mode = args.mode

    # =========================================================================
    # CHẾ ĐỘ 3: KẾT NỐI CỤM LIVE WAZUH SIEM QUA REST API
    # =========================================================================
    if normalized_mode == "wazuh_live":
        print("=" * 70)
        print("🌐 KẾT NỐI CỤM LIVE WAZUH SIEM (MODE 3: PRODUCTION / STAGING)")
        print(f"[*] Target IOC:       {args.ioc or '(Zero-IOC / Auto-detect from Time Window)'}")
        if getattr(args, "target_timestamp", None):
            print(f"[*] Target Timestamp: {args.target_timestamp} (+/- {getattr(args, 'time_window', 15)}m)")
        print(f"[*] Output Directory: {output_dir}")
        print("=" * 70)
        from orchestrator.wazuh_api_client import WazuhLiveClient
        client = WazuhLiveClient()
        conn = client.check_connection()
        if not conn["indexer"] or not conn["manager"]:
            print(f"[!] Lỗi kết nối Live Wazuh Cluster: {conn['errors']}")
            print("[*] Vui lòng kiểm tra Docker Wazuh đang chạy trên port 9200 và 55000.")
            sys.exit(1)
        print(f"[+] Kết nối Live Wazuh Indexer & Manager thành công! (Cluster: {conn['cluster_info'].get('cluster_name', 'OpenSearch')})")
        alert_file = "LIVE_WAZUH_INDEXER"
        sysmon_file = "LIVE_WAZUH_INDEXER"
        network_file = "LIVE_WAZUH_INDEXER"

    # =========================================================================
    # CHẾ ĐỘ 2: ĐIỀU TRA GROUND-TRUTH TRÊN TỆP BOTSv1 GỐC
    # =========================================================================
    else:
        active_cfg = cfg.get("benchmark" if args.dataset_mode == "lab_isolated" else "botsv1")
        alert_file = args.alert_file or active_cfg["alerts"]
        sysmon_file = args.sysmon_file or active_cfg["sysmon"]
        network_file = args.network_file or active_cfg["network"]

        print("=" * 70)
        print("🚀 BẮT ĐẦU ĐIỀU TRA SỰ CỐ AN NINH MẠNG (LANGGRAPH STATEGRAPH)")
        print(f"[*] Target IOC:       {args.ioc or '(Zero-IOC / Auto-detect from Time Window)'}")
        if getattr(args, "target_timestamp", None):
            print(f"[*] Target Timestamp: {args.target_timestamp} (+/- {getattr(args, 'time_window', 15)}m)")
        print(f"[*] Execution Mode:   {args.mode}")
        print(f"[*] Dataset Mode:     {args.dataset_mode}")
        print(f"[*] Alert File:       {alert_file}")
        print(f"[*] Sysmon File:      {sysmon_file}")
        print(f"[*] Network File:     {network_file}")
        print(f"[*] Output Directory: {output_dir}")
        print("=" * 70)

    debugger.reset()

    initial_state: CaseState = {
        "ioc": args.ioc,
        "rule_id": args.rule_id,
        "document_id": args.document_id,
        "document_index": args.document_index,
        "source_ip": args.source_ip,
        "dest_ip": args.dest_ip,
        "port": args.port,
        "mode": normalized_mode,
        "dataset_mode": args.dataset_mode,
        "alert_file": alert_file,
        "sysmon_file": sysmon_file,
        "network_file": network_file,
        "output_dir": output_dir,
        "attacker_ip": None,
        "victim_ip": None,
        "target_timestamp": getattr(args, "target_timestamp", None),
        "time_window_minutes": getattr(args, "time_window", 15),
        "min_severity_level": getattr(args, "min_level", None),
        "trigger_min_level": getattr(args, "trigger_min_level", None) or getattr(args, "min_level", None),
        "correlation_min_level": getattr(args, "correlation_min_level", None),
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

    _, validation_errors = validate_case_input(initial_state)
    if validation_errors:
        print("[!] Lỗi input không hợp lệ:")
        for error in validation_errors:
            print(f"    - {error}")
        sys.exit(2)

    start_time = datetime.now()

    # Cấu hình Run Config cho LangSmith Tracing & Metadata
    run_config = get_run_config(
        mode=normalized_mode, 
        ioc=args.ioc or getattr(args, "target_timestamp", "TIME_HUNT"), 
        dataset_mode=args.dataset_mode
    )

    # Thực thi đồ thị LangGraph
    final_state = graph.invoke(initial_state, config=run_config)

    elapsed = (datetime.now() - start_time).total_seconds()

    print("\n" + "=" * 70)
    print("✅ HOÀN THÀNH ĐIỀU TRA QUA LANGGRAPH STATEGRAPH")
    print(f"[*] Tổng thời gian thực thi: {elapsed:.2f} giây")
    print(f"[*] Kẻ tấn công (Attacker IP): {final_state.get('attacker_ip')}")
    print(f"[*] Máy nạn nhân (Victim IP):  {final_state.get('victim_ip')}")
    print(f"[*] Mốc thời gian sự cố:      {final_state.get('target_timestamp')}")
    print(f"[*] Báo cáo lưu tại:          {final_state.get('final_report_path')}")
    if final_state.get("final_report_html_path"):
        print(f"[*] HTML bổ sung:            {final_state['final_report_html_path']}")
    resolved_dir = effective_output_dir(final_state, output_dir)
    print(f"[*] Vết kiểm toán Analyst:    {os.path.join(resolved_dir, 'ANALYST_EXECUTION_TRACE.md')}")
    print(f"[*] Dữ liệu máy đọc (JSON):   {os.path.join(resolved_dir, 'soc_analyst_debug_trace.json')}")
    print(f"[*] Chuỗi kiểm chứng (Verification Steps): {len(final_state.get('verification_chain', []))} bước")
    print("=" * 70)

if __name__ == "__main__":
    main()
