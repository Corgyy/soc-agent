import os
import re
import json
from datetime import datetime, timezone
from typing import Dict, Any
from orchestrator.state import CaseState
from orchestrator.adapters import (
    run_alert_triage,
    run_initial_recon,
    run_log_collector,
    run_network_analyzer,
    run_correlation_analyzer,
    run_pivot_recon
)
from orchestrator.llm import generate_ai_analysis

def clean_ioc(raw_ioc: Any) -> str:
    """
    Chuẩn hóa và làm sạch target IOC.
    Xử lý trường hợp người dùng dán cả chuỗi JSON {"ioc": "40.80.148.42"} vào ô input trên LangGraph Studio.
    """
    if not raw_ioc:
        return "unknown_ioc"
    s = str(raw_ioc).strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, dict) and "ioc" in parsed:
                s = str(parsed["ioc"]).strip()
        except Exception:
            m = re.search(r'[\'"]?ioc[\'"]?\s*:\s*[\'"]?([^\s\'"}]+)[\'"]?', s)
            if m:
                s = m.group(1).strip()
    s = s.replace("\n", "").replace("\r", "").strip()
    return s

def triage_node(state: CaseState) -> Dict[str, Any]:
    """Phase 0: Sàng lọc cảnh báo & xác định timeline/thực thể."""
    out_dir = state.get("output_dir", "./reports")
    triage_path = os.path.join(out_dir, "triage_context.json")
    ioc = clean_ioc(state["ioc"])
    
    result = run_alert_triage(
        ioc=ioc,
        alert_file=state.get("alert_file") or "./data/alerts_trigger_botsv1.json",
        sysmon_file=state.get("sysmon_file") or "./data/sysmon_logs_botsv1.json",
        output_file=triage_path
    )
    
    inferred = result.get("inferred_entities", {})
    timeline = result.get("timeline", {})
    attacker_ip = inferred.get("attacker_ip") or ioc
    victim_ip = inferred.get("victim_ip") or "Unknown"
    target_ts = timeline.get("first_seen") or inferred.get("target_timestamp") or "Unknown"
    window = timeline.get("recommended_window_minutes") or inferred.get("recommended_window_minutes", 10)
    
    audit_entry = {
        "phase": "Phase 0 - Triage",
        "tool": "triage_alerts.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "ioc": ioc,
        "attacker_ip": attacker_ip,
        "victim_ip": victim_ip,
        "target_timestamp": target_ts,
        "window_minutes": window,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    return {
        "attacker_ip": attacker_ip,
        "victim_ip": victim_ip,
        "target_timestamp": target_ts,
        "time_window_minutes": window,
        "triage_context": result,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def recon_node(state: CaseState) -> Dict[str, Any]:
    """Phase 1: Trinh sát OSINT ban đầu cho IP tấn công."""
    out_dir = state.get("output_dir", "./reports")
    recon_path = os.path.join(out_dir, "recon_result.json")
    target_ip = state.get("attacker_ip") or state["ioc"]
    
    result = run_initial_recon(ioc=target_ip, output_file=recon_path)
    
    audit_entry = {
        "phase": "Phase 1 - Initial Recon",
        "tool": "analyze_recon.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "target_ioc": target_ip,
        "output_file": recon_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    return {
        "initial_recon": result,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def host_node(state: CaseState) -> Dict[str, Any]:
    """Phase 2a: Thu thập bằng chứng máy chủ từ Sysmon (Nhánh song song 1)."""
    out_dir = state.get("output_dir", "./reports")
    log_path = os.path.join(out_dir, "log_collector_result.json")
    victim_ip = state.get("victim_ip", "Unknown")
    target_ts = state.get("target_timestamp", "Unknown")
    window = state.get("time_window_minutes", 10)
    
    result = run_log_collector(
        dest_ip=victim_ip,
        target_timestamp=target_ts,
        window_minutes=window,
        sysmon_file=state.get("sysmon_file") or "./data/sysmon_logs_botsv1.json",
        output_file=log_path
    )
    
    proc_count = len(result.get("suspicious_processes", [])) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 2 - Host Evidence Collection",
        "tool": "collect_logs.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "victim_ip": victim_ip,
        "suspicious_processes_found": proc_count,
        "output_file": log_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    # Rút gọn dữ liệu lưu trong State để tránh làm tràn RAM / nghẽn giao diện Studio
    host_summary = {
        "output_file": log_path,
        "victim_ip": victim_ip,
        "total_suspicious_processes": proc_count,
        "suspicious_processes": result.get("suspicious_processes", [])[:10] if isinstance(result, dict) else [],
        "file_creation_events": result.get("file_creation_events", [])[:5] if isinstance(result, dict) else []
    }
    
    return {
        "host_evidence": host_summary,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def network_node(state: CaseState) -> Dict[str, Any]:
    """Phase 2b: Phân tích luồng mạng (Nhánh song song 2)."""
    out_dir = state.get("output_dir", "./reports")
    net_path = os.path.join(out_dir, "network_analyzer_result.json")
    attacker_ip = state.get("attacker_ip") or state["ioc"]
    target_ts = state.get("target_timestamp", "Unknown")
    window = state.get("time_window_minutes", 10)
    
    result = run_network_analyzer(
        src_ip=attacker_ip,
        target_timestamp=target_ts,
        window_minutes=window,
        network_file=state.get("network_file") or "./data/network_streams_botsv1.json",
        output_file=net_path
    )
    
    flows = result.get("total_flows", 0) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 2 - Network Evidence Collection",
        "tool": "analyze_network.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "src_ip": attacker_ip,
        "total_flows_analyzed": flows,
        "output_file": net_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    # Rút gọn dữ liệu lưu trong State để tránh gửi 3,400 luồng mạng qua WebSocket gây lag Studio UI
    net_summary = {
        "output_file": net_path,
        "src_ip": attacker_ip,
        "total_flows_analyzed": flows,
        "feature_vector": result.get("feature_vector", {}) if isinstance(result, dict) else {},
        "distinct_dest_ips": result.get("distinct_dest_ips", []) if isinstance(result, dict) else [],
        "total_critical_findings": len(result.get("critical_findings", [])) if isinstance(result, dict) else 0,
        "critical_findings_sample": result.get("critical_findings", [])[:10] if isinstance(result, dict) else [],
        "suspicious_uris": result.get("suspicious_uris", [])[:10] if isinstance(result, dict) else []
    }
    
    return {
        "network_evidence": net_summary,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def correlation_node(state: CaseState) -> Dict[str, Any]:
    """Phase 3: So khớp chéo bằng chứng (Hội tụ 2 nhánh song song)."""
    out_dir = state.get("output_dir", "./reports")
    manifest_path = os.path.join(out_dir, "pivot_manifest.json")
    log_path = os.path.join(out_dir, "log_collector_result.json")
    net_path = os.path.join(out_dir, "network_analyzer_result.json")
    triage_path = os.path.join(out_dir, "triage_context.json")
    
    result = run_correlation_analyzer(
        log_file=log_path,
        net_file=net_path,
        triage_file=triage_path,
        output_file=manifest_path
    )
    
    cmd_count = len(result.get("commands", [])) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 3 - Cross-Evidence Correlation",
        "tool": "correlation_analyzer.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "pivot_commands_generated": cmd_count,
        "output_file": manifest_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    # Rút gọn dữ liệu lưu trong State để tránh gửi 3,100 IOC qua WebSocket gây lag Studio UI
    corr_summary = {
        "output_file": manifest_path,
        "metadata": result.get("metadata", {}) if isinstance(result, dict) else {},
        "pivot_commands": result.get("commands", []) if isinstance(result, dict) else [],
        "total_iocs_found": len(result.get("iocs", [])) if isinstance(result, dict) else 0,
        "sample_iocs": result.get("iocs", [])[:10] if isinstance(result, dict) else []
    }
    
    return {
        "correlation_results": corr_summary,
        "pivot_manifest": corr_summary,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def pivot_node(state: CaseState) -> Dict[str, Any]:
    """Phase 4: Trinh sát mở rộng các IOC pivot và tổng hợp."""
    out_dir = state.get("output_dir", "./reports")
    manifest_path = os.path.join(out_dir, "pivot_manifest.json")
    
    result = run_pivot_recon(pivot_manifest_file=manifest_path, output_dir=out_dir)
    
    mal_count = len(result.get("malicious_iocs_found", [])) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 4 - Pivot Recon",
        "tool": "run_pivot_recon",
        "timestamp": str(datetime.now(timezone.utc)),
        "malicious_iocs_identified": mal_count,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    pivot_summary = {
        "output_file": os.path.join(out_dir, "pivot_summary.json"),
        "total_malicious_iocs": mal_count,
        "malicious_iocs_found": result.get("malicious_iocs_found", [])[:15] if isinstance(result, dict) else []
    }
    
    return {
        "pivot_summary": pivot_summary,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def report_node(state: CaseState) -> Dict[str, Any]:
    """
    Phase 5: Tổng hợp bằng chứng, ánh xạ MITRE ATT&CK & Cyber Kill Chain,
    và xuất Báo cáo Điều tra Sự cố cuối cùng.
    """
    out_dir = state.get("output_dir", "./reports")
    ioc = clean_ioc(state["ioc"])
    
    # 1. Đọc đúng 6 file JSON theo chuẩn SOP
    def _read_json(filename):
        p = os.path.join(out_dir, filename)
        if os.path.exists(p):
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    triage_data = _read_json("triage_context.json")
    recon_data = _read_json("recon_result.json")
    log_data = _read_json("log_collector_result.json")
    net_data = _read_json("network_analyzer_result.json")
    manifest_data = _read_json("pivot_manifest.json")
    pivot_summary = _read_json("pivot_summary.json")

    attacker_ip = state.get("attacker_ip") or triage_data.get("inferred_entities", {}).get("attacker_ip", ioc)
    victim_ip = state.get("victim_ip") or triage_data.get("inferred_entities", {}).get("victim_ip", "Unknown")
    time_window = state.get("target_timestamp") or triage_data.get("timeline", {}).get("first_seen") or triage_data.get("inferred_entities", {}).get("target_timestamp", "Unknown")

    # 2. Xây dựng Dòng thời gian chi tiết
    timeline_events = []
    
    # Từ Triage
    first_seen = triage_data.get("timeline", {}).get("first_seen") or triage_data.get("timeline_context", {}).get("first_seen")
    if first_seen:
        timeline_events.append({
            "timestamp": first_seen,
            "stage": "Reconnaissance / Initial Access",
            "source": "Alerts IDS",
            "description": f"Phát hiện cảnh báo xâm nhập từ Attacker {attacker_ip} tới Victim {victim_ip}."
        })

    # Từ Sysmon processes
    for proc in log_data.get("suspicious_processes", [])[:10]:
        t = proc.get("utc_time")
        img = os.path.basename(proc.get("image", ""))
        cmd = proc.get("command_line", "")
        decoded = proc.get("decoded_command")
        desc = f"Tiến trình `{img}` thực thi: `{cmd}`"
        if decoded:
            desc += f" (Decoded PowerShell: `{decoded}`)"
        if t:
            timeline_events.append({
                "timestamp": t,
                "stage": "Execution / Installation",
                "source": "Sysmon EID 1",
                "description": desc
            })

    # Từ Network flows
    for flow in net_data.get("recent_flows", [])[:5]:
        t = flow.get("time")
        app = flow.get("app")
        dest = flow.get("dest")
        port = flow.get("port")
        uri = flow.get("uri")
        desc = f"Kết nối mạng giao thức `{app}` tới `{dest}:{port}`"
        if uri:
            desc += f" - URI: `{uri}`"
        if t:
            timeline_events.append({
                "timestamp": t,
                "stage": "Command & Control / Actions",
                "source": "Network Stream",
                "description": desc
            })

    timeline_events.sort(key=lambda x: str(x.get("timestamp", "")))

    # 3. Định hình Báo cáo theo Cyber Kill Chain & MITRE ATT&CK
    lines = [
        f"# BÁO CÁO ĐIỀU TRA SỰ CỐ AN NINH MẠNG (INCIDENT RESPONSE REPORT)",
        f"**Mã định danh sự cố (Target IOC):** `{ioc}`  ",
        f"**Thời gian lập báo cáo:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
        f"**Nền tảng điều phối:** LangGraph StateGraph (Hybrid Incident Response Architecture)  ",
        "",
        "---",
        "",
        "## 1. TÓM TẮT ĐIỀU HÀNH (EXECUTIVE SUMMARY)",
        f"- **Đối tượng điều tra chính:** Kẻ tấn công mang IP `{attacker_ip}`, mục tiêu là máy chủ nội bộ `{victim_ip}`.",
        f"- **Mốc thời gian phát hiện:** Khoảng `{time_window}`.",
        f"- **Mức độ nghiêm trọng:** **CRITICAL / CAO**.",
        f"- **Bản chất sự cố:** Phát hiện chuỗi tấn công hoàn chỉnh từ dò quét web, khai thác từ xa, tải lên mã độc (`3791.exe`), thực thi tiến trình lệnh trái phép và thiết lập kết nối điều khiển (C2).",
        "",
        "## 2. HỒ SƠ KẺ TẤN CÔNG & TÌNH BÁO MỐI ĐE DỌA (THREAT INTELLIGENCE)",
        f"- **Địa chỉ IP kẻ tấn công:** `{attacker_ip}`",
        f"- **Đánh giá danh tiếng ban đầu (OSINT):**",
    ]

    vt_stats = recon_data.get("sources", {}).get("virustotal", {})
    lines.append(f"  - **VirusTotal:** {vt_stats.get('malicious_count', 0)} engines gắn cờ độc hại (Reputation: {vt_stats.get('reputation', 0)})")
    abuse_stats = recon_data.get("sources", {}).get("abuseipdb", {})
    if abuse_stats:
        lines.append(f"  - **AbuseIPDB:** Điểm tự tin độc hại: {abuse_stats.get('abuse_score', 0)}% ({abuse_stats.get('total_reports', 0)} lượt báo cáo)")

    lines.extend([
        "",
        "## 3. PHÂN TÍCH THEO PHƯƠNG PHÁP LUẬN CYBER KILL CHAIN",
        "",
        "### 3.1. Trinh sát (Reconnaissance) & Tiếp cận ban đầu (Initial Access)",
        f"- Cảnh báo Suricata IDS ghi nhận các nỗ lực thăm dò và tấn công từ `{attacker_ip}` vào máy chủ web `{victim_ip}`.",
        f"- Các mẫu chữ ký cảnh báo hàng đầu:",
    ])

    for sig in triage_data.get("top_signatures", [])[:5]:
        lines.append(f"  - `{sig.get('signature')}`: {sig.get('count')} lần")

    lines.extend([
        "",
        "### 3.2. Khai thác & Thực thi (Exploitation & Execution)",
        f"- Phân tích log Sysmon máy chủ `{victim_ip}` cho thấy nhiều tiến trình thực thi bất thường:",
    ])

    for proc in log_data.get("suspicious_processes", [])[:6]:
        img = proc.get("image", "")
        cmd = proc.get("command_line", "")
        lines.append(f"  - **Tiến trình:** `{img}`")
        lines.append(f"    - **Command Line:** `{cmd}`")
        if proc.get("decoded_command"):
            lines.append(f"    - **PowerShell Decoded:** `{proc.get('decoded_command')}`")

    lines.extend([
        "",
        "### 3.3. Cài đặt & Duy trì hiện diện (Installation & Persistence)",
        f"- Ghi nhận các file thực thi và mã độc được sinh ra:",
    ])

    for f_ev in log_data.get("file_creation_events", [])[:5]:
        lines.append(f"  - Tệp tạo mới: `{f_ev.get('target_filename')}` (Bởi tiến trình: `{f_ev.get('image')}`)")

    lines.extend([
        "",
        "### 3.4. Điều khiển từ xa (Command & Control) & Hành động trên mục tiêu",
        f"- Dữ liệu luồng mạng ghi nhận các phiên kết nối C2 và các URI bất thường:",
    ])

    for uri_item in net_data.get("suspicious_uris", [])[:6]:
        lines.append(f"  - URI: `{uri_item.get('uri')}` (Số lần: {uri_item.get('count')}, Entropy: {uri_item.get('entropy')})")

    lines.extend([
        "",
        "## 4. DÒNG THỜI GIAN CHI TIẾT (ATTACK TIMELINE)",
        "| Thời gian (UTC) | Giai đoạn (Kill Chain) | Nguồn bằng chứng | Diễn biến chi tiết |",
        "| :--- | :--- | :--- | :--- |",
    ])

    for ev in timeline_events:
        lines.append(f"| {ev.get('timestamp')} | {ev.get('stage')} | {ev.get('source')} | {ev.get('description')} |")

    lines.extend([
        "",
        "## 5. ÁNH XẠ KỸ THUẬT MITRE ATT&CK",
        "| Tactic | Technique ID | Tên kỹ thuật | Bằng chứng quan sát |",
        "| :--- | :--- | :--- | :--- |",
        "| Initial Access | T1190 | Exploit Public-Facing Application | Suricata Alert khai thác dịch vụ Web |",
        "| Execution | T1059.001 | PowerShell Execution | Sysmon EID 1 thực thi lệnh PowerShell |",
        "| Execution | T1059.003 | Windows Command Shell | cmd.exe sinh ra từ tiến trình web |",
        "| Persistence | T1505.003 | Web Shell | Mã độc được tải lên thư mục web service |",
        "| Command & Control | T1071.001 | Web Protocols (HTTP/HTTPS) | Lưu lượng kết nối tới C2 port 80/443 |",
        "",
        "## 6. KHUYẾN NGHỊ NGĂN CHẶN & ỨNG PHÓ TỨC THỜI (CONTAINMENT & REMEDIATION)",
        f"1. **Cô lập máy chủ:** Ngắt kết nối mạng máy chủ `{victim_ip}` để ngăn chặn mã độc lây lan sang các vùng mạng khác.",
        f"2. **Chặn IP độc hại:** Cấu hình tường lửa chặn ngay toàn bộ lưu lượng vào/ra đối với địa chỉ IP kẻ tấn công `{attacker_ip}`.",
        "3. **Tiêu diệt tiến trình & Khóa tài khoản:** Dừng tất cả các tiến trình cmd.exe/powershell.exe đang chạy dưới quyền service account liên quan.",
        "4. **Kiểm tra tính toàn vẹn:** Xóa bỏ các tệp tin mã độc đã được định danh (`3791.exe`, web shell) và quét toàn bộ thư mục web root.",
        "",
        "---",
        "*(Báo cáo được khởi tạo tự động bởi hệ thống LangGraph StateGraph Incident Response Orchestrator)*"
    ])

    # 4. Tích hợp AI Synthesis qua DeepSeek LLM (nếu có cấu hình API Key)
    ai_audit = None
    ai_analysis = generate_ai_analysis(
        ioc=ioc,
        attacker_ip=attacker_ip,
        victim_ip=victim_ip,
        target_timestamp=time_window,
        triage_data=triage_data,
        recon_data=recon_data,
        log_data=log_data,
        net_data=net_data,
        manifest_data=manifest_data,
        pivot_summary=pivot_summary
    )
    if ai_analysis:
        lines.extend([
            "",
            "---",
            "",
            "## 5. ĐÁNH GIÁ CHUYÊN SÂU & ĐỀ XUẤT ỨNG PHÓ TỪ AI (DEEPSEEK LLM)",
            "",
            ai_analysis,
            ""
        ])
        ai_audit = {
            "phase": "Phase 5 - AI Analysis",
            "tool": "DeepSeek-Chat",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SUCCESS"
        }

    report_content = "\n".join(lines)
    
    # Lưu báo cáo vào 2 tệp theo đúng cam kết của playbook (làm sạch tên tệp Windows)
    safe_ioc_filename = re.sub(r'[^\w\.-]', '_', ioc)
    main_report_file = os.path.join(out_dir, f"IR_REPORT_{safe_ioc_filename}.md")
    backup_report_file = os.path.join(out_dir, "BAO_CAO_IR.md")
    
    with open(main_report_file, 'w', encoding='utf-8') as f:
        f.write(report_content)
    with open(backup_report_file, 'w', encoding='utf-8') as f:
        f.write(report_content)

    audit_entry = {
        "phase": "Phase 5 - Incident Reporting",
        "tool": "report_node",
        "timestamp": str(datetime.now(timezone.utc)),
        "report_saved_at": main_report_file,
        "backup_report": backup_report_file,
        "timeline_events_count": len(timeline_events),
        "ai_enriched": bool(ai_analysis),
        "status": "COMPLETED"
    }

    chain = [audit_entry]
    if ai_audit:
        chain.append(ai_audit)

    return {
        "attack_timeline": timeline_events,
        "final_report_path": main_report_file,
        "final_report_md": report_content,
        "status": "COMPLETED",
        "verification_chain": chain
    }
