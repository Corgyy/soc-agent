import os
import sys
import json
import glob
import subprocess
from typing import Dict, Any, List, Optional, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_EXE = sys.executable

def _run_subprocess(cmd_list: List[str], cwd: Optional[str] = None,
                    timeout: Optional[float] = None) -> Tuple[int, str, str]:
    """Chạy script bằng chính Python của môi trường ảo, có timeout an toàn."""
    if timeout is None:
        try:
            timeout = float(os.getenv("SKILL_TIMEOUT_SECONDS", "120"))
        except ValueError:
            timeout = 120.0
    proc = subprocess.Popen(
        cmd_list,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd or REPO_ROOT,
        text=True,
        encoding='utf-8',
        errors='ignore'
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        message = f"[timeout] skill exceeded {timeout:.0f}s and was terminated"
        return -1, stdout or "", ((stderr or "") + "\n" + message).strip()
    return proc.returncode, stdout, stderr

def run_alert_triage(
    ioc: str,
    alert_file: str = "./data/alerts_trigger_botsv1.json",
    sysmon_file: str = "./data/sysmon_logs_botsv1.json",
    output_file: str = "./reports/triage_context.json"
) -> Dict[str, Any]:
    """Adapter gọi skill nguyên bản triage_alerts.py."""
    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
    script_path = os.path.join(REPO_ROOT, "skills", "alert-triage", "triage_alerts.py")
    
    cmd = [
        PYTHON_EXE, script_path,
        "--ioc", ioc,
        "--alert-file", alert_file,
        "--sysmon-file", sysmon_file,
        "--output-file", output_file
    ]
    code, out, err = _run_subprocess(cmd)
    
    if os.path.exists(output_file):
        try:
            with open(output_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"Lỗi đọc file triage: {str(e)}", "stdout": out, "stderr": err}
            
    return {"error": f"Triage script thất bại (Exit code {code})", "stdout": out, "stderr": err}

def run_initial_recon(
    ioc: str,
    output_file: str = "./reports/recon_result.json"
) -> Dict[str, Any]:
    """Adapter gọi skill nguyên bản analyze_recon.py cho IP tấn công."""
    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
    script_path = os.path.join(REPO_ROOT, "skills", "recon-analyzer", "analyze_recon.py")
    
    cmd = [
        PYTHON_EXE, script_path,
        "--ioc", ioc,
        "--output", output_file
    ]
    code, out, err = _run_subprocess(cmd)
    
    if os.path.exists(output_file):
        try:
            with open(output_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"Lỗi đọc file recon: {str(e)}", "stdout": out, "stderr": err}
            
    return {"error": f"Recon script thất bại (Exit code {code})", "stdout": out, "stderr": err}

def run_log_collector(
    dest_ip: str,
    target_timestamp: str,
    window_minutes: int = 10,
    sysmon_file: str = "./data/sysmon_logs_botsv1.json",
    output_file: str = "./reports/log_collector_result.json"
) -> Dict[str, Any]:
    """Adapter gọi skill nguyên bản collect_logs.py."""
    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
    script_path = os.path.join(REPO_ROOT, "skills", "log-collector", "collect_logs.py")
    
    ts_str = str(target_timestamp) if target_timestamp else "None"
    dest_ip_str = str(dest_ip) if dest_ip else "all"
    cmd = [
        PYTHON_EXE, script_path,
        "--dest-ip", dest_ip_str,
        "--target-timestamp", ts_str,
        "--window", str(window_minutes),
        "--input-file", sysmon_file,
        "--output-file", output_file
    ]
    code, out, err = _run_subprocess(cmd)
    
    if os.path.exists(output_file):
        try:
            with open(output_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"Lỗi đọc file log_collector: {str(e)}", "stdout": out, "stderr": err}
            
    return {"error": f"Log collector script thất bại (Exit code {code})", "stdout": out, "stderr": err}

def run_network_analyzer(
    src_ip: str,
    target_timestamp: str,
    window_minutes: int = 10,
    network_file: str = "./data/network_streams_botsv1.json",
    output_file: str = "./reports/network_analyzer_result.json"
) -> Dict[str, Any]:
    """Adapter gọi skill nguyên bản analyze_network.py."""
    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
    script_path = os.path.join(REPO_ROOT, "skills", "network-analyzer", "analyze_network.py")
    
    ts_str = str(target_timestamp) if target_timestamp else "None"
    cmd = [
        PYTHON_EXE, script_path,
        "--src-ip", src_ip,
        "--target-timestamp", ts_str,
        "--window", str(window_minutes),
        "--input-file", network_file,
        "--output-file", output_file
    ]
    code, out, err = _run_subprocess(cmd)
    
    if os.path.exists(output_file):
        try:
            with open(output_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"Lỗi đọc file network_analyzer: {str(e)}", "stdout": out, "stderr": err}
            
    return {"error": f"Network analyzer script thất bại (Exit code {code})", "stdout": out, "stderr": err}

def run_correlation_analyzer(
    log_file: str = "./reports/log_collector_result.json",
    net_file: str = "./reports/network_analyzer_result.json",
    triage_file: str = "./reports/triage_context.json",
    output_file: str = "./reports/pivot_manifest.json"
) -> Dict[str, Any]:
    """Adapter gọi skill nguyên bản correlation_analyzer.py."""
    os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
    script_path = os.path.join(REPO_ROOT, "skills", "correlation-analyzer", "correlation_analyzer.py")
    
    cmd = [
        PYTHON_EXE, script_path,
        "--log-file", log_file,
        "--net-file", net_file,
        "--triage-file", triage_file,
        "--output", output_file
    ]
    code, out, err = _run_subprocess(cmd)
    
    if os.path.exists(output_file):
        try:
            with open(output_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            return {"error": f"Lỗi đọc file correlation manifest: {str(e)}", "stdout": out, "stderr": err}
            
    return {"error": f"Correlation analyzer script thất bại (Exit code {code})", "stdout": out, "stderr": err}

def run_pivot_recon(
    pivot_manifest_file: str = "./reports/pivot_manifest.json",
    output_dir: str = "./reports"
) -> Dict[str, Any]:
    """
    Adapter thực thi Phase 4 Pivot Recon:
    Đọc manifest, chạy các lệnh trinh sát cho từng IOC được phát hiện, và tổng hợp vào pivot_summary.json.
    """
    if not os.path.exists(pivot_manifest_file):
        return {"error": f"File manifest {pivot_manifest_file} không tồn tại"}
        
    try:
        with open(pivot_manifest_file, 'r', encoding='utf-8') as f:
            manifest_data = json.load(f)
    except Exception as e:
        return {"error": f"Không thể đọc manifest: {str(e)}"}

    commands = manifest_data.get("commands", [])
    iocs = manifest_data.get("iocs", [])
    executed_commands = []
    
    # 1. Thực thi Pivot Recon trực tiếp từ iocs có cấu trúc (0 hardcode shell strings)
    if iocs:
        for ioc_item in iocs[:12]:
            val = ioc_item.get("value")
            itype = ioc_item.get("type", "ip")
            if not val:
                continue
            clean_val = str(val).replace(":", "_").replace("/", "_").replace("\\", "_")
            out_target = os.path.join(output_dir, f"recon_pivot_{itype}_{clean_val}.json")
            script_path = os.path.join(REPO_ROOT, "skills", "recon-analyzer", "analyze_recon.py")
            cmd_parts = [PYTHON_EXE, script_path, "--ioc", str(val), "--output", out_target]
            code, out, err = _run_subprocess(cmd_parts)
            executed_commands.append({"cmd": " ".join(cmd_parts), "exit_code": code})
    elif commands:
        for raw_cmd in commands:
            parts = raw_cmd.strip().split()
            if not parts:
                continue
            if parts[0] in ["python3", "python"]:
                parts[0] = PYTHON_EXE
            else:
                parts.insert(0, PYTHON_EXE)
            parts = [p.replace("./.pi/skills/", "./skills/").replace(".pi/skills/", "skills/") for p in parts]
            code, out, err = _run_subprocess(parts)
            executed_commands.append({"cmd": " ".join(parts), "exit_code": code})

    # Tổng hợp tất cả các file recon_pivot_*.json trong reports/
    pivot_files = glob.glob(os.path.join(output_dir, "recon_pivot_*.json"))
    aggregated_results = []
    malicious_iocs = []
    
    # Đọc ngưỡng thống nhất từ config.json (Tránh split-brain policy)
    abuse_thresh = 25
    if os.path.exists("config.json"):
        try:
            with open("config.json", "r", encoding="utf-8") as cf:
                abuse_thresh = json.load(cf).get("threat_intel", {}).get("abuseipdb_malicious_threshold", 25)
        except Exception:
            pass

    for pf in pivot_files:
        try:
            with open(pf, 'r', encoding='utf-8') as f:
                data = json.load(f)
                aggregated_results.append(data)
                
                # Kiểm tra đánh giá độc hại
                sources = data.get("sources", {})
                vt_mal = sources.get("virustotal", {}).get("malicious_count", 0)
                abuse_score = sources.get("abuseipdb", {}).get("abuse_score", 0)
                tf_mal = sources.get("threatfox", {}).get("malicious_count", 0)
                
                if (vt_mal > 0) or (abuse_score > abuse_thresh) or (tf_mal > 0):
                    malicious_iocs.append({
                        "ioc": data.get("ioc"),
                        "type": data.get("type"),
                        "vt_engines": vt_mal,
                        "abuse_score": abuse_score,
                        "threatfox": tf_mal,
                        "file_path": pf
                    })
        except Exception:
            continue

    summary = {
        "total_commands_executed": len(executed_commands),
        "total_pivot_files": len(pivot_files),
        "malicious_iocs_found": malicious_iocs,
        "details": aggregated_results
    }

    summary_file = os.path.join(output_dir, "pivot_summary.json")
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=4, ensure_ascii=False)

    return summary
