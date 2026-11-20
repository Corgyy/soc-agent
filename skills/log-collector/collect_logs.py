import argparse
import json
import os
import re
import subprocess
import base64
from datetime import datetime, timedelta, timezone
from collections import Counter

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from orchestrator.evidence import normalize_event

# Khởi tạo LolbasProvider từ tri thức chuẩn hóa
try:
    from orchestrator.lolbas_provider import LolbasProvider
    _lolbas_provider = LolbasProvider()
except Exception:
    _lolbas_provider = None

def load_config():
    config_path = "config.json"
    defaults = {
        "suspicious_keywords": [
            "powershell", "cmd.exe", "certutil", "rundll32", "regsvr32", "wscript", 
            "schtasks", "wmic", "bitsadmin", "net.exe", "whoami", "tasklist", "vssadmin"
        ],
        "default_sysmon": "./data/sysmon_logs_botsv1.json",
        "default_output": "./reports/log_collector_result.json"
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                cfg = json.load(f)
                rdir = cfg.get("default_paths", {}).get("reports_dir", "./reports")
                return {
                    "suspicious_keywords": cfg.get("suspicious_keywords", defaults["suspicious_keywords"]),
                    "default_sysmon": cfg.get("default_paths", {}).get("sysmon", defaults["default_sysmon"]),
                    "default_output": os.path.join(rdir, "log_collector_result.json")
                }
        except Exception:
            return defaults
    return defaults

_CONFIG = load_config()
SUSPICIOUS_KEYWORDS = _CONFIG.get("suspicious_keywords", [])

def decode_powershell(command):
    """Phát hiện và giải mã PowerShell Base64 EncodedCommand."""
    if not command or not isinstance(command, str): return None
    # Tìm các flag phổ biến của PowerShell encoded command
    pattern = r'-(?:enc|encodedcommand|e|ec)\s+([A-Za-z0-9+/=]+)'
    match = re.search(pattern, command, re.IGNORECASE)
    if match:
        try:
            b64_str = match.group(1)
            decoded_bytes = base64.b64decode(b64_str)
            # PowerShell sử dụng UTF-16LE cho EncodedCommand
            decoded_text = decoded_bytes.decode('utf-16-le')
            return decoded_text
        except Exception:
            pass
    return None

def parse_time(value):
    if not value: return None
    value = str(value).strip().replace("Z", "+00:00")
    if len(value) > 5 and (value[-5] in ['+', '-']) and value[-3] != ':':
        value = value[:-2] + ":" + value[-2:]
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo: return dt.astimezone(timezone.utc)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        for fmt in ["%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"]:
            try:
                dt = datetime.strptime(value[:26] if '.' in value else value[:19], fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError: continue
    return None

def get_filtered_lines(file_path, keywords):
    try:
        normalized_path = os.path.normpath(file_path)
        if os.name == 'nt':
            # Windows: Dùng findstr /I /C:"kw1" /C:"kw2" ...
            chunk_size = 15
            for i in range(0, len(keywords), chunk_size):
                chunk = keywords[i:i + chunk_size]
                cmd = ["findstr", "/I"]
                for kw in chunk:
                    cmd.extend(["/C:" + kw])
                cmd.append(normalized_path)
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding='utf-8', errors='ignore')
                for line in proc.stdout: yield line
                proc.wait()
        else:
            # Linux/macOS: Dùng grep
            pattern = "|".join([re.escape(k) for k in keywords])
            cmd = ["grep", "-i", "-E", pattern, file_path]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding='utf-8', errors='ignore')
            for line in proc.stdout: yield line
            proc.wait()
        return
    except Exception: pass

    if os.path.exists(file_path):
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if any(k.lower() in line.lower() for k in keywords): yield line

def get_records(file_path, keywords):
    """
    Nạp dữ liệu hỗ trợ cả Standard JSON Array lẫn NDJSON.
    Giữ 100% khả năng lọc nhanh cho tệp lớn.
    """
    if not os.path.exists(file_path):
        return

    first_char = ""
    file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            s = line.strip()
            if s:
                first_char = s[0]
                break

    # Nếu là Standard JSON Array (< 50MB)
    if first_char == '[' and file_size_mb < 50:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                docs = json.load(f)
                if isinstance(docs, list):
                    for doc in docs:
                        yield doc
                    return
        except Exception:
            pass

    # NDJSON hoặc File lớn: Dùng get_filtered_lines nguyên bản
    for line in get_filtered_lines(file_path, keywords):
        try:
            yield json.loads(line)
        except Exception:
            continue

def collect_logs(dest_ip, target_timestamp, window_minutes=5, input_file="./data/sysmon_logs_botsv1.json"):
    if not os.path.exists(input_file): return {"error": f"File {input_file} not found"}

    target_time = parse_time(target_timestamp)
    time_filtering = target_time is not None
    if time_filtering:
        start_window = target_time - timedelta(minutes=window_minutes)
        end_window = target_time + timedelta(minutes=window_minutes)
        time_win_str = f"{start_window} to {end_window}"
    else:
        time_win_str = "All Time"

    result = {
        "victim_ip": dest_ip,
        "time_window": time_win_str,
        "event_id_counter": Counter(),
        "suspicious_processes": [],
        "suspicious_commands": [],
        "network_connections": [],
        "file_creation_events": [],
        "registry_persistence": [],
        "wmi_persistence": [],
        "auth_anomalies": [],
        "hash_evidence": [],
        "unique_external_ips": set(),
        "all_hashes": set()
    }

    # Bổ sung từ khóa phát hiện Registry/WMI Persistence
    PERSISTENCE_KWS = ["CurrentVersion\\Run", "CurrentVersion\\Windows\\AppInit_DLLs", "WmiEvent", "ActiveScriptEventConsumer", "CommandLineEventConsumer"]
    SEARCH_KWS = list(set([dest_ip] + SUSPICIOUS_KEYWORDS + PERSISTENCE_KWS))

    for record in get_records(input_file, SEARCH_KWS):
        try:
            if isinstance(record.get('data'), dict) or '_source' in record:
                record = normalize_event(record)
            data = record.get('result', record)
            # Hỗ trợ cấu trúc lồng của Wazuh
            if isinstance(record, dict) and 'data' in record and isinstance(record['data'], dict):
                data = dict(record['data'])
            
            win_data = data.get('win', {}) if isinstance(data, dict) else {}
            win_evdata = win_data.get('eventdata', {}) if isinstance(win_data, dict) else {}
            win_sys = win_data.get('system', {}) if isinstance(win_data, dict) else {}

            # Extract fields from XML if necessary (Splunk BOTSv1 Fallback)
            raw = data.get('_raw') if isinstance(data, dict) else None
            if raw and isinstance(raw, str):
                if raw.strip().startswith('{'):
                    try: data.update(json.loads(raw))
                    except json.JSONDecodeError: pass
                elif '<Event' in raw:
                    # Normalize escaped slashes often found in JSON-wrapped XML
                    raw_norm = raw.replace('\\/', '/')
                    
                    # Extract EventID
                    eid_match = re.search(r'<EventID>(.*?)</EventID>', raw_norm)
                    if eid_match: data['EventID'] = eid_match.group(1)
                    
                    # Extract EventData fields (Expanded for Persistence)
                    fields = ['UtcTime', 'Image', 'CommandLine', 'User', 'SourceIp', 'DestinationIp', 'DestinationPort', 
                              'Hashes', 'TargetFilename', 'ParentImage', 'ParentCommandLine', 'TargetObject', 'Details', 
                              'EventType', 'EventNamespace', 'Name', 'Query']
                    for field in fields:
                        f_match = re.search(f"<Data Name='{field}'>(.*?)</Data>", raw_norm)
                        if f_match: data[field] = f_match.group(1)

            # Map trường Wazuh vào data nếu thiếu
            if win_evdata and isinstance(win_evdata, dict):
                for k, v in win_evdata.items():
                    if k not in data or not data[k]:
                        data[k] = v
            if win_sys.get('eventID') and ('EventID' not in data or not data['EventID']):
                data['EventID'] = str(win_sys['eventID'])

            ts_str = (
                data.get('UtcTime') or data.get('TimeCreated') or 
                data.get('timestamp') or data.get('_time') or record.get('timestamp')
            )
            if not ts_str: continue
            curr_time = parse_time(ts_str)
            if time_filtering:
                if not curr_time or not (start_window <= curr_time <= end_window): continue

            # Linux Host Auth / SSH Anomaly (Zero-Hardcode: Generic User + Metric-driven severity)
            user_val = data.get('srcuser') or data.get('dstuser') or data.get('user')
            srcip_val = data.get('srcip')
            rule_level = record.get('rule', {}).get('level', 0) if isinstance(record.get('rule'), dict) else 0
            if user_val and (rule_level >= 4 or data.get('action') in ['failed', 'block']):
                result["auth_anomalies"].append({
                    "time": ts_str,
                    "user": user_val,
                    "src_ip": srcip_val,
                    "rule_level": rule_level,
                    "description": record.get('rule', {}).get('description', '') if isinstance(record.get('rule'), dict) else ''
                })

            eid = str(data.get('EventID') or data.get('EventCode', ''))
            if eid:
                result["event_id_counter"][eid] += 1

            # Common hash extraction for all events
            hashes = data.get('Hashes', '')
            if hashes:
                h_dict = {h.split('=')[0]: h.split('=')[1] for h in hashes.split(',') if '=' in h}
                for h_val in h_dict.values():
                    result["all_hashes"].add(h_val)

            if eid == '1':
                cmd_line = data.get('CommandLine', '')
                cmd_line_low = cmd_line.lower()
                image = data.get('Image', '')
                image_low = image.lower()
                parent_image = data.get('ParentImage', '')
                parent_image_low = parent_image.lower()
                parent_cmd = data.get('ParentCommandLine', '').lower()
                
                # 1. Đối soát tri thức LOLBAS để trích xuất ngữ cảnh chi tiết (Category, MitreID, Usecase)
                lol_info = _lolbas_provider.lookup(image, cmd_line) if _lolbas_provider else None
                
                # 2. Phát hiện theo Hành vi: Cha là Web/Service, Thư mục thực thi nhạy cảm, hoặc Cờ giải mã
                is_web_parent = any(srv in parent_image_low for srv in ["w3wp", "nginx", "apache", "httpd", "php", "tomcat", "sqlservr"])
                is_temp_path = any(tp in image_low for tp in ["\\temp\\", "\\appdata\\", "\\users\\public\\"])
                has_suspicious_kw = any(kw in cmd_line_low or kw in image_low or kw in parent_image_low or kw in parent_cmd for kw in SUSPICIOUS_KEYWORDS)
                
                if lol_info or is_web_parent or is_temp_path or has_suspicious_kw:
                    # Smart PowerShell Decoding
                    decoded = decode_powershell(data.get('CommandLine'))
                    
                    # Extract hashes for the process entry
                    h_dict = {}
                    if hashes:
                        h_dict = {h.split('=')[0]: h.split('=')[1] for h in hashes.split(',') if '=' in h}
                        
                    ev = {
                        "time": ts_str, 
                        "image": data.get('Image'), 
                        "command_line": data.get('CommandLine'), 
                        "user": data.get('User'), 
                        "parent_image": data.get('ParentImage'),
                        "decoded_command": decoded,
                        "hashes": h_dict
                    }
                    ev.update({"process_guid": data.get("ProcessGuid"),
                               "parent_process_guid": data.get("ParentProcessGuid"),
                               "evidence_ref": record.get("_evidence"),
                               "integrity_level": data.get("IntegrityLevel")})
                    if lol_info:
                        ev["is_lolbin"] = True
                        ev["lolbas_category"] = lol_info.get("primary_category")
                        ev["mitre_id"] = lol_info.get("primary_mitre_id")
                        ev["lolbas_usecase"] = lol_info.get("primary_usecase")
                        ev["lolbas_hypothesis"] = lol_info.get("hypothesis")
                        
                    result["suspicious_processes"].append(ev)
                    result["suspicious_commands"].append(ev)
                    if h_dict:
                        result["hash_evidence"].append({"image": data.get('Image'), "hashes": h_dict})
            
            elif eid == '3':
                src_ip = data.get('SourceIp')
                dst_ip_val = data.get('DestinationIp')
                agent_ip = record.get('agent', {}).get('ip')
                if src_ip == dest_ip or dst_ip_val == dest_ip or agent_ip == dest_ip or not dest_ip:
                    result["network_connections"].append({
                        "time": ts_str, 
                        "image": data.get('Image'), 
                        "destination_ip": dst_ip_val, 
                        "destination_port": data.get('DestinationPort')
                    })
                    other_ip = dst_ip_val if dst_ip_val != dest_ip else src_ip
                    if other_ip and other_ip != dest_ip:
                        result["unique_external_ips"].add(other_ip)

            elif eid == '11':
                result["file_creation_events"].append({"time": ts_str, "image": data.get('Image'), "target_filename": data.get('TargetFilename'), "user": data.get('User')})

            elif eid in ['12', '13', '14']:
                # Registry Persistence
                target_obj = data.get('TargetObject', '')
                if any(kw in target_obj for kw in ["CurrentVersion\\Run", "CurrentVersion\\Windows\\AppInit_DLLs"]):
                    result["registry_persistence"].append({
                        "time": ts_str, "event": eid, "image": data.get('Image'), 
                        "target_object": target_obj, "details": data.get('Details')
                    })

            elif eid in ['19', '20', '21']:
                # WMI Persistence
                result["wmi_persistence"].append({
                    "time": ts_str, "event": eid, "name": data.get('Name'), 
                    "query": data.get('Query'), "operation": data.get('EventType')
                })

        except Exception: continue

    def _score_proc(p):
        cmd = str(p.get("command_line") or "").lower()
        s = 0
        if p.get("decoded_command"): s += 100
        if p.get("is_lolbin"): s += 50
        attack_terms = ["mshta", "whoami", "net user", "net1 user", "net accounts", "net localgroup",
                        "dir c:\\", "findstr", "curl", "wget", "mimikatz", "bypass", "-enc",
                        "downloadstring", "invoke-", "rundll32.exe", "securitypatch", ".hta", "powershell"]
        if any(term in cmd for term in attack_terms): s += 80
        benign_terms = ["resume-vm-default.bat", "gpupdate.exe", "pcasvc.dll", "pushtoinstall",
                        "wuauserv", "onedrivestandaloneupdater", "pcawallpaperappdetect", "startupscan.dll"]
        if any(term in cmd for term in benign_terms): s -= 60
        return s

    result["suspicious_processes"].sort(key=_score_proc, reverse=True)
    result["suspicious_commands"].sort(key=_score_proc, reverse=True)

    result["event_id_counter"] = dict(result["event_id_counter"])
    result["unique_external_ips"] = [ip for ip in result["unique_external_ips"]]
    result["all_hashes"] = [h for h in result["all_hashes"]]
    result["risk_level"] = "high" if result["suspicious_commands"] or result["file_creation_events"] or result["registry_persistence"] or result["wmi_persistence"] or result["auth_anomalies"] else "low"
    return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Collect Log Evidence (Grep-First & Wazuh JSON)")
    parser.add_argument("--dest-ip", required=True)
    parser.add_argument("--target-timestamp", default="None")
    parser.add_argument("--window", type=int, default=5)
    parser.add_argument("--input-file", default=_CONFIG.get("default_sysmon", "./data/sysmon_logs_botsv1.json"))
    parser.add_argument("--output-file", default=_CONFIG.get("default_output", "./reports/log_collector_result.json"))
    
    args = parser.parse_args()
    res = collect_logs(args.dest_ip, args.target_timestamp, args.window, args.input_file)
    os.makedirs(os.path.dirname(os.path.abspath(args.output_file)), exist_ok=True)
    with open(args.output_file, 'w', encoding='utf-8') as f: json.dump(res, f, indent=2)
    print(f"Log collection complete. Results saved to {args.output_file}")
