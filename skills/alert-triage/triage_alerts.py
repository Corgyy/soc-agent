import argparse
import json
import os
import ipaddress
from collections import Counter
from datetime import datetime, timezone

def is_noise_ip(ip_str):
    if not ip_str: return True
    clean = str(ip_str).split(':')[0].strip()
    if clean in ("0.0.0.0", "255.255.255.255", "255.255.255.0", "127.0.0.1", "::1"): return True
    try:
        ip = ipaddress.ip_address(clean)
        return ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
    except ValueError:
        return True

def is_private_ip(ip_str):
    """Kiểm tra IP có thuộc dải Private (RFC1918) hay không."""
    if not ip_str or is_noise_ip(ip_str): return False
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
        return ip.is_private
    except ValueError:
        return False

def is_public_ip(ip_str):
    """Kiểm tra IP có phải là Public Internet IP hay không."""
    if not ip_str or is_noise_ip(ip_str): return False
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return False

def parse_time(value):
    """Hàm chuẩn hóa thời gian về dạng datetime object - Hỗ trợ múi giờ UTC."""
    if not value:
        return None
    value = str(value).strip().replace("Z", "+00:00")
    
    # Hỗ trợ định dạng offset Splunk (+0700 -> +07:00)
    if len(value) > 5 and (value[-5] in ['+', '-']) and value[-3] != ':':
        value = value[:-2] + ":" + value[-2:]
        
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo:
            return dt.astimezone(timezone.utc)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        formats = [
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S"
        ]
        for fmt in formats:
            try:
                dt = datetime.strptime(value[:26] if '.' in value else value[:19], fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None

def search_in_file(file_path, ioc_lower):
    """Tìm kiếm IOC trong file và parse JSON records - Hỗ trợ Standard JSON Array và NDJSON."""
    matches = []
    if not os.path.exists(file_path):
        return matches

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
                        data = doc.get('result', doc)
                        raw = data.get('_raw')
                        if raw and isinstance(raw, str) and raw.strip().startswith('{'):
                            try:
                                data.update(json.loads(raw))
                            except Exception: pass
                        doc_str = json.dumps(data).lower()
                        if ioc_lower in doc_str:
                            matches.append(data)
                    return matches
        except Exception:
            pass

    # NDJSON hoặc File lớn (> 50MB)
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if ioc_lower in line.lower():
                try:
                    record = json.loads(line)
                    data = record.get('result', record)
                    raw = data.get('_raw')
                    if raw and isinstance(raw, str):
                        raw_s = raw.strip()
                        if raw_s.startswith('{'):
                            try:
                                data.update(json.loads(raw_s))
                            except json.JSONDecodeError: pass
                    matches.append(data)
                except json.JSONDecodeError:
                    continue
    return matches

def get_file_timerange(file_path):
    """Lấy mốc thời gian bắt đầu và kết thúc của một file log (Hỗ trợ file cực lớn và chưa sort)."""
    if not os.path.exists(file_path): return None, None
    try:
        first_char = ""
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                s = line.strip()
                if s:
                    first_char = s[0]
                    break
        if first_char == '[' and os.path.getsize(file_path) < 50 * 1024 * 1024:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
                if isinstance(data, list) and data:
                    all_ts = []
                    for item in [data[0], data[-1]]:
                        d = item.get('result', item)
                        w = d.get('data', {}) if isinstance(d.get('data'), dict) else {}
                        ts_str = d.get('timestamp') or d.get('_time') or d.get('UtcTime') or w.get('timestamp')
                        ts = parse_time(ts_str)
                        if ts: all_ts.append(ts)
                    if len(all_ts) == 2:
                        return min(all_ts), max(all_ts)
                    elif len(all_ts) == 1:
                        return all_ts[0], all_ts[0]
    except Exception:
        pass

    first_ts = None
    last_ts = None
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            first_line = f.readline()
            if first_line:
                try:
                    data = json.loads(first_line).get('result', json.loads(first_line))
                    ts_str = data.get('timestamp') or data.get('_time') or data.get('UtcTime')
                    first_ts = parse_time(ts_str)
                except: pass
            
            f.seek(0, os.SEEK_END)
            filesize = f.tell()
            if filesize > 0:
                offset = min(filesize, 4096)
                f.seek(filesize - offset)
                last_chunk = f.read(offset)
                lines = last_chunk.splitlines()
                if lines:
                    for line in reversed(lines):
                        if not line.strip(): continue
                        try:
                            data = json.loads(line).get('result', json.loads(line))
                            ts_str = data.get('timestamp') or data.get('_time') or data.get('UtcTime')
                            last_ts = parse_time(ts_str)
                            if last_ts: break
                        except: continue
    except Exception: pass
    
    if not first_ts or not last_ts: return first_ts, last_ts
    return min(first_ts, last_ts), max(first_ts, last_ts)

def triage(ioc, alert_file, sysmon_file, output_file="./reports/triage_context.json"):
    """
    Hàm phân tích sàng lọc cảnh báo Triage hỗ trợ cả chạy module trực tiếp lẫn CLI.
    Tích hợp thuật toán RFC1918 chống đảo ngược vai trò Attacker/Victim khi có C2 Outbound.
    """
    ioc_clean = str(ioc).strip()
    ioc_lower = ioc_clean.lower()
    
    # BƯỚC 1: Tìm trong Alert File
    matched_records = search_in_file(alert_file, ioc_lower)
    source_used = "Alerts"
    
    # BƯỚC 2: Fallback to Sysmon
    if not matched_records:
        matched_records = search_in_file(sysmon_file, ioc_lower)
        source_used = "Sysmon"

    if not matched_records:
        res = {
            "error": f"No alerts found for IOC '{ioc_clean}'.",
            "source_data": "Sysmon",
            "source_used": "Sysmon",
            "matched_records_count": 0,
            "files_searched": [alert_file, sysmon_file]
        }
        if output_file:
            os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(res, f, indent=2)
        return res

    # BƯỚC 3: Analytics & RFC1918 Role Determination
    src_ips = Counter()
    dest_ips = Counter()
    attacker_votes = Counter()
    victim_votes = Counter()
    signatures = Counter()
    timestamps = []
    warnings = []

    for data in matched_records:
        w_data = data.get('data', {}) if isinstance(data.get('data'), dict) else {}
        win_ev = w_data.get('win', {}).get('eventdata', {}) if isinstance(w_data.get('win'), dict) else {}
        src = data.get('src_ip') or data.get('srcip') or w_data.get('srcip') or w_data.get('src_ip') or data.get('SourceIp') or data.get('src') or win_ev.get('sourceIp') or win_ev.get('SourceIp')
        dst = data.get('dest_ip') or data.get('dstip') or w_data.get('dstip') or w_data.get('dest_ip') or data.get('DestinationIp') or data.get('dest') or win_ev.get('destinationIp') or win_ev.get('DestinationIp')
        agent = data.get('agent', {}) if isinstance(data.get('agent'), dict) else (w_data.get('agent', {}) if isinstance(w_data.get('agent'), dict) else {})
        agent_ip = agent.get('ip')
        
        if src and not is_noise_ip(src): src_ips[src] += 1
        if dst and not is_noise_ip(dst): dest_ips[dst] += 1
        
        # RFC1918 & Endpoint Role Determination:
        # Nếu src là Private và dst là Public -> Outbound C2/Trojan beacon: dst là Attacker/C2, src là Victim.
        # Nếu src là Public và dst là Private -> Inbound Web/SSH exploit: src là Attacker, dst là Victim.
        # Nếu cả 2 đều Private hoặc cả 2 đều Public:
        #   - Nếu src là máy endpoint đang điều tra (hoặc trùng agent.ip) -> Outbound pivot/C2: dst là Attacker/C2, src là Victim.
        #   - Ngược lại: src là Attacker, dst là Victim.
        if src and dst and not is_noise_ip(src) and not is_noise_ip(dst):
            src_is_priv = is_private_ip(src)
            dst_is_priv = is_private_ip(dst)
            if src_is_priv and not dst_is_priv:
                attacker_votes[dst] += 1
                victim_votes[src] += 1
            elif not src_is_priv and dst_is_priv:
                attacker_votes[src] += 1
                victim_votes[dst] += 1
            else:
                is_endpoint_outbound = bool(agent_ip and (agent_ip == ioc_clean or src == agent_ip)) or (src == ioc_clean) or bool(win_ev)
                if is_endpoint_outbound and dst != ioc_clean:
                    attacker_votes[dst] += 1
                    victim_votes[src] += 1
                else:
                    attacker_votes[src] += 1
                    victim_votes[dst] += 1

        sig = "Unknown"
        rule = data.get('rule', {}) if isinstance(data.get('rule'), dict) else {}
        alert = data.get('alert', {}) if isinstance(data.get('alert'), dict) else {}
        if source_used == "Alerts":
            sig = rule.get('description') or alert.get('signature') or data.get('signature') or "Unknown Alert"
        else:
            eid = data.get('EventID') or data.get('EventCode')
            sig = f"Sysmon EID {eid}" if eid else "Host Activity"
        signatures[sig] += 1
            
        ts_str = data.get('timestamp') or data.get('_time') or data.get('@timestamp') or data.get('UtcTime') or w_data.get('timestamp')
        if ts_str:
            ts_obj = parse_time(ts_str)
            if ts_obj: timestamps.append((ts_obj, ts_str))

    # Quyết định vai trò Attacker / Victim
    if is_private_ip(ioc_clean):
        victim_ip = ioc_clean
        attacker_ip = attacker_votes.most_common(1)[0][0] if attacker_votes else (src_ips.most_common(1)[0][0] if src_ips else "Unknown")
    elif is_public_ip(ioc_clean):
        attacker_ip = ioc_clean
        victim_ip = victim_votes.most_common(1)[0][0] if victim_votes else (dest_ips.most_common(1)[0][0] if dest_ips else "Unknown")
    else:
        attacker_ip = attacker_votes.most_common(1)[0][0] if attacker_votes else (src_ips.most_common(1)[0][0] if src_ips else ioc_clean)
        victim_ip = victim_votes.most_common(1)[0][0] if victim_votes else (dest_ips.most_common(1)[0][0] if dest_ips else "Unknown")

    first_seen_str = "Unknown"
    duration_minutes = 0
    recommended_window = 10
    
    if timestamps:
        timestamps.sort(key=lambda x: x[0])
        first_seen_obj = timestamps[0][0]
        first_seen_str = timestamps[0][1]
        duration = timestamps[-1][0] - timestamps[0][0]
        duration_minutes = int(duration.total_seconds() / 60)
        recommended_window = duration_minutes + 10

        # TIME DRIFT DETECTION
        sysmon_min, sysmon_max = get_file_timerange(sysmon_file)
        if sysmon_min and sysmon_max:
            if not (sysmon_min.date() <= first_seen_obj.date() <= sysmon_max.date()):
                warnings.append(f"CRITICAL TIME MISMATCH: Alerts are from {first_seen_obj.date()}, but Sysmon logs cover {sysmon_min.date()} to {sysmon_max.date()}. Log collection will likely return 0 results.")

    if len(matched_records) > 2000:
        warnings.append("High Noise: Too many matches, consider a more specific IOC.")

    top_sigs = [{"signature": k, "count": v} for k, v in signatures.most_common(10)]

    output = {
        "ioc_investigated": ioc_clean,
        "source_data": source_used,
        "source_used": source_used,
        "files_searched": [alert_file] if source_used == "Alerts" else [alert_file, sysmon_file],
        "matched_records_count": len(matched_records),
        "warnings": warnings,
        "inferred_entities": {"attacker_ip": attacker_ip, "victim_ip": victim_ip},
        "timeline": {
            "first_seen": first_seen_str,
            "duration_minutes": duration_minutes,
            "recommended_window_minutes": recommended_window
        },
        "top_signatures": top_sigs,
        "next_steps_guide": {
            "log_collector_args": f"--dest-ip {victim_ip} --target-timestamp \"{first_seen_str}\" --window {recommended_window} --output-file ./reports/log_collector_result.json",
            "network_analyzer_args": f"--src-ip {attacker_ip} --target-timestamp \"{first_seen_str}\" --window {recommended_window} --output-file ./reports/network_analyzer_result.json"
        }
    }
    
    if output_file:
        os.makedirs(os.path.dirname(os.path.abspath(output_file)), exist_ok=True)
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
            
    return output

def load_config():
    config_path = "config.json"
    defaults = {
        "alerts": "./data/alerts_trigger_botsv1.json",
        "sysmon": "./data/sysmon_logs_botsv1.json",
        "output": "./reports/triage_context.json"
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                cfg = json.load(f)
                paths = cfg.get("default_paths", {})
                return {
                    "alerts": paths.get("alerts", defaults["alerts"]),
                    "sysmon": paths.get("sysmon", defaults["sysmon"]),
                    "output": os.path.join(paths.get("reports_dir", "./reports"), "triage_context.json")
                }
        except Exception:
            pass
    return defaults

def main():
    cfg = load_config()
    parser = argparse.ArgumentParser(description="Alert Triage Agent - Step 0 (Standardized Paths)")
    parser.add_argument("--ioc", required=True, help="Indicator of compromise")
    parser.add_argument("--alert-file", default=cfg["alerts"], help="Path to alerts file")
    parser.add_argument("--sysmon-file", default=cfg["sysmon"], help="Path to sysmon file")
    parser.add_argument("--output-file", default=cfg["output"], help="Path to save triage context JSON")
    args = parser.parse_args()

    result = triage(args.ioc, args.alert_file, args.sysmon_file, args.output_file)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
