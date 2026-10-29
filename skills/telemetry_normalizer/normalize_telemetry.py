#!/usr/bin/env python3
"""
Telemetry Normalizer — Project Skill
Chuyển đổi đa nguồn Telemetry từ data/logs_example sang Standard JSON mảng hợp lệ [ {...} ]
tuân thủ 100% cấu trúc Wazuh Document Schema (_source: {timestamp, rule, agent, data}).
"""

import os
import sys
import re
import json
import argparse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

# Cấu hình UTF-8 cho Windows console
if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

def normalize_pfsense_line(raw_line: str) -> Optional[Dict[str, Any]]:
    """
    Chuẩn hóa một dòng log pfSense filterlog sang Wazuh Document.
    Hỗ trợ cả RFC 5424 Syslog (<134>1 ...) và BSD Syslog (Jul 3 19:10:14 pfSense ...).
    Ánh xạ Rule ID 87701 (drop/block) và 87700 (pass) theo 0540-pfsense_rules.xml.
    """
    if not raw_line or "filterlog" not in raw_line:
        return None

    line = raw_line.strip()
    
    # 1. Trích xuất phần CSV sau 'filterlog:' hoặc sau '-'
    csv_part = None
    if "filterlog:" in line:
        csv_part = line.split("filterlog:", 1)[1].strip()
    elif "filterlog" in line:
        m = re.search(r'filterlog(?:\s+\d+\s+-\s+-|\s+-\s+-|\s+\[\d+\]:?)\s+(.*)', line)
        if m:
            csv_part = m.group(1).strip()
    
    if not csv_part:
        # Fallback tìm kiếm chuỗi bắt đầu bằng các số nguyên tắc CSV của Netgate
        parts = line.split()
        for p in parts:
            if re.match(r'^\d+,,,', p):
                csv_part = line[line.find(p):].strip()
                break

    if not csv_part:
        return None

    tokens = [t.strip() for t in csv_part.split(",")]
    if len(tokens) < 18:
        return None

    try:
        # Cấu trúc Netgate pfSense filterlog:
        # 0: rule_number, 1: subrule, 2: anchor, 3: tracker, 4: interface,
        # 5: reason, 6: action (block/pass), 7: direction (in/out), 8: ip_version (4/6)
        action = tokens[6].lower() if len(tokens) > 6 else "block"
        interface = tokens[4] if len(tokens) > 4 else "em0"
        direction = tokens[7] if len(tokens) > 7 else "in"
        ip_ver = tokens[8] if len(tokens) > 8 else "4"

        # Với IPv4:
        # 16: protocol (tcp, udp, icmp...), 18: srcip, 19: dstip
        protocol = tokens[16].lower() if len(tokens) > 16 else "tcp"
        srcip = tokens[18] if len(tokens) > 18 else "0.0.0.0"
        dstip = tokens[19] if len(tokens) > 19 else "0.0.0.0"
        
        srcport = None
        dstport = None
        if len(tokens) > 20 and tokens[20].isdigit():
            srcport = int(tokens[20])
        if len(tokens) > 21 and tokens[21].isdigit():
            dstport = int(tokens[21])

        is_block = (action == "block")
        rule_id = "87701" if is_block else "87700"
        rule_level = 5 if is_block else 0
        rule_desc = "pfSense firewall drop event." if is_block else "pfSense firewall pass event."

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": {
                "id": "000",
                "name": "pfsense-firewall",
                "ip": "127.0.0.1"
            },
            "rule": {
                "id": rule_id,
                "level": rule_level,
                "description": rule_desc,
                "groups": ["firewall_block", "pfsense"] if is_block else ["pfsense"],
                "mitre": {"id": "T1110"} if is_block else {}
            },
            "data": {
                "action": action,
                "interface": interface,
                "direction": direction,
                "srcip": srcip,
                "dstip": dstip,
                "srcport": srcport,
                "dstport": dstport,
                "protocol": protocol
            }
        }
    except Exception:
        return None

def normalize_linux_auth_line(raw_line: str) -> Optional[Dict[str, Any]]:
    """
    Chuẩn hóa log SSH Linux brute-force sang Wazuh Rule ID 5710.
    """
    if not raw_line or ("Failed password" not in raw_line and "authentication failure" not in raw_line):
        return None

    line = raw_line.strip()
    # Mẫu SSH failed password
    m = re.search(r'Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)', line)
    if m:
        user, srcip, port = m.group(1), m.group(2), int(m.group(3))
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": {
                "id": "002",
                "name": "linux-host",
                "ip": "192.168.1.10"
            },
            "rule": {
                "id": "5710",
                "level": 5,
                "description": "sshd: Attempt to login using a non-existent user or failed password.",
                "groups": ["syslog", "sshd", "authentication_failed"],
                "mitre": {"id": "T1110"}
            },
            "data": {
                "srcip": srcip,
                "srcuser": user,
                "srcport": port,
                "system_name": "linux-host"
            }
        }
    return None

def normalize_zeek_line(raw_line: str, headers: List[str], log_type: str = "conn") -> Optional[Dict[str, Any]]:
    """
    Chuẩn hóa một dòng log Zeek TSV sang Wazuh Document.
    """
    if not raw_line or raw_line.startswith("#"):
        return None

    tokens = raw_line.strip().split("\t")
    if len(tokens) < len(headers):
        return None

    row = dict(zip(headers, tokens))
    
    srcip = row.get("id.orig_h") or row.get("src")
    dstip = row.get("id.resp_h") or row.get("dst")
    srcport = int(row["id.orig_p"]) if row.get("id.orig_p", "").isdigit() else None
    dstport = int(row["id.resp_p"]) if row.get("id.resp_p", "").isdigit() else None
    proto = row.get("proto") or "tcp"
    service = row.get("service") or (row.get("app") if row.get("app") != "-" else None)

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent": {
            "id": "003",
            "name": "zeek-sensor",
            "ip": "192.168.1.5"
        },
        "rule": {
            "id": "87600",
            "level": 3,
            "description": f"Zeek network flow event: {log_type}.",
            "groups": ["zeek", "network_stream"]
        },
        "data": {
            "srcip": srcip,
            "dstip": dstip,
            "srcport": srcport,
            "dstport": dstport,
            "protocol": proto,
            "service": service,
            "conn_state": row.get("conn_state")
        }
    }

def normalize_suricata_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Chuẩn hóa Suricata EVE Alert sang Wazuh Document.
    Hỗ trợ cả Suricata EVE thuần JSON lẫn log EVE được Splunk bọc trong result.
    """
    # 1. Unwrap lớp bọc Splunk nếu có
    if "result" in event and isinstance(event["result"], dict):
        event = event["result"]
    elif "preview" in event and "_raw" in event:
        try:
            raw_obj = json.loads(event["_raw"])
            if isinstance(raw_obj, dict):
                event = raw_obj
        except Exception:
            pass

    alert_info = event.get("alert", {})
    if (not alert_info or not isinstance(alert_info, dict)) and isinstance(event.get("_raw"), str):
        try:
            raw_obj = json.loads(event["_raw"])
            if isinstance(raw_obj, dict):
                alert_info = raw_obj.get("alert", {})
                if not event.get("src_ip"):
                    event["src_ip"] = raw_obj.get("src_ip")
                if not event.get("dest_ip"):
                    event["dest_ip"] = raw_obj.get("dest_ip")
                if not event.get("src_port"):
                    event["src_port"] = raw_obj.get("src_port")
                if not event.get("dest_port"):
                    event["dest_port"] = raw_obj.get("dest_port")
                if not event.get("proto"):
                    event["proto"] = raw_obj.get("proto")
        except Exception:
            pass

    src_ip = event.get("src_ip") or event.get("srcip")
    dst_ip = event.get("dest_ip") or event.get("dstip")
    src_port = event.get("src_port") or event.get("srcport")
    dst_port = event.get("dest_port") or event.get("dstport")
    proto = (event.get("proto") or event.get("protocol") or "TCP").lower()

    return {
        "timestamp": event.get("timestamp") or event.get("_time") or datetime.now(timezone.utc).isoformat(),
        "agent": {
            "id": "004",
            "name": "suricata-ids",
            "ip": "192.168.1.1"
        },
        "rule": {
            "id": str(alert_info.get("signature_id", "86600")),
            "level": alert_info.get("severity", 3),
            "description": alert_info.get("signature", "Suricata IDS Alert event."),
            "groups": ["ids", "suricata"],
            "mitre": {"id": "T1190"}
        },
        "data": {
            "srcip": src_ip,
            "dstip": dst_ip,
            "srcport": src_port,
            "dstport": dst_port,
            "protocol": proto,
            "alert": alert_info
        }
    }

def normalize_mordor_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Chuẩn hóa một bản ghi Windows Mordor / Sysmon sang Wazuh Document.
    """
    event_id = event.get("EventID") or event.get("event_id") or 1
    event_data = event.get("EventData") or event.get("event_data") or event

    return {
        "timestamp": event.get("UtcTime") or event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "agent": {
            "id": "005",
            "name": "windows-workstation",
            "ip": "192.168.250.70"
        },
        "rule": {
            "id": f"080{event_id}" if int(event_id) < 10 else f"08{event_id}",
            "level": 6,
            "description": f"Windows Sysmon Event ID {event_id} execution.",
            "groups": ["windows", "sysmon"],
            "mitre": {"id": "T1059.001" if event_id == 4104 else "T1059"}
        },
        "data": {
            "win": {
                "system": {
                    "eventID": event_id
                },
                "eventdata": event_data
            }
        }
    }

def normalize_evtx_file(evtx_path: str, max_records: int = 50) -> List[Dict[str, Any]]:
    """
    Bóc tách nhị phân file .evtx sang danh sách Wazuh Document bằng python-evtx.
    """
    records = []
    try:
        import Evtx.Evtx as evtx
        with evtx.Evtx(evtx_path) as log:
            for i, record in enumerate(log.records()):
                if i >= max_records:
                    break
                try:
                    xml_str = record.xml()
                    # Parse xml đơn giản để lấy EventID và EventData
                    root = ET.fromstring(xml_str)
                    ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
                    
                    eid_elem = root.find('.//ns:EventID', ns)
                    eid = int(eid_elem.text) if eid_elem is not None and eid_elem.text else 1
                    
                    eventdata = {}
                    for data_elem in root.findall('.//ns:EventData/ns:Data', ns):
                        name = data_elem.attrib.get('Name')
                        val = data_elem.text
                        if name:
                            eventdata[name] = val

                    time_elem = root.find('.//ns:TimeCreated', ns)
                    time_created = time_elem.attrib.get('SystemTime') if time_elem is not None else datetime.now(timezone.utc).isoformat()

                    records.append({
                        "timestamp": time_created,
                        "agent": {
                            "id": "006",
                            "name": "windows-target",
                            "ip": "192.168.250.70"
                        },
                        "rule": {
                            "id": f"090{eid}",
                            "level": 6,
                            "description": f"Windows Security Event ID {eid}.",
                            "groups": ["windows", "evtx"]
                        },
                        "data": {
                            "win": {
                                "system": {"eventID": eid},
                                "eventdata": eventdata
                            }
                        }
                    })
                except Exception:
                    continue
    except Exception as e:
        print(f"[!] Bỏ qua file .evtx lỗi ({os.path.basename(evtx_path)}): {e}")
    return records

def save_as_standard_json(records: List[Dict[str, Any]], output_path: str) -> bool:
    """
    Lưu danh sách bản ghi ra định dạng Standard JSON (Mảng JSON [ {...}, ... ]).
    Tuyệt đối không lưu NDJSON.
    """
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)
    return True

def convert_all_telemetry(input_dir: str = "data/logs_example", output_dir: str = "data/logs_json"):
    """
    Thực hiện chuyển đổi toàn bộ 6 nguồn log mẫu sang Standard JSON chuẩn Wazuh Schema.
    """
    print("=" * 70)
    print("🔄 BẮT ĐẦU CHUẨN HÓA TELEMETRY SANG STANDARD JSON (WAZUH SCHEMA)")
    print(f"[*] Thư mục nguồn: {input_dir}")
    print(f"[*] Thư mục đích:   {output_dir}")
    print("=" * 70)

    os.makedirs(output_dir, exist_ok=True)
    summary = {}

    # 1. Chuẩn hóa pfSense
    pfsense_file = os.path.join(input_dir, "02_network_telemetry", "pfsense", "pfsense_filterlog.log")
    if os.path.exists(pfsense_file):
        pfsense_docs = []
        with open(pfsense_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                doc = normalize_pfsense_line(line)
                if doc:
                    pfsense_docs.append(doc)
        out_pfsense = os.path.join(output_dir, "pfsense_standard.json")
        save_as_standard_json(pfsense_docs, out_pfsense)
        summary["pfSense Firewall"] = {"count": len(pfsense_docs), "file": out_pfsense}
        print(f"[+] pfSense: Đã chuyển đổi {len(pfsense_docs)} bản ghi -> {out_pfsense}")

    # 2. Chuẩn hóa Linux Auth
    linux_file = os.path.join(input_dir, "01_host_telemetry", "linux_system", "auth_sshd.log")
    if os.path.exists(linux_file):
        linux_docs = []
        with open(linux_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                doc = normalize_linux_auth_line(line)
                if doc:
                    linux_docs.append(doc)
        out_linux = os.path.join(output_dir, "linux_auth_standard.json")
        save_as_standard_json(linux_docs, out_linux)
        summary["Linux Auth"] = {"count": len(linux_docs), "file": out_linux}
        print(f"[+] Linux Auth: Đã chuyển đổi {len(linux_docs)} bản ghi -> {out_linux}")

    # 3. Chuẩn hóa Zeek Network (conn.log & http.log)
    zeek_dir = os.path.join(input_dir, "02_network_telemetry", "zeek_ctu13")
    if os.path.exists(zeek_dir):
        zeek_docs = []
        for zf in ["http.log", "conn.log", "dns.log"]:
            zpath = os.path.join(zeek_dir, zf)
            if not os.path.exists(zpath):
                continue
            headers = []
            with open(zpath, "r", encoding="utf-8", errors="ignore") as f:
                for i, line in enumerate(f):
                    if i > 500:  # Lấy lát cắt chuẩn 500 bản ghi mỗi file để đảm bảo Standard JSON gọn gàng
                        break
                    line_s = line.strip()
                    if line_s.startswith("#fields"):
                        headers = line_s.split("\t")[1:]
                        continue
                    if headers and not line_s.startswith("#"):
                        doc = normalize_zeek_line(line_s, headers, log_type=zf.replace(".log", ""))
                        if doc:
                            zeek_docs.append(doc)
        out_zeek = os.path.join(output_dir, "zeek_flows_standard.json")
        save_as_standard_json(zeek_docs, out_zeek)
        summary["Zeek Network"] = {"count": len(zeek_docs), "file": out_zeek}
        print(f"[+] Zeek Network: Đã chuyển đổi {len(zeek_docs)} bản ghi -> {out_zeek}")

    # 4. Chuẩn hóa Suricata IDS
    suri_file = os.path.join(input_dir, "02_network_telemetry", "suricata_ids", "eve_alerts_sample.json")
    suri_docs = []
    if os.path.exists(suri_file):
        with open(suri_file, "r", encoding="utf-8", errors="ignore") as f:
            for i, line in enumerate(f):
                line_s = line.strip()
                if not line_s:
                    continue
                try:
                    ev = json.loads(line_s)
                    doc = normalize_suricata_event(ev)
                    suri_docs.append(doc)
                except Exception:
                    pass
    if suri_docs:
        out_suri = os.path.join(output_dir, "suricata_alerts_standard.json")
        save_as_standard_json(suri_docs, out_suri)
        summary["Suricata IDS"] = {"count": len(suri_docs), "file": out_suri}
        print(f"[+] Suricata IDS: Đã chuyển đổi {len(suri_docs)} bản ghi -> {out_suri}")

    # 5. Chuẩn hóa Windows Mordor Sysmon & PowerShell EID 4104
    mordor_dir = os.path.normpath(os.path.join(input_dir, "01_host_telemetry", "windows_mordor"))
    mordor_docs = []
    if os.path.exists(mordor_dir):
        for fname in os.listdir(mordor_dir):
            if fname.endswith((".json", ".ndjson")):
                fpath = os.path.normpath(os.path.join(mordor_dir, fname))
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        for i, line in enumerate(f):
                            if i >= 100:  # Lấy tối đa 100 bản ghi mỗi file để giữ JSON gọn gàng
                                break
                            line_s = line.strip()
                            if not line_s:
                                continue
                            try:
                                ev = json.loads(line_s)
                                doc = normalize_mordor_event(ev)
                                mordor_docs.append(doc)
                            except Exception:
                                pass
                except Exception:
                    pass
    out_mordor = os.path.normpath(os.path.join(output_dir, "mordor_sysmon_standard.json"))
    save_as_standard_json(mordor_docs, out_mordor)
    summary["Windows Mordor"] = {"count": len(mordor_docs), "file": out_mordor}
    print(f"[+] Windows Mordor: Đã chuyển đổi {len(mordor_docs)} bản ghi -> {out_mordor}")

    # 6. Chuẩn hóa Windows EVTX (Lấy mẫu đại diện các file Attack)
    evtx_dir = os.path.join(input_dir, "01_host_telemetry", "windows_evtx")
    evtx_docs = []
    if os.path.exists(evtx_dir):
        count = 0
        for root, dirs, files in os.walk(evtx_dir):
            for f in files:
                if f.endswith(".evtx") and count < 10:
                    evtx_path = os.path.join(root, f)
                    parsed = normalize_evtx_file(evtx_path, max_records=20)
                    evtx_docs.extend(parsed)
                    count += 1
    out_evtx = os.path.join(output_dir, "windows_evtx_standard.json")
    save_as_standard_json(evtx_docs, out_evtx)
    summary["Windows EVTX"] = {"count": len(evtx_docs), "file": out_evtx}
    print(f"[+] Windows EVTX: Đã chuyển đổi {len(evtx_docs)} bản ghi -> {out_evtx}")

    print("\n" + "=" * 70)
    print("✅ HOÀN TẤT CHUẨN HÓA 6 DANH MỤC TELEMETRY SANG STANDARD JSON!")
    for k, v in summary.items():
        print(f"[*] {k:<20}: {v['count']} records -> {v['file']}")
    print("=" * 70)

def main():
    parser = argparse.ArgumentParser(description="Telemetry Normalizer to Standard Wazuh JSON")
    parser.add_argument("--input", default="data/logs_example", help="Path to logs_example directory")
    parser.add_argument("--output", default="data/logs_json", help="Path to output standard JSON directory")
    args = parser.parse_args()

    convert_all_telemetry(args.input, args.output)

if __name__ == "__main__":
    main()
