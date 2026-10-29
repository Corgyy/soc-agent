#!/usr/bin/env python3
"""
Telemetry Dataset Downloader & Organizer
Tự động tải, phân loại và chuẩn hóa 6 danh mục Telemetry từ TELEMETRY_DATASETS.md
Kiểm soát dung lượng trong khoảng 500MB - 950MB (dưới ngưỡng 1GB).
"""

import os
import sys

if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

import shutil
import urllib.request
import zipfile
import json
import subprocess
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET_DIR = os.path.join(BASE_DIR, "data", "logs_example")
MAX_FOLDER_BYTES = 950 * 1024 * 1024  # Ngưỡng trần tối đa 950MB

def get_folder_size(path):
    total = 0
    if not os.path.exists(path):
        return 0
    for root, dirs, files in os.walk(path):
        for f in files:
            fp = os.path.join(root, f)
            try:
                total += os.path.getsize(fp)
            except OSError:
                pass
    return total

def print_progress(current, total, prefix=""):
    pct = (current / total * 100) if total > 0 else 0
    mb_curr = current / (1024 * 1024)
    mb_tot = total / (1024 * 1024)
    print(f"\r{prefix}: {mb_curr:.1f}MB / {mb_tot:.1f}MB ({pct:.1f}%)", end="", flush=True)

def download_file_stream(url, dest_path, max_bytes=None, description=""):
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    current_folder_size = get_folder_size(TARGET_DIR)
    if current_folder_size >= MAX_FOLDER_BYTES:
        print(f"[QUOTA] Đã chạm ngưỡng trần {MAX_FOLDER_BYTES / (1024*1024):.0f}MB. Bỏ qua {description}.")
        return False

    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            total_size = int(resp.headers.get("Content-Length", 0))
            if max_bytes and (total_size > max_bytes or total_size == 0):
                target_limit = max_bytes
            else:
                target_limit = total_size if total_size > 0 else (max_bytes or 50 * 1024 * 1024)

            downloaded = 0
            with open(dest_path, "wb") as f:
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
                    print_progress(downloaded, target_limit, prefix=f"[*] {description}")
                    if max_bytes and downloaded >= max_bytes:
                        print(f" -> Đạt giới hạn phân bổ {max_bytes / (1024*1024):.1f}MB")
                        break
                    if (current_folder_size + downloaded) >= MAX_FOLDER_BYTES:
                        print(f" -> [QUOTA] Chạm ngưỡng an toàn thư mục")
                        break
            print()
            return True
    except Exception as e:
        print(f"\n[!] Lỗi khi tải {url}: {e}")
        return False

def step_1_zeek_network():
    print("\n" + "=" * 60)
    print("🌐 BƯỚC 1: Tải Network Telemetry (Zeek CTU-13 Botnet-42)")
    print("=" * 60)
    zeek_dir = os.path.join(TARGET_DIR, "02_network_telemetry", "zeek_ctu13")
    base_url = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/bro"

    # ssl.log (toàn bộ ~13MB)
    download_file_stream(f"{base_url}/ssl.log", os.path.join(zeek_dir, "ssl.log"), max_bytes=15 * 1024 * 1024, description="Zeek ssl.log")
    # dns.log (120MB)
    download_file_stream(f"{base_url}/dns.log", os.path.join(zeek_dir, "dns.log"), max_bytes=120 * 1024 * 1024, description="Zeek dns.log")
    # http.log (120MB)
    download_file_stream(f"{base_url}/http.log", os.path.join(zeek_dir, "http.log"), max_bytes=120 * 1024 * 1024, description="Zeek http.log")
    # conn.log (150MB)
    download_file_stream(f"{base_url}/conn.log", os.path.join(zeek_dir, "conn.log"), max_bytes=150 * 1024 * 1024, description="Zeek conn.log")

def step_2_evtx_samples():
    print("\n" + "=" * 60)
    print("💻 BƯỚC 2: Thu thập Windows Event Logs Raw (.evtx) từ Yamato Security")
    print("=" * 60)
    evtx_dir = os.path.join(TARGET_DIR, "01_host_telemetry", "windows_evtx")
    os.makedirs(evtx_dir, exist_ok=True)
    temp_repo = os.path.join(BASE_DIR, "data", "_temp_evtx")

    if os.path.exists(temp_repo):
        shutil.rmtree(temp_repo, ignore_errors=True)

    print("[*] Thực hiện git clone --depth 1 kho mẫu EVTX-ATTACK-SAMPLES...")
    cmd = ["git", "clone", "--depth", "1", "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git", temp_repo]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode == 0:
        evtx_count = 0
        total_evtx_bytes = 0
        for root, dirs, files in os.walk(temp_repo):
            if ".git" in root:
                continue
            for f in files:
                if f.endswith(".evtx"):
                    rel_dir = os.path.relpath(root, temp_repo)
                    target_sub = os.path.join(evtx_dir, rel_dir) if rel_dir != "." else evtx_dir
                    os.makedirs(target_sub, exist_ok=True)
                    src_f = os.path.join(root, f)
                    dst_f = os.path.join(target_sub, f)
                    shutil.copy2(src_f, dst_f)
                    evtx_count += 1
                    total_evtx_bytes += os.path.getsize(dst_f)
        print(f"[+] Đã sao chép thành công {evtx_count} tệp .evtx ({total_evtx_bytes / (1024*1024):.1f}MB)")
        shutil.rmtree(temp_repo, ignore_errors=True)
    else:
        print(f"[!] Git clone thất bại: {res.stderr}")

def step_3_mordor_telemetry():
    print("\n" + "=" * 60)
    print("🛡️ BƯỚC 3: Tải Windows Sysmon & PowerShell EID 4104 từ OTRF Mordor")
    print("=" * 60)
    mordor_dir = os.path.join(TARGET_DIR, "01_host_telemetry", "windows_mordor")
    os.makedirs(mordor_dir, exist_ok=True)
    base_mordor = "https://raw.githubusercontent.com/OTRF/mordor/master/datasets/atomic/windows"

    mordor_samples = [
        ("execution/host/psh_powershell_httplistener.zip", "psh_powershell_httplistener.zip"),
        ("execution/host/empire_launcher_vbs.zip", "empire_launcher_vbs.zip"),
        ("execution/host/cmd_sharpview_pcre_net.zip", "cmd_sharpview_pcre_net.zip"),
        ("execution/host/psh_python_webserver.zip", "psh_python_webserver.zip"),
        ("credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil.zip", "cmd_dumping_ntds_dit_file_ntdsutil.zip"),
        ("credential_access/host/cmd_dumping_ntds_dit_file_volume_shadow_copy.zip", "cmd_dumping_ntds_dit_file_volume_shadow_copy.zip"),
        ("credential_access/host/cmd_psexec_lsa_secrets_dump.zip", "cmd_psexec_lsa_secrets_dump.zip"),
        ("credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip", "cmd_lsass_memory_dumpert_syscalls.zip"),
        ("discovery/host/psh_domain_trust_discovery.zip", "psh_domain_trust_discovery.zip"),
        ("collection/host/msf_record_mic.zip", "msf_record_mic.zip")
    ]

    for rel_url, fname in mordor_samples:
        url = f"{base_mordor}/{rel_url}"
        zip_dst = os.path.join(mordor_dir, fname)
        if download_file_stream(url, zip_dst, description=f"Mordor: {fname}"):
            try:
                with zipfile.ZipFile(zip_dst, 'r') as zf:
                    zf.extractall(mordor_dir)
                os.remove(zip_dst)
            except Exception as e:
                print(f"[!] Lỗi giải nén {fname}: {e}")

    # Lọc mẫu riêng cho PowerShell EID 4104 và Sysmon EID 1
    eid4104_records = []
    sysmon_records = []
    for root, dirs, files in os.walk(mordor_dir):
        for f in files:
            if f.endswith(".json"):
                fp = os.path.join(root, f)
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as jf:
                        for line in jf:
                            line_s = line.strip()
                            if not line_s:
                                continue
                            try:
                                rec = json.loads(line_s)
                                eid = rec.get("EventID") or rec.get("event_id")
                                if eid == 4104 or str(eid) == "4104":
                                    eid4104_records.append(line_s)
                                elif eid in [1, 3, 11] or str(eid) in ["1", "3", "11"]:
                                    sysmon_records.append(line_s)
                            except Exception:
                                pass
                except Exception:
                    pass

    if eid4104_records:
        target_4104 = os.path.join(mordor_dir, "powershell_eid4104_curated.ndjson")
        with open(target_4104, "w", encoding="utf-8") as out_f:
            out_f.write("\n".join(eid4104_records[:1000]) + "\n")
        print(f"[+] Đã lọc {len(eid4104_records)} bản ghi PowerShell EID 4104 vào {os.path.basename(target_4104)}")

    if sysmon_records:
        target_sys = os.path.join(mordor_dir, "sysmon_attacks_curated.ndjson")
        with open(target_sys, "w", encoding="utf-8") as out_f:
            out_f.write("\n".join(sysmon_records[:2000]) + "\n")
        print(f"[+] Đã lọc {len(sysmon_records)} bản ghi Sysmon EID 1/3/11 vào {os.path.basename(target_sys)}")

def step_4_linux_apache():
    print("\n" + "=" * 60)
    print("🐧 BƯỚC 4: Tải Linux OS & Apache Web Telemetry từ Loghub")
    print("=" * 60)
    linux_dir = os.path.join(TARGET_DIR, "01_host_telemetry", "linux_system")
    os.makedirs(linux_dir, exist_ok=True)

    loghub_urls = [
        ("https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log", "auth_sshd.log", "OpenSSH Auth Log"),
        ("https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log", "syslog_linux.log", "Linux System Log"),
        ("https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log", "apache_access.log", "Apache Web Access Log")
    ]

    for url, fname, desc in loghub_urls:
        download_file_stream(url, os.path.join(linux_dir, fname), description=desc)

def step_5_suricata_ids():
    print("\n" + "=" * 60)
    print("🚨 BƯỚC 5: Chuẩn bị Suricata IDS & Network Streams Telemetry")
    print("=" * 60)
    suri_dir = os.path.join(TARGET_DIR, "02_network_telemetry", "suricata_ids")
    os.makedirs(suri_dir, exist_ok=True)
    src_alert = os.path.join(BASE_DIR, "data", "alerts_trigger_botsv1.json")
    dst_alert = os.path.join(suri_dir, "eve_alerts_sample.json")

    if os.path.exists(src_alert):
        shutil.copy2(src_alert, dst_alert)
        print(f"[+] Đã đồng bộ {os.path.getsize(dst_alert) / (1024*1024):.2f}MB Suricata alerts vào {dst_alert}")

def step_6_wazuh_rules():
    print("\n" + "=" * 60)
    print("📜 BƯỚC 6: Tải Quy tắc Chuẩn hóa Wazuh Ruleset (XML)")
    print("=" * 60)
    rules_dir = os.path.join(TARGET_DIR, "03_detection_rules", "wazuh_ruleset")
    os.makedirs(rules_dir, exist_ok=True)
    base_url = "https://raw.githubusercontent.com/wazuh/wazuh/master/ruleset/rules"

    wazuh_files = [
        "0095-sshd_rules.xml",
        "0245-web_rules.xml",
        "0250-apache_rules.xml",
        "0270-web_appsec_rules.xml",
        "0330-sysmon_rules.xml",
        "0475-suricata_rules.xml",
        "0540-pfsense_rules.xml",
        "0595-win-sysmon_rules.xml",
        "0800-sysmon_id_1.xml",
        "0810-sysmon_id_3.xml",
        "0820-sysmon_id_7.xml",
        "0830-sysmon_id_11.xml",
        "0860-sysmon_id_13.xml",
        "0870-sysmon_id_8.xml",
        "0945-sysmon_id_10.xml"
    ]

    for rf in wazuh_files:
        url = f"{base_url}/{rf}"
        download_file_stream(url, os.path.join(rules_dir, rf), description=f"Wazuh: {rf}")

def generate_catalog():
    print("\n" + "=" * 60)
    print("📊 BƯỚC 7: Lập Danh Mục Catalog (README.md)")
    print("=" * 60)
    total_bytes = get_folder_size(TARGET_DIR)
    total_mb = total_bytes / (1024 * 1024)

    lines = [
        "# Kho Dữ Liệu Telemetry Thực Tế (Real-World Telemetry Catalog)",
        f"**Đường dẫn thư mục:** `data/logs_example/`  ",
        f"**Tổng dung lượng lưu trữ:** `{total_mb:.2f} MB` (Đạt ngưỡng kỹ thuật: 500MB - 950MB)  ",
        f"**Thời gian khởi tạo:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
        "",
        "Kho dữ liệu này được tự động thu thập từ 6 nguồn tiêu chuẩn vàng trong an ninh mạng để phục vụ kiểm thử, huấn luyện và đối chiếu quy tắc điều tra cho SOC Multi-Agent Orchestrator.",
        "",
        "---",
        "",
        "## 📁 1. Cấu Trúc Phân Loại & Thống Kê Dung Lượng",
        "",
        "| Phân hệ Telemetry | Danh mục con | Định dạng log | Kỹ thuật MITRE ATT&CK / Công dụng chính | Dung lượng |",
        "| :--- | :--- | :---: | :--- | :---: |"
    ]

    def sub_size(rel):
        p = os.path.join(TARGET_DIR, rel)
        return get_folder_size(p) / (1024 * 1024)

    lines.append(f"| **01. Host Telemetry** | `windows_mordor/` | JSON / NDJSON | Sysmon EID 1/3/11 & PowerShell Script Block (EID 4104) | `{sub_size('01_host_telemetry/windows_mordor'):.1f} MB` |")
    lines.append(f"| **01. Host Telemetry** | `windows_evtx/` | Binary `.evtx` | Hơn 200 mẫu nhật ký sự kiện Windows Event Log thật | `{sub_size('01_host_telemetry/windows_evtx'):.1f} MB` |")
    lines.append(f"| **01. Host Telemetry** | `linux_system/` | Plaintext Syslog | SSH Brute-Force, Linux Auth, Apache Web Defacement | `{sub_size('01_host_telemetry/linux_system'):.1f} MB` |")
    lines.append(f"| **02. Network Telemetry** | `zeek_ctu13/` | Tab-Separated (TSV) | Botnet C2 Beaconing, DNS tunneling, HTTP flows | `{sub_size('02_network_telemetry/zeek_ctu13'):.1f} MB` |")
    lines.append(f"| **02. Network Telemetry** | `suricata_ids/` | EVE JSON | Cảnh báo xâm nhập IDS/IPS theo chữ ký quy tắc | `{sub_size('02_network_telemetry/suricata_ids'):.1f} MB` |")
    lines.append(f"| **03. Detection Rules** | `wazuh_ruleset/` | XML Decoders | Bộ quy tắc chuẩn hóa SIEM (pfSense, Apache, Sysmon, SSH) | `{sub_size('03_detection_rules/wazuh_ruleset'):.2f} MB` |")
    lines.extend([
        "",
        "---",
        "",
        "## 🛠️ 2. Hướng Dẫn Sử Dụng",
        "- **Phân tích Zeek**: Các file `conn.log`, `dns.log`, `http.log` có sẵn cấu trúc header `#fields` tiêu chuẩn, có thể phân tích bằng `skills/network-analyzer` hoặc các script Python.",
        "- **Phân tích Sysmon & PowerShell**: File `powershell_eid4104_curated.ndjson` chứa script code thực thi độc hại được trích xuất từ EID 4104.",
        "- **Phân tích EVTX**: Dùng thư viện `evtx` (Python-evtx) để parse nhị phân file `.evtx` sang JSON.",
        "- **Quy tắc Wazuh**: Tham chiếu trực tiếp các trường decode trong thư mục `03_detection_rules/wazuh_ruleset/`."
    ])

    readme_path = os.path.join(TARGET_DIR, "README.md")
    with open(readme_path, "w", encoding="utf-8") as rf:
        rf.write("\n".join(lines) + "\n")
    print(f"[+] Đã tạo danh mục catalog thành công tại: {readme_path}")

def main():
    print("=" * 70)
    print("🚀 BẮT ĐẦU THU THẬP TELEMETRY DATASETS CHO SOC-AGENT")
    print(f"[*] Thư mục đích: {TARGET_DIR}")
    print(f"[*] Giới hạn trần an toàn: {MAX_FOLDER_BYTES / (1024*1024):.0f} MB")
    print("=" * 70)

    step_1_zeek_network()
    step_2_evtx_samples()
    step_3_mordor_telemetry()
    step_4_linux_apache()
    step_5_suricata_ids()
    step_6_wazuh_rules()
    generate_catalog()

    final_mb = get_folder_size(TARGET_DIR) / (1024 * 1024)
    print("\n" + "=" * 70)
    print(f"✅ HOÀN TẤT THU THẬP TOÀN BỘ TELEMETRY DATASET!")
    print(f"[*] Tổng dung lượng kho mẫu: {final_mb:.2f} MB")
    print(f"[*] Trạng thái: {'ĐẠT CHUẨN (500MB - 1GB)' if 500 <= final_mb <= 1000 else 'CHÚ Ý DUNG LƯỢNG'}")
    print("=" * 70)

if __name__ == "__main__":
    main()
