# Danh Mục Dataset Telemetry Thật Cho SOC Agent & Home Lab
*(Real-world Telemetry Datasets for Multi-Agent Forensics)*

Tài liệu này tổng hợp các bộ dữ liệu an ninh mạng thực tế (Real-world Datasets) mã nguồn mở, đã được kiểm tra tính khả dụng (HTTP 200 OK), phục vụ việc xây dựng kho mẫu log chuẩn (`data/logs_example/`) và phát triển các kỹ năng (skills) điều tra cho SOC Agent.

---

## 📊 1. Bảng Tổng Hợp Dataset Telemetry

| STT | Nguồn Telemetry Cần Lấy Mẫu | Dataset Khuyến Nghị | Định Dạng Log | Liên Kết Truy Cập (Verified HTTP 200) | Mô Tả & Giá Trị Thực Tế Mang Lại |
| :---: | :--- | :--- | :---: | :--- | :--- |
| **1** | **Windows Sysmon & PowerShell EID 4104** | **OTRF Mordor Project** *(Open Threat Research)* | JSON (NDJSON) | • [GitHub OTRF/mordor](https://github.com/OTRF/mordor)<br>• [Thư mục mẫu Windows Execution](https://github.com/OTRF/mordor/tree/master/datasets/atomic/windows) | **Dataset tiêu chuẩn vàng:** Do Roberto Rodriguez thu thập từ máy Windows thật khi kích hoạt các kỹ thuật MITRE ATT&CK. Chứa dữ liệu thật của **PowerShell EID 4104 (Script Block Logging)**, Sysmon EID 1, 3, 11 và Security EID 4624/4688. |
| **2** | **Windows Event Logs (`.evtx` Raw)** | **EVTX-ATTACK-SAMPLES** *(Yamato Security)* | Binary `.evtx` & JSON | • [GitHub sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Kho lưu trữ các file nhật ký Windows Event Log gốc (`.evtx`) từ hàng trăm đòn tấn công thật (Empire, Mimikatz, PsExec, Web shell...). |
| **3** | **Network Sensor (Zeek: `conn.log`, `dns.log`, `http.log`)** | **Stratosphere CTU-13 Dataset** *(Đại học Kỹ thuật Séc)* | Text TSV (Tab-separated) chuẩn Zeek | • [Trang chủ CTU-13 Dataset](https://www.stratosphereips.org/datasets-ctu13)<br>• [Thư mục tải trực tiếp log Zeek (Botnet 42)](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/bro/) | **Log Zeek nguyên bản 100%:** Chứa trực tiếp các file `conn.log`, `dns.log`, `http.log`, `ssl.log`, `ssh.log` sinh ra từ máy nhiễm mã độc thật (Neris Botnet). Có thể tải ngay từng file `.log` về dùng mà không cần giải nén PCAP. |
| **4** | **Linux OS (`/var/log/auth.log`) & Apache Web Logs** | **Splunk BOTSv2 & Loghub** *(Boss of the SOC v2)* | JSON & Syslog Text | • [GitHub splunk/botsv2](https://github.com/splunk/botsv2)<br>• [Loghub OpenSSH Log](https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log)<br>• [Loghub Apache Log](https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log) | Ghi nhận cuộc tấn công nhắm vào máy chủ Linux: Dò quét cổng SSH, brute-force mật khẩu `/var/log/auth.log`, tấn công Web Defacement, SQLi trên Apache `access.log`. |
| **5** | **Suricata IDS & Network Streams** | **Splunk BOTSv1** *(Boss of the SOC v1)* | JSON / NDJSON | • [GitHub splunk/botsv1](https://github.com/splunk/botsv1) | Dataset hiện tại Agent đang sử dụng: Cảnh báo Suricata IDS (`eve.json`) và luồng mạng HTTP/DNS streams. |
| **6** | **Tường Lửa pfSense (Firewall filterlog, Snort & DNS)** | **Elastic Integrations & Netgate Schema** | Syslog RFC 5424 / CSV | • [Elastic pfSense filterlog](https://raw.githubusercontent.com/elastic/integrations/main/packages/pfsense/data_stream/log/_dev/test/pipeline/test-pfsense-syslog.log)<br>• [Elastic pfSense Snort](https://raw.githubusercontent.com/elastic/integrations/main/packages/pfsense/data_stream/log/_dev/test/pipeline/test-pfsense-snort.log)<br>• [Elastic pfSense Unbound DNS](https://raw.githubusercontent.com/elastic/integrations/main/packages/pfsense/data_stream/log/_dev/test/pipeline/test-pfsense-unbound.log)<br>• [pfSense Schema Regex](https://raw.githubusercontent.com/alan-taylor/lnav-pfsense/master/pfSense.json) | **Log tường lửa mạng:** Ghi nhận các sự kiện gói tin bị `block` hoặc `pass`, TCP flags, ICMP drop, cảnh báo Snort IDS và truy vấn DNS Unbound. Khớp hoàn toàn với quy tắc Wazuh `0540-pfsense_rules.xml` (Rule ID 87701, 87702). |
| **7** | **Quy tắc Chuẩn hóa của Wazuh (Wazuh Ruleset)** | **Wazuh Official Ruleset Repository** | XML Rules & Decoders | • [Wazuh Ruleset Directory](https://github.com/wazuh/wazuh/tree/master/ruleset/rules) | Định nghĩa các bộ quy tắc chuẩn của Wazuh. Chứa file mapping trường JSON và logic phát hiện cho: pfSense ([`0540-pfsense_rules.xml`](https://raw.githubusercontent.com/wazuh/wazuh/master/ruleset/rules/0540-pfsense_rules.xml)), Apache ([`0250-apache_rules.xml`](https://raw.githubusercontent.com/wazuh/wazuh/master/ruleset/rules/0250-apache_rules.xml)), SSH ([`0095-sshd_rules.xml`](https://raw.githubusercontent.com/wazuh/wazuh/master/ruleset/rules/0095-sshd_rules.xml)). |

---

## 🛠️ 2. Hướng Dẫn Trích Xuất Mẫu Log Nhanh Vào `data/logs_example/`

Để phục vụ lập trình parser/skill độc lập mà không cần tải toàn bộ hàng chục GB:

### 1. Lấy mẫu Zeek nguyên bản (CTU-13)
* Truy cập trực tiếp: [CTU-Malware-Capture-Botnet-42/bro/](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/bro/)
* Tải 4 file: `conn.log`, `dns.log`, `http.log`, `ssl.log` lưu vào: `data/logs_example/02_network_telemetry/zeek_ctu13/`.

### 2. Lấy mẫu PowerShell Script Block (EID 4104) từ Mordor
* Truy cập: [OTRF/mordor/atomic/windows/execution/host/](https://github.com/OTRF/mordor/tree/master/datasets/atomic/windows/execution/host)
* Tải các gói execution/credential_access lưu vào: `data/logs_example/01_host_telemetry/windows_mordor/`.

### 3. Lấy mẫu Tường lửa pfSense
* Tải trực tiếp các tệp `test-pfsense-syslog.log`, `test-pfsense-snort.log`, `test-pfsense-unbound.log` từ Elastic Integrations lưu vào: `data/logs_example/02_network_telemetry/pfsense/`.

---

## 💡 3. Lưu Ý Kiến Trúc: Cơ Chế Chuẩn Hóa Dữ Liệu Của Wazuh SIEM

Khi tích hợp với Wazuh SIEM, Agent không cần phải viết từng parser xử lý log thô cho từng dịch vụ:
1. **Wazuh Decoders & Rules** tự động trích xuất các trường dữ liệu quan trọng (`srcip`, `dstip`, `srcport`, `action`, `user`, `rule.id`, `mitre.id`).
2. Mọi log trả về qua **Wazuh Indexer (OpenSearch REST API :9200)** hoặc file `alerts.json` đều là **100% JSON chuẩn hóa**.
3. SOC Agent chỉ cần một cổng giao tiếp duy nhất (OpenSearch DSL Query Client) để truy vấn toàn bộ các nguồn telemetry.
