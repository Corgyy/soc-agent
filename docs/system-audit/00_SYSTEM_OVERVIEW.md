# 00 — Tổng quan Hệ thống SOC Home Lab & SOC Agent

> **Phân loại tài liệu:** Technical System Audit (Read-Only)  
> **Phạm vi:** [soc-home-lab](file:///d:/D/TLCN/soc-home-lab) + [soc-agent](file:///d:/D/TLCN/soc-agent)  
> **Thời điểm kiểm toán:** `2026-11-22` (giờ địa phương `+07:00`)  
> **Quy ước trạng thái kiểm chứng:**  
> - `[VERIFIED]`: Quan sát trực tiếp qua command/API/Docker inspect/file thực tế trong phiên audit.  
> - `[DOCUMENTED]`: Ghi nhận trong tài liệu dự án/phân tích lab nhưng chưa truy cập trực tiếp vào VM runtime để kiểm chứng.  
> - `[CODE-ONLY]`: Tồn tại trong repository/cấu hình tĩnh nhưng không thấy tiến trình đang chạy hoặc chưa được đấu nối ở runtime.  
> - `[INFERRED]`: Suy luận kỹ thuật có căn cứ từ bằng chứng đã quan sát.  
> - `[NOT VERIFIED]`: Không thể truy cập/kiểm tra trực tiếp trong phiên này.  
> - `[CONFIGURATION MISMATCH]`: Sai lệch giữa tài liệu thiết kế, cấu hình tĩnh và trạng thái runtime.

---

## 1. Kiến trúc Tổng thể Hệ thống

Hệ thống được tổ chức thành hai lớp hạ tầng chính chạy trên cùng một máy chủ vật lý Windows (`[VERIFIED]` qua Docker Desktop & `Get-NetIPAddress`):

1. **Tầng ảo hóa VMware Workstation (Attack & Telemetry Plane)** (`[DOCUMENTED]` trong [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L33-L68), trạng thái VM runtime `[NOT VERIFIED]` vì `vmrun` không có trên PATH):
   - Chứa các máy ảo mô phỏng kịch bản tấn công và nạn nhân: **Kali Linux** (Attacker), **pfSense** (Firewall/NAT/Router biên), **Ubuntu Sensor** (Inter-zone Router + Suricata + Zeek), **Windows Endpoint (`windows01`)**, và **Linux Application Server (`app`)**.
2. **Tầng Container trên Windows Host / Docker Desktop WSL 2 (SIEM, Apps & AI Orchestration Plane)** (`[VERIFIED]` qua `docker compose ls -a` và `docker ps -a`):
   - **Wazuh SIEM Stack (`docker` project):** `wazuh.manager`, `wazuh.indexer` (OpenSearch), `wazuh.dashboard`, và `logs.bootstrap` chạy trên mạng bridge `docker_default`.
   - **SOC Agent (`soc-agent` project):** `soc-agent-server` (LangGraph Studio Dev API trên cổng `127.0.0.1:2024`) tham gia trực tiếp vào mạng `docker_default` để giao tiếp với `wazuh.manager:55000` và `wazuh.indexer:9200`.
   - **Local Application Labs (`apps/`):** Các stack Docker độc lập phục vụ thực hành web/mail/DB cục bộ bind `127.0.0.1` (`[CODE-ONLY]` — hiện không có container `apps/` nào đang chạy trong `docker ps -a`).

```mermaid
flowchart LR
    subgraph VMware ["VMware Workstation VMs (DOCUMENTED - Offline at Audit Time)"]
        Kali["Kali Linux (Attacker)\nExternal: 10.10.50.25"]
        pfSense["pfSense Firewall\nExt: 10.10.50.13 | Transit: 10.10.30.12\nLOG: 10.10.40.13"]
        Sensor["Ubuntu Sensor (Router + NSM)\nInt: 10.10.10.10 | LAB: 10.10.20.10\nTransit: 10.10.30.10 | LOG: 10.10.40.12\nSuricata NFQUEUE + Zeek + Wazuh Agent 003"]
        Win["Windows Endpoint (windows01)\nInt: 10.10.10.11 | LOG: 10.10.40.10\nSysmon + EventChannel + Wazuh Agent 005"]
        App["Linux App Server (app)\nLAB: 10.10.20.11 | LOG: 10.10.40.11\nSSH/Nginx/DVWA/Roundcube/Postfix/Dovecot\nauditd + Wazuh Agent 004"]

        Kali -->|"Attack / NAT Traffic"| pfSense
        pfSense <-->|"Transit 10.10.30.0/24"| Sensor
        Sensor <-->|"Internal 10.10.10.0/24"| Win
        Sensor <-->|"LAB/DMZ 10.10.20.0/24"| App
        Win -.->|"Scenario 3 Pivot :2222 -> :22"| App
    end

    subgraph WinHost ["Windows Host 10.10.40.1 - Docker Desktop WSL 2 (VERIFIED)"]
        subgraph DockerNet ["Docker Network: docker_default (172.18.0.0/16)"]
            WM["docker-wazuh.manager-1 (172.18.0.5)\n514/udp | 1514-1515/tcp | 15150->55000"]
            WI["docker-wazuh.indexer-1 (172.18.0.3)\nOpenSearch 9200/tcp"]
            WD["docker-wazuh.dashboard-1 (172.18.0.6)\n443->5601/tcp"]
            LB["docker-logs.bootstrap-1 (172.18.0.2)\nPipelines & soc_time Reconciler"]
            SA["soc-agent-server (172.18.0.4)\nLangGraph Studio API 127.0.0.1:2024"]

            WM -->|"Filebeat mTLS (alerts + archives)"| WI
            LB -->|"Ingest Pipelines & logs-all"| WI
            LB -->|"Saved Objects"| WD
            WD --> WI
            WD --> WM
            SA -->|"OpenSearch Scroll API :9200"| WI
            SA -->|"JWT Auth Check :55000"| WM
        end
    end

    pfSense -->|"UDP 514 Syslog (10.10.40.13 -> 10.10.40.1)"| WM
    Sensor -->|"TCP 1514 Wazuh Agent (10.10.40.12 -> 10.10.40.1)"| WM
    Win -->|"TCP 1514 Wazuh Agent (10.10.40.10 -> 10.10.40.1)"| WM
    App -->|"TCP 1514 Wazuh Agent (10.10.40.11 -> 10.10.40.1)"| WM
```

---

## 2. Inventory Các Thành phần & Máy chủ

### 2.1. Máy chủ Host & Máy ảo (VMware + Docker)

| Thành phần | Nền tảng / Hostname | Địa chỉ IP & Interface | Vai trò & Dịch vụ chính | Trạng thái kiểm chứng |
|---|---|---|---|---|
| **Windows Host** | Windows + Docker Desktop `4.96.3` (WSL 2) + VMware | `VMnet1`: `10.10.10.1/24`, `VMnet2`: `10.10.20.1/24`, `VMnet3`: `10.10.30.1/24`, `VMnet4`: `10.10.40.1/24`, `VMnet5`: `10.10.50.1/24`, `VMnet6`: `10.10.60.1/24`, `VMnet8`: `192.168.204.1/24`, `Ethernet`: `192.168.2.7`, `Wi-Fi`: `192.168.2.8` | Chạy Docker Desktop chứa Wazuh SIEM Stack và `soc-agent-server`; giữ role Gateway/Host trên các VMnet | `[VERIFIED]` (`Get-NetIPAddress`) |
| **Kali Linux** | VMware VM (Attacker) | External: `10.10.50.25` | Tạo payload phishing ZIP/HTA, chạy `nc` listener (`:4444`, `:9999`), chạy Hydra & SSH client | `[DOCUMENTED]` ([PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L37)) / VM `[NOT VERIFIED]` |
| **pfSense** | VMware VM (Edge Firewall) | External: `10.10.50.13`, Transit: `10.10.30.12`, Security/LOG: `10.10.40.13` | Firewall biên, NAT port forwarding từ External vào `10.10.20.11`, gửi syslog qua UDP `514` về Wazuh Manager | `[DOCUMENTED]` ([PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L38)) / `allowed-ips` `[VERIFIED]` trong [wazuh_manager.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/wazuh_cluster/wazuh_manager.conf#L37) |
| **Ubuntu Sensor** | VMware VM (Router + NSM), Wazuh Agent `003` (`soc`), ngoài ra có `002` (`SENSOR`) | `ens33` (Internal): `10.10.10.10`, `ens37` (LAB): `10.10.20.10`, `ens38` (Transit): `10.10.30.10`, `ens39` (LOG): `10.10.40.12`, `ens40` (NAT): `192.168.204.132/24`, Tailscale: `100.79.202.55/32` | Router liên vùng, **Suricata 8.0.7** (NFQUEUE queue 0 qua nftables), **Zeek** (JSON + community-id trên `ens33/ens37/ens38`), **Wazuh Agent** (group `network-sensors`) | Topology `[DOCUMENTED]`; Agent `003` `Disconnected` & `002` `Never connected` `[VERIFIED]` qua `agent_control -l`; dữ liệu `soc` có trong Indexer `[VERIFIED]` |
| **Windows Endpoint** | VMware VM (`windows01`, Win 10 Pro 19045), Wazuh Agent `005` | Internal: `10.10.10.11`, Security/LOG: `10.10.40.10`, VMware NAT: `192.168.204.131` | Máy trạm nạn nhân (user `Thanh`): thực thi HTA/shell, nguồn recon Nmap/PS/cURL, chạy `netsh portproxy` (`:2222 -> 10.10.20.11:22`). Cài Sysmon + Wazuh Agent | Topology `[DOCUMENTED]`; Agent `005` `Disconnected` `[VERIFIED]`; dữ liệu `windows01` có trong Indexer `[VERIFIED]` |
| **Linux App Server** | VMware VM (`app`), Wazuh Agent `004` | `ens33` (LAB): `10.10.20.11`, `ens37` (LOG): `10.10.40.11`, `ens38` (NAT): `192.168.204.129/24` | OpenSSH `9.6p1` (`:22`), Nginx `1.24.0` + DVWA (`:80`), Nginx + Roundcube (`:8080`), Postfix (`:25`), Dovecot `2.3.21` (`:143`), MariaDB `10.11.14` (`127.0.0.1:3306`), `auditd`, Wazuh Agent | Topology `[DOCUMENTED]`; Agent `004` `Disconnected` `[VERIFIED]`; dữ liệu `app` có trong Indexer `[VERIFIED]` |

### 2.2. Các Ứng dụng Lab Cục bộ trên Docker (`d:\D\TLCN\soc-home-lab\apps\`)

Toàn bộ stack dưới đây là tài nguyên lab cục bộ bind về `127.0.0.1` (`[CODE-ONLY]` — hiện không chạy trong `docker ps -a`, khác với các dịch vụ trên VM Linux App `10.10.20.11`):

| Dịch vụ / Compose | Image | Host Port (`127.0.0.1`) | Chức năng & Tệp cấu hình |
|---|---|---|---|
| `soc-database` | `postgres:17` | `5432:5432` | PostgreSQL dùng chung (`soc_lab` / `vuln_web_lab`). Nguồn: [apps/database/compose.yaml](file:///d:/D/TLCN/soc-home-lab/apps/database/compose.yaml) |
| `soc-web-app` | `bkimminich/juice-shop` | `3000:3000` | OWASP Juice Shop. Nguồn: [apps/web-app/compose.yaml](file:///d:/D/TLCN/soc-home-lab/apps/web-app/compose.yaml) |
| `soc-mail-server` | `ghcr.io/docker-mailserver/docker-mailserver:latest` | `2525->25`, `2465->465`, `2587->587`, `2993->993` | Mail server `mail.lab.test` (Postfix/Dovecot, `ENABLE_CLAMAV=0`, `ENABLE_RSPAMD=0`, `ENABLE_FAIL2BAN=0`). Nguồn: [apps/mail-server/compose.yaml](file:///d:/D/TLCN/soc-home-lab/apps/mail-server/compose.yaml) |
| `soc-mail-app` (+ `soc-mail-app-init`) | `roundcube/roundcubemail:latest` + `alpine:3.22` | `8090:80` | Webmail Roundcube dùng SQLite cục bộ, kết nối `tls://mail.lab.test` qua network `soc-mail-network`. Nguồn: [apps/mail-app/compose.yaml](file:///d:/D/TLCN/soc-home-lab/apps/mail-app/compose.yaml) |
| `soc-vuln-web-backend` & `soc-vuln-web-frontend` | `node:20-alpine` | `5001:5000`, `3001:3000` | Lab lỗ hổng SQLi, XSS, CSRF, JWT/BAC; dùng `soc-database` qua network `soc-app-db`. Nguồn: [apps/vuln-web-lab/compose.external-db.yaml](file:///d:/D/TLCN/soc-home-lab/apps/vuln-web-lab/compose.external-db.yaml) *(Lưu ý: `apps/vuln-web-lab/docker-compose.yml` là compose upstream standalone cũ, [README.md](file:///d:/D/TLCN/soc-home-lab/README.md#L158) khuyến cáo không dùng trực tiếp)*. |

---

## 3. Phân vùng Mạng, IP, Subnet, Routing & NAT

### 3.1. Bảng Các Vùng mạng (Network Zones)

| Vùng mạng | Subnet | VMware Adapter trên Host | Các thiết bị & IP tham gia | Gateway mặc định / Định tuyến chính | Trạng thái |
|---|---|---|---|---|---|
| **External** | `10.10.50.0/24` | `VMnet5` (`10.10.50.1`) | Kali (`10.10.50.25`), pfSense WAN (`10.10.50.13`) | pfSense làm biên ngoài; Sensor route `10.10.50.0/24` qua `10.10.30.12` (`ens38`) | Host adapter `[VERIFIED]`; VM IPs `[DOCUMENTED]` |
| **Transit** | `10.10.30.0/24` | `VMnet3` (`10.10.30.1`) | pfSense LAN/Transit (`10.10.30.12`), Ubuntu Sensor `ens38` (`10.10.30.10`) | Kết nối điểm-điểm giữa pfSense và Sensor | Host adapter `[VERIFIED]`; VM IPs `[DOCUMENTED]` |
| **Internal** | `10.10.10.0/24` | `VMnet1` (`10.10.10.1`) | Ubuntu Sensor `ens33` (`10.10.10.10`), Windows Endpoint (`10.10.10.11`) | Windows dùng Internal GW `10.10.10.10` (Sensor `ens33`) | Host adapter `[VERIFIED]`; VM IPs `[DOCUMENTED]` |
| **LAB / Server / DMZ** | `10.10.20.0/24` | `VMnet2` (`10.10.20.1`) | Ubuntu Sensor `ens37` (`10.10.20.10`), Linux App Server `ens33` (`10.10.20.11`) | Linux App route `10.10.0.0/16` qua `10.10.20.10` (Sensor `ens37`) | Host adapter `[VERIFIED]`; VM IPs `[DOCUMENTED]` |
| **Security / LOG** | `10.10.40.0/24` | `VMnet4` (`10.10.40.1`) | Windows Host (`10.10.40.1`), Windows Endpoint (`10.10.40.10`), Linux App (`10.10.40.11`), Ubuntu Sensor (`10.10.40.12`), pfSense (`10.10.40.13`) | Mặt phẳng truyền log & quản trị về Wazuh Manager (`10.10.40.1`) | Host adapter `[VERIFIED]`; VM IPs `[DOCUMENTED]` |
| **VMware NAT** | `192.168.204.0/24` | `VMnet8` (`192.168.204.1`) | VMware NAT GW (`192.168.204.2`), Sensor `ens40` (`.132`), Linux App `ens38` (`.129`), Windows (`.131`) | Default route ra Internet/cập nhật gói cho các VM | Host adapter `[VERIFIED]`; VM IPs `[DOCUMENTED]` |
| **Docker Bridge (`docker_default`)** | `172.18.0.0/16` | WSL 2 / Docker Desktop (`172.18.0.1`) | `logs.bootstrap` (`.2`), `wazuh.indexer` (`.3`), `soc-agent-server` (`.4`), `wazuh.manager` (`.5`), `wazuh.dashboard` (`.6`) | Giao tiếp nội bộ giữa các container Wazuh và SOC Agent; `172.18.0.1` nằm trong `allowed-ips` syslog của Wazuh Manager | `[VERIFIED]` qua `docker inspect` & `wazuh_manager.conf` |

> **Ghi chú về `VMnet6` (`10.10.60.1/24`):** Adapter tồn tại trên Windows Host (`[VERIFIED]`), nhưng không xuất hiện trong tài liệu kiến trúc mạng của 3 kịch bản lab.

### 3.2. NAT và Port Forwarding

1. **pfSense WAN NAT (`[DOCUMENTED]` — [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L65)):**
   - Công bố dịch vụ từ `10.10.50.13` (External) vào Linux Application Server `10.10.20.11` (LAB) cho các cổng TCP `80` (HTTP DVWA), `8080` (HTTP Roundcube), `25` (SMTP Postfix), `993` (IMAPS), và ảnh rule firewall có thêm `143` (IMAP).
2. **Windows Endpoint TCP Pivot (`[DOCUMENTED]` — Kịch bản 3, [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L251-L265)):**
   - Sử dụng `netsh interface portproxy add v4tov4 listenport=2222 listenaddress=0.0.0.0 connectport=22 connectaddress=10.10.20.11` kết hợp mở firewall rule Windows cho phép TCP `2222`, biến Windows (`10.10.10.11:2222`) thành trạm trung chuyển tới SSH `10.10.20.11:22`.
3. **Docker Desktop Port Publishing (`[VERIFIED]` — `docker ps` & [docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L17-L82)):**
   - `wazuh.manager`: `0.0.0.0:514/udp`, `0.0.0.0:1514-1515/tcp`, `0.0.0.0:15150->55000/tcp`.
   - `wazuh.indexer`: `0.0.0.0:9200->9200/tcp`.
   - `wazuh.dashboard`: `0.0.0.0:443->5601/tcp`.
   - `soc-agent-server`: `127.0.0.1:2024->2024/tcp` (chỉ bind loopback trên Host).

---

## 4. Vai trò Telemetry Tools & Điểm Mù Visibility

| Công cụ | Vị trí triển khai | Cơ chế thu thập & Định dạng | Dữ liệu tạo ra | Điểm mù / Giới hạn đã ghi nhận |
|---|---|---|---|---|
| **Suricata (`8.0.7`)** | Ubuntu Sensor (`[DOCUMENTED]`) | Inline IPS/IDS qua `NFQUEUE` queue 0 và `nftables` `FORWARD` (`policy accept`, `queue bypass`). Output JSON `/var/log/suricata/eve.json` | Flow, DNS, HTTP, TLS, Alert, Stats | **Lỗ hổng `nftables` `[DOCUMENTED]`:** điều kiện chụp trong `nftables` chỉ khớp `10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`, **thiếu `10.10.50.0/24`** nên lưu lượng External↔Internal/LAB có thể không qua NFQUEUE; ngoài ra trong đợt kiểm tra [NETWORK-LOGS.md](file:///d:/D/TLCN/soc-home-lab/docker/NETWORK-LOGS.md#L57), `eve.json` chủ yếu chỉ có `event_type=stats` (`[DOCUMENTED]`). Trong Indexer hiện có `4,854` bản ghi từ `/var/log/suricata/eve.json` (`[VERIFIED]`). |
| **Zeek** | Ubuntu Sensor (`[DOCUMENTED]`) | Manager/proxy + workers nghe trên `ens33`, `ens37`, `ens38`. Cấu hình [local.zeek](file:///d:/D/TLCN/soc-home-lab/docker/config/network/local.zeek#L1-L4) bật JSON logs và `community-id`. Output `/opt/zeek/logs/current/*.log` | `conn.log`, `dns.log`, `http.log`, `files.log`, `notice.log`, `weird.log`, `telemetry.log`, `stats.log` | Lưu lượng đi trực tiếp trên mặt phẳng `10.10.40.0/24` (Security/LOG) không đi qua Sensor nên không có Zeek/Suricata telemetry (`[DOCUMENTED]`). Trong Indexer hiện có >215,000 bản ghi Zeek trong `wazuh-archives-*` (`[VERIFIED]`). |
| **Sysmon & Windows EventChannel** | Windows Endpoint `windows01` (`[DOCUMENTED]`) | Thu qua Wazuh Agent EventChannel XML | Sysmon EID `1` (Process), `3` (Network), `22` (DNS); PowerShell `4104`; Security `4624/4625` | **Thiếu Sysmon EID 11 (`FileCreate`)** trong cấu hình XPath chụp được (`[DOCUMENTED]` — [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L336)), dù `log-collector` của SOC Agent có logic trích xuất EID 11. Trong Indexer có `2,684` docs `EventChannel` (`[VERIFIED]`). |
| **auditd & Linux Host Logs** | Linux App Server `app` (`[DOCUMENTED]`) | Wazuh Agent đọc file log local & journald | `/var/log/audit/audit.log` (`3,383` docs trong archives), `journald` (`3,126` docs), `/var/log/nginx/access.log` (`34` docs), Postfix/Dovecot, FIM/SCA (`[VERIFIED]` qua Indexer aggregations) | Nhiều log dịch vụ mail/web có thể cần kiểm tra cấu hình `localfile` trực tiếp trên VM `app` (`[NOT VERIFIED]` vì VM `app` đang `Disconnected`). |
| **Wazuh Agent** | Sensor (`003`/`002`), App (`004`), Windows (`005`) | Giao thức Wazuh Agent mã hóa qua TCP `1514` về `10.10.40.1`; Sensor thuộc group `network-sensors` ([agent.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/network/agent.conf)) | Đẩy toàn bộ log về `wazuh-remoted` | Tại thời điểm kiểm toán (`2026-11-22`), **tất cả 4 agent VM đều offline** (`002 Never connected`, `003/004/005 Disconnected`) (`[VERIFIED]` qua `agent_control -l`). |

---

## 5. Luồng Telemetry Tổng quát & Sai lệch Thiết kế Đầu-Cuối

1. **Luồng thực tế về Wazuh (`[VERIFIED]` phần SIEM / `[DOCUMENTED]` phần VM):**
   - `pfSense` gửi Syslog qua UDP `514` (`10.10.40.13 -> 10.10.40.1`).
   - `Ubuntu Sensor`, `Windows Endpoint`, `Linux App` gửi log qua Wazuh Agent TCP `1514` (`10.10.40.10-12 -> 10.10.40.1`).
   - `wazuh.manager` giải mã (`wazuh-analysisd`), đánh giá rule (tạo alert khi `level >= 3`), đồng thời ghi toàn bộ event thô vào `archives.json` (`logall_json=yes`), và Filebeat đẩy cả alerts lẫn archives qua mTLS sang `wazuh.indexer` (`:9200`).
2. **Sai lệch đáng chú ý ở cấp hệ thống (`[CONFIGURATION MISMATCH]`):**
   - Tài liệu [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L56) chỉ ra bảng IP cũ từng ghi nhầm gateway Internal của Windows là `10.10.10.11` (trùng IP Windows), trong khi giá trị đúng theo cấu hình thực tế là `10.10.10.10` (Sensor `ens33`).
   - Tài liệu [lab_scenarios_truth.md](file:///d:/D/TLCN/soc-agent/docs/evaluation/lab_scenarios_truth.md) dùng các thực thể cũ (`labuser`, `infrastructure_admin`, Kali quét `20-25`), khác với bằng chứng thực tế trong lab (`soc`, `Thanh`, Windows quét 8 cổng `21,22,80,443,3306,8080,139,445` qua `netsh` pivot `2222->22`).
   - Toàn bộ các sai lệch chi tiết được tổng hợp tại [06_AUDIT_FINDINGS_AND_GAPS.md](file:///d:/D/TLCN/soc-agent/docs/system-audit/06_AUDIT_FINDINGS_AND_GAPS.md).
