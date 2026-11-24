# 01 — Audit Docker Desktop & Wazuh SIEM

> **Phân loại tài liệu:** Technical System Audit (Read-Only)  
> **Nguồn kiểm chứng chính:** Docker Engine `29.9.2` (Docker Desktop `4.96.3`), `docker inspect`, `wazuh-control status`, `agent_control -l`, OpenSearch API (`:9200`), và các tệp cấu hình trong [soc-home-lab/docker](file:///d:/D/TLCN/soc-home-lab/docker).

---

## 1. Docker Desktop Projects, Containers, Images & Networks

### 1.1. Docker Compose Projects & Containers (`[VERIFIED]`)

Kết quả từ `docker compose ls -a`, `docker ps -a`, và `docker inspect`:

| Project | Container Name | Image | Trạng thái & Health | Restart Policy | Entrypoint / Cmd | IP trên `docker_default` | Published Ports (Host -> Container) |
|---|---|---|---|---|---|---|---|
| `docker` ([docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml)) | `docker-wazuh.manager-1` | `wazuh/wazuh-manager:4.9.0` | `Up` (`running`) | `always` | Entrypoint: `/init` | `172.18.0.5` | `0.0.0.0:514->514/udp`, `0.0.0.0:1514->1514/tcp`, `0.0.0.0:1515->1515/tcp`, `0.0.0.0:15150->55000/tcp` |
| `docker` | `docker-wazuh.indexer-1` | `wazuh/wazuh-indexer:4.9.0` | `Up` (`running`) | `always` | Entrypoint: `/entrypoint.sh opensearchwrapper` | `172.18.0.3` | `0.0.0.0:9200->9200/tcp` |
| `docker` | `docker-wazuh.dashboard-1` | `wazuh/wazuh-dashboard:4.9.0` | `Up` (`running`) | `always` | Entrypoint: `/entrypoint.sh` | `172.18.0.6` | `0.0.0.0:443->5601/tcp` |
| `docker` | `docker-logs.bootstrap-1` | `wazuh/wazuh-manager:4.9.0` | `Up` (`running`) | `unless-stopped` | Entrypoint: `/var/ossec/framework/python/bin/python3 /config/bootstrap.py` | `172.18.0.2` | Không publish ra host (`1514-1516/tcp`, `514/udp`, `55000/tcp` nội bộ image) |
| `soc-agent` ([docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml)) | `soc-agent-server` | `soc-agent-soc-agent` (`python:3.11-slim`) | `Up (healthy)` | `unless-stopped` | Cmd: `python run_server.py` | `172.18.0.4` | `127.0.0.1:2024->2024/tcp` |
| *(Không thuộc compose)* | `soc-full-recovery-manager-20261119` | `wazuh/wazuh-manager:4.9.0` | `Exited (137)` | `no` | Entrypoint: `sleep infinity` | Network: `none` | Không |

### 1.2. Docker Networks & Volumes (`[VERIFIED]`)

- **Networks (`docker network ls`):**
  - `docker_default` (`bridge`, `local`): Mạng chung kết nối toàn bộ cụm Wazuh SIEM và `soc-agent-server`.
  - `soc-full-benchmark-20261118` (`bridge`, `local`): Mạng tồn dư từ đợt benchmark trước.
  - `bridge`, `host`, `none`: Các mạng mặc định của Docker.
- **Named Volumes (`docker volume ls` — 14 volumes):**
  - Nhóm Wazuh Manager: `docker_wazuh_etc`, `docker_wazuh_logs`, `docker_wazuh_queue`, `docker_wazuh_api_configuration`, `docker_wazuh_var_multigroups`, `docker_wazuh_integrations`, `docker_wazuh_active_response`, `docker_wazuh_agentless`, `docker_wazuh_wodles`.
  - Nhóm Filebeat: `docker_filebeat_etc`, `docker_filebeat_var`.
  - Nhóm Indexer & Dashboard: `docker_wazuh-indexer-data`, `docker_wazuh-dashboard-config`, `docker_wazuh-dashboard-custom`.

### 1.3. Bind Mounts & Sai lệch Cấu hình Runtime (`[VERIFIED]` + `[CONFIGURATION MISMATCH]`)

| Container | Bind Mount đang chạy thực tế (`docker inspect`) | Đối chiếu với `docker-compose.yml` |
|---|---|---|
| `docker-wazuh.manager-1` | - `./config/wazuh_cluster/wazuh_manager.conf` -> `/wazuh-config-mount/etc/ossec.conf`<br>- `./wazuh_local_rules.xml` -> `/wazuh-config-mount/etc/rules/incident_response_rules.xml`<br>- `./config/network/agent.conf` -> `/soc-network/agent.conf:ro`<br>- `./config/logs/enable-archives.sh` -> `/etc/cont-init.d/1-enable-archives`<br>- 3 SSL PEM mounts (`/etc/ssl/{root-ca.pem,filebeat.pem,filebeat.key}`) | **[CONFIGURATION MISMATCH]:** [docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L48) có khai báo mount `./config/rules/dovecot_4.9_compat_decoders.xml:/wazuh-config-mount/etc/decoders/soc_mail_decoders.xml`, nhưng container `docker-wazuh.manager-1` **không có bind mount này** trong `docker inspect`. Tệp `/var/ossec/etc/decoders/soc_mail_decoders.xml` (`6,098` bytes) vẫn tồn tại trong persistent volume `docker_wazuh_etc` từ lần copy ngày `Nov 13 17:58` (`[VERIFIED]`). |
| `docker-wazuh.indexer-1` | - `./config/wazuh_indexer/wazuh.indexer.yml` -> `/usr/share/wazuh-indexer/opensearch.yml`<br>- `./config/wazuh_indexer/internal_users.yml` -> `/usr/share/wazuh-indexer/opensearch-security/internal_users.yml`<br>- 5 SSL certs/keys vào `/usr/share/wazuh-indexer/certs/` | Khớp hoàn toàn với [docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L69-L75). |
| `docker-wazuh.dashboard-1` | - `./config/wazuh_dashboard/opensearch_dashboards.yml` -> `/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml`<br>- `./config/wazuh_dashboard/wazuh.yml` -> `/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml`<br>- 3 SSL certs vào `/usr/share/wazuh-dashboard/certs/` | Khớp hoàn toàn với [docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L92-L96). |
| `docker-logs.bootstrap-1` | - `./config/logs` -> `/config:ro`<br>- `./config/wazuh_indexer_ssl_certs/root-ca.pem` -> `/certs/root-ca.pem:ro` | Khớp hoàn toàn với [docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L115-L116). `depends_on`: `wazuh.indexer`, `wazuh.dashboard`. |
| `soc-full-recovery-manager-20261119` | - `./evaluation` -> `/evaluation` | Container phục vụ recovery/evaluation chạy ngày `2026-11-19`, hiện đã `Exited (137)`. |

### 1.4. Biến môi trường Containers (`[VERIFIED]` — chỉ liệt kê tên biến)

- `docker-wazuh.manager-1`: `INDEXER_URL`, `INDEXER_USERNAME`, `INDEXER_PASSWORD`, `FILEBEAT_SSL_VERIFICATION_MODE` (`full`), `SSL_CERTIFICATE_AUTHORITIES`, `SSL_CERTIFICATE`, `SSL_KEY`, `API_USERNAME`, `API_PASSWORD`.
- `docker-wazuh.indexer-1`: `OPENSEARCH_JAVA_OPTS` (`-Xms1g -Xmx1g`).
- `docker-wazuh.dashboard-1`: `INDEXER_USERNAME`, `INDEXER_PASSWORD`, `WAZUH_API_URL`, `DASHBOARD_USERNAME`, `DASHBOARD_PASSWORD`, `API_USERNAME`, `API_PASSWORD`, cùng các biến cấu hình plugin Wazuh (`PATTERN`, `CHECKS_*`, `EXTENSIONS_*`, `WAZUH_MONITORING_*`).
- `docker-logs.bootstrap-1`: `INDEXER_URL`, `DASHBOARD_URL`, `INDEXER_USERNAME`, `INDEXER_PASSWORD`.

---

## 2. Wazuh Manager, Daemons, Agents & Filebeat

### 2.1. Trạng thái Daemons & Registered Agents (`[VERIFIED]`)

Kiểm tra trực tiếp bằng `docker exec docker-wazuh.manager-1 /var/ossec/bin/wazuh-control status`:
- **Đang chạy (`is running`):** `wazuh-modulesd`, `wazuh-monitord`, `wazuh-logcollector`, `wazuh-remoted`, `wazuh-syscheckd`, `wazuh-analysisd`, `wazuh-execd`, `wazuh-db`, `wazuh-authd`, `wazuh-apid`.
- **Không chạy (`not running`):** `wazuh-clusterd` (single-node disabled), `wazuh-maild`, `wazuh-agentlessd`, `wazuh-integratord`, `wazuh-dbd`, `wazuh-csyslogd`.

Danh sách agent từ `/var/ossec/bin/agent_control -l`:
- `ID: 000`, Name: `wazuh.manager (server)`, IP: `127.0.0.1` — **`Active/Local`**
- `ID: 002`, Name: `SENSOR`, IP: `10.10.40.12` — **`Never connected`**
- `ID: 003`, Name: `soc`, IP: `any` — **`Disconnected`**
- `ID: 004`, Name: `app`, IP: `any` — **`Disconnected`**
- `ID: 005`, Name: `windows01`, IP: `any` — **`Disconnected`**

### 2.2. Cấu hình `ossec.conf` ([wazuh_manager.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/wazuh_cluster/wazuh_manager.conf)) (`[VERIFIED]`)

- **Lưu vết toàn bộ raw logs (`L5-L6`):** `<logall>yes</logall>` và `<logall_json>yes</logall_json>` ghi mọi sự kiện đã giải mã/chưa khớp rule vào `/var/ossec/logs/archives/archives.{json,log}`.
- **Ngưỡng cảnh báo (`L18-L19`):** `<log_alert_level>3</log_alert_level>`, `<email_alert_level>12</email_alert_level>` (`email_notification=no`).
- **Nghe kết nối từ xa (`L27-L39`):**
  - Agent secure protocol: `TCP 1514`, `queue_size=131072`.
  - Syslog listener: `UDP 514`, `<allowed-ips>` chỉ cho phép `10.10.40.13` (pfSense) và `172.18.0.1` (Docker bridge gateway).
- **Wazuh Authd (`L280-L292`):** Bật trên `TCP 1515`, `use_source_ip=no`, `purge=yes`, `use_password=no`.
- **Modules:** `rootcheck` (`12h`), `syscollector` (`1h`), `sca` (`12h`), `vulnerability-detection` (`60m`), `syscheck` FIM (`12h`, `alert_new_files=yes`) đang bật; `cis-cat` và `osquery` tắt; khối `<active-response>` được comment out (`L231-L235`).
- **Shared Agent Config (`[VERIFIED]`):** Script [enable-archives.sh](file:///d:/D/TLCN/soc-home-lab/docker/config/logs/enable-archives.sh#L6-L7) chạy khi khởi tạo manager, sao chép [agent.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/network/agent.conf#L1-L11) vào `/var/ossec/etc/shared/network-sensors/agent.conf`, cấu hình agent Linux thuộc nhóm `network-sensors` đọc JSON từ `/var/log/suricata/eve.json` và `/opt/zeek/logs/current/*.log`.

### 2.3. Filebeat Configuration (`[VERIFIED]`)

Kiểm tra `/etc/filebeat/filebeat.yml` trong container `docker-wazuh.manager-1`:
- `filebeat.modules`: module `wazuh` bật **cả `alerts.enabled: true` và `archives.enabled: true`** (do `enable-archives.sh` dòng `L4` tự động sửa `enabled: false` thành `enabled: true` mỗi lần container manager khởi động).
- `output.elasticsearch`: trỏ `https://wazuh.indexer:9200`, `ssl.verification_mode: 'full'` với `/etc/ssl/root-ca.pem`, `/etc/ssl/filebeat.pem`, `/etc/ssl/filebeat.key`.
- `setup.template`: nạp `/etc/filebeat/wazuh-template.json` với `setup.ilm.enabled: false`.

---

## 3. Decoders, Custom Rules & Ingest Pipelines

### 3.1. Decoders (`[VERIFIED]`)

- Trong [wazuh_manager.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/wazuh_cluster/wazuh_manager.conf#L257-L270):
  - Nạp bộ mặc định `ruleset/decoders` nhưng **loại trừ (`<decoder_exclude>`) `0085-dovecot_decoders.xml`**, và loại trừ rule mặc định `0215-policy_rules.xml`.
  - Nạp thư mục tùy biến `/var/ossec/etc/decoders` hiện có 2 tệp: `local_decoder.xml` (`815` bytes) và `soc_mail_decoders.xml` (`6,098` bytes — decoder Dovecot tương thích Wazuh 4.9 xử lý chuỗi `session=<...>` và chuẩn hóa user không kèm ngoặc nhọn).

### 3.2. Custom Rules (`[VERIFIED]`)

- **Tệp đang chạy trong container:** `/var/ossec/etc/rules/incident_response_rules.xml` (`26,018` bytes), được bind-mount từ [docker/wazuh_local_rules.xml](file:///d:/D/TLCN/soc-home-lab/docker/wazuh_local_rules.xml) (`484` dòng).
- **Tổng số rule tùy biến:** **66 rules** chia làm 3 khối `<group>`:

| Dải Rule ID | Nhóm (`<group>`) | Nguồn log / Parent SID | Mục tiêu phát hiện chính |
|---|---|---|---|
| `100110–100112` | `local,network,zeek` | Zeek JSON (`decoded_as=json`) | `100110` (level 0) base telemetry; `100111` (level 5) `notice.log`; `100112` (level 3) `weird.log`. |
| `100100–100105`, `100107–100108` | `local,incident_response` (`scenario1`, `scenario2`, `execution`, `discovery`, `collection`, `possible_exfiltration`) | Sysmon EID 1 (`61603,92032,92052`) | `mshta` HTA (`100100`, lvl 12), PS `-enc` (`100101`, lvl 10), `whoami` (`100102/100107`), `systeminfo` (`100103`), `dir /s`/`Get-ChildItem` (`100104`), PS `ReadAllBytes` + `.Write`/`UploadFile` (`100105`, lvl 12), đọc file nhạy cảm (`100108`). |
| `100120–100123` | `local,incident_response` (`scenario1/2/3`) | Sysmon EID 3 (`61605,92101,92107`) | Kết nối tới `10.10.50.25:4444` (`100120`, lvl 12), `10.10.50.25:9999` (`100121`, lvl 10), Windows `:2222` (`100122`, lvl 8), `10.10.20.11:22` (`100123`, lvl 5). |
| `100130–100134` | `local,incident_response` (`scenario2`) | Sysmon EID 1 | Nmap `-sV`/`-p` tới `10.10.20.11`, `where nmap/curl`, `curl -I` tới `:80/:8080`, tìm `id_rsa`/`id_ed25519`, PS `TcpClient` scan `10.10.20.11`. |
| `100140–100142` | `local,incident_response` (`scenario3`) | Sysmon EID 1 | `netsh portproxy` `2222 -> 10.10.20.11:22` (`100140`, lvl 12), `netsh advfirewall` mở `2222` (`100141`, lvl 10), `netstat`/`findstr 2222` (`100142`, lvl 5). |
| `100200–100205` | `local,incident_response` (`scenario3`, `correlation`) | Linux `sshd` (`5710,5760,5716,5715`), Win Security (`60122`) | Brute-force SSH/Windows 5 lần/120s (`100200–100203`), SSH login thành công user `soc` (`100205`), và thành công sau brute-force (`100204`, lvl 13). |
| `100300`, `100310–100313` | `local,incident_response` (`scenario2`, `correlation`) | Firewall DROP (`4101`), Zeek `conn.log` (`100110`), Suricata `flow` (`86600`) | 8x DROP diff port/60s (`100300`); 4/8 cổng tới `10.10.20.11` trong 60s (`100311`, `100313`). |
| `101000–101321` (32 rules) | `local,soc_extended` (`web_attack`, `mail`, `network_scan`, `dns_anomaly`, `attack_chain`, `correlation`) | Web (`31100–31109`), Postfix/Dovecot (`3301–3395`, `9700–9707`), Zeek/Suricata, `sshd`, Sysmon | SQLi/XSS/LFI/CmdInj/Scanner bursts (`101000–101013`); Mail SMTP/IMAP brute-force & login-after-brute (`101100–101106`, lvl 13); Portscan tổng quát 10 cổng, DNS NXDOMAIN/tunneling, file nguy hiểm (`101200–101214`); SSH non-`soc` success-after-brute (`101301`, lvl 13), web/mail spawn shell (`101310`, lvl 12), xóa shadow copy (`101311`), generic `portproxy` (`101312`), chuỗi HTA->Exfil (`101320`, lvl 14) và HTA->EncodedPS (`101321`, lvl 13). |

> **Lưu ý (`[CONFIGURATION MISMATCH]`):** Tệp `docker/wazuh_rules/incident_response_rules.xml` chỉ là bản sao lưu tham chiếu (không mount); tệp `docker/wazuh_rules/local_rules.xml` là bản cũ 19 dòng (không mount); còn [soc-agent/resources/wazuh_local_rules.xml](file:///d:/D/TLCN/soc-agent/resources/wazuh_local_rules.xml) (`6,080` bytes) là bản cũ chưa cập nhật 66 rule.

### 3.3. Pipeline Chuẩn hóa của `logs.bootstrap` ([bootstrap.py](file:///d:/D/TLCN/soc-home-lab/docker/config/logs/bootstrap.py)) (`[VERIFIED]`)

Container `docker-logs.bootstrap-1` chạy vòng lặp mỗi `30` giây (`L188-L203`) thực hiện:
1. Cài 3 pipeline thành phần và 1 pipeline gộp `soc-unified-final-v1`:
   - `soc-network-normalize-v1` ([normalize.painless](file:///d:/D/TLCN/soc-home-lab/docker/config/logs/normalize.painless)): Tách/đổi tên `data.id` (object hoặc `id.*` của Zeek) sang `data.zeek_id` để tránh xung đột mapping `data.id: keyword` của Wazuh; giữ nguyên `full_log`; điền `event.{module,dataset,kind,category}`, `source.{ip,port}`, `destination.{ip,port}`, `network.{transport,community_id}`, `zeek.uid`, `suricata.flow_id`.
   - `soc-source-classify-v1` ([classify.painless](file:///d:/D/TLCN/soc-home-lab/docker/config/logs/classify.painless) + Grok cho Dovecot/Postfix): Phân loại `postfix`, `dovecot`, `web`, `linux_auth`, `windows`, `auditd`, `clamav`, `fim`, điền `soc_mail.*`.
   - `soc-unified-time-v1`: Tính trường `soc_time` theo thứ tự ưu tiên `@timestamp` -> `timestamp` -> `event.created` -> `vulnerability.detected_at` -> `event.ingested` -> `{{_ingest.timestamp}}` (`ingest_fallback`), lưu nguồn vào `soc_time_source`.
2. Gắn `soc-unified-final-v1` vào cuối `filebeat-*-wazuh-alerts-pipeline` và `filebeat-*-wazuh-archives-pipeline` (`L60-L72`), và cài legacy templates `soc-network-logs` (`order: 100`) và `soc-unified-time` (`order: 200`).
3. Backfill `soc_time` qua `_update_by_query` cho các index chưa có, và đưa mọi open index không bắt đầu bằng dấu chấm (`.`) vào alias chỉ đọc `logs-all` (`L153-L167`).
4. Cấu hình Dashboard index pattern mặc định là `logs-*` dùng `timeFieldName: soc_time`, và chạy `setup_dashboard.py` tạo dashboard `soc-unified-logs` cùng 7 saved searches (`L169-L186`).

---

## 4. Phân biệt Dữ liệu: Raw Events, Archived Events, Rule-matched Alerts & Indexed Data

Đây là điểm cốt lõi khi phân tích hoặc viết query kiểm chứng:

| Tầng dữ liệu | Vị trí lưu trữ | Điều kiện xuất hiện | Trạng thái thực tế (`[VERIFIED]`) |
|---|---|---|---|
| **1. Raw Events (Sự kiện nguồn thô)** | Nằm trên máy nguồn (`/var/log/suricata/eve.json`, `/opt/zeek/logs/current/*.log`, Windows `EventChannel`, `/var/log/audit/audit.log`, syslog pfSense) hoặc trong gói tin TCP `1514`/UDP `514` gửi tới `wazuh-remoted`. | Được tạo khi công cụ/endpoint sinh log và Wazuh Agent đọc được tệp/channel. | Dữ liệu mới từ VM hiện tạm ngừng do 4 VM agent đều `Disconnected` / `Never connected`. |
| **2. Archived Events (Mọi sự kiện qua `analysisd`)** | Disk Manager: `/var/ossec/logs/archives/archives.json` & `archives.log` -> Indexer: **`wazuh-archives-4.x-*`** | Bất kỳ event nào qua `wazuh-analysisd` (kể cả **không khớp rule** hoặc **level < 3** như Zeek `conn.log`, `dns.log`, `telemetry.log`, rule `100110` level `0`) đều được ghi do `<logall_json>yes</logall_json>` và Filebeat `archives.enabled: true`. | **12 index ngày (`2026.10.26` – `2026.11.22`), tổng `443,490` documents.** Phân bổ agent: `soc` (`406,756`), `app` (`15,355`), `wazuh.manager` (`12,680`), `windows01` (`8,699`). |
| **3. Rule-matched Alerts (Cảnh báo đạt ngưỡng)** | Disk Manager: `/var/ossec/logs/alerts/alerts.json` & `alerts.log` -> Indexer: **`wazuh-alerts-4.x-*`** | Chỉ các event khớp decoder/rule và có `rule.level >= 3` (`<log_alert_level>3</log_alert_level>`). | **13 index ngày (`2026.10.25` – `2026.11.22`), tổng `8,104` documents.** Phân bổ agent: `wazuh.manager` (`3,501`), `windows01` (`2,144`), `app` (`1,889`), `soc` (`570`). Có bao gồm bản ghi `soc-replay/...` từ các đợt kiểm thử rule ngày `2026-11-13`/`14`/`19`. |
| **4. Indexed Data & Unified View** | OpenSearch Indexer (`wazuh-alerts-*`, `wazuh-archives-*`, `wazuh-monitoring-*`, `wazuh-statistics-*`, `wazuh-states-vulnerabilities-*`) và alias `logs-all`. | Qua pipeline Filebeat + `soc-unified-final-v1`, được bổ sung `soc_time`, `event.module`, `source.ip`, `destination.ip`, v.v. | Cluster `opensearch` trạng thái **`green`**, `1` node, `94` active primary shards, `0` unassigned shards. **Chưa có ISM retention policy nào** (`total_policies: 0` trên `/_plugins/_ism/policies`). |

> **Lưu ý quan trọng:** Việc không có bản ghi trong `wazuh-alerts-*` **không đồng nghĩa** với thiếu log. Ví dụ điển hình: Zeek `conn.log` và `dns.log` (rule `100110` level `0`) có hàng trăm nghìn bản ghi trong `wazuh-archives-*` (`164,456` `telemetry.log`, `36,962` `dns.log`, `13,318` `conn.log`), nhưng không tạo alert trong `wazuh-alerts-*` trừ khi kích hoạt correlation rule (như `100311` / `101200`).

---

## 5. Wazuh API, Indexer API & Luồng Kết nối

| Giao diện / API | Endpoint Docker nội bộ | Endpoint Host | Cơ chế xác thực | Kiểm chứng thực tế (`[VERIFIED]`) |
|---|---|---|---|---|
| **Wazuh Indexer (OpenSearch)** | `https://wazuh.indexer:9200` | `https://localhost:9200` | HTTP Basic Auth (`INDEXER_USERNAME` / `INDEXER_PASSWORD` từ `internal_users.yml`), TLS self-signed CA (`root-ca.pem`) | Từ host (`curl` unauth): HTTP `401`. Từ `soc-agent-server` và `logs.bootstrap` (Basic Auth): HTTP `200`, cluster `green`. |
| **Wazuh Manager REST API** | `https://wazuh.manager:55000` | `https://localhost:15150` *(LƯU Ý: README ghi nhầm 55000)* | `POST /security/user/authenticate` (Basic Auth `API_USERNAME` / `API_PASSWORD`) trả về JWT Bearer token | Từ host (`curl` unauth on `15150`): HTTP `401`. Từ `soc-agent-server` tới `https://wazuh.manager:55000`: HTTP `200`, nhận JWT và gọi `/manager/info` thành công (`v4.9.0`, `tz_name: UTC`). |
| **Wazuh Dashboard** | `https://wazuh.dashboard:5601` | `https://localhost:443` | Form/Cookie auth (`DASHBOARD_USERNAME` / `INDEXER_USERNAME`), kết nối ngầm tới Indexer & Manager API (`wazuh.yml`) | Từ host `https://127.0.0.1:443/app/login`: HTTP `200`. |

---

## 6. Đường đi Log từ Nguồn Tới Wazuh (Summary)

1. **pfSense (`10.10.40.13`)**: Firewall/filterlog syslog -> UDP `514` -> `wazuh-remoted` (`allowed-ips` `10.10.40.13`, `172.18.0.1`) -> `wazuh-analysisd` -> `archives.json` (`location: 172.18.0.1` có `2,256` docs trong archives, `1,814` docs trong alerts `[VERIFIED]` — lưu ý NAT/bridge Docker khiến một số gói hiển thị nguồn `172.18.0.1`).
2. **Ubuntu Sensor (`10.10.40.12`, agent `003`/`soc`)**: `/var/log/suricata/eve.json` & `/opt/zeek/logs/current/*.log` -> Wazuh Agent (group `network-sensors`) -> TCP `1514` -> `wazuh-remoted` -> `wazuh-analysisd` -> `archives.json` & `alerts.json` (nếu level >= 3).
3. **Windows Endpoint (`10.10.40.10`, agent `005`/`windows01`)**: EventChannel (Sysmon `1,3,22`, PowerShell `4104`, Security `4624/4625`) -> Wazuh Agent -> TCP `1514` -> `wazuh-remoted` -> `wazuh-analysisd` -> `archives.json` & `alerts.json`.
4. **Linux App Server (`10.10.40.11`, agent `004`/`app`)**: `/var/log/audit/audit.log`, `journald`, `/var/log/nginx/access.log`, Postfix/Dovecot, SCA/Syscollector -> Wazuh Agent -> TCP `1514` -> `wazuh-remoted` -> `wazuh-analysisd` -> `archives.json` & `alerts.json`.
5. **Chưa kiểm chứng trực tiếp (`[NOT VERIFIED]`):** Cấu hình thực tế bên trong 4 VM (file `/var/ossec/etc/ossec.conf` trên `soc`/`app`/`windows01`, cấu hình Remote Logging trong pfSense GUI, và cấu hình `auditd`/Nginx/Dovecot/Postfix trên VM `app`) vì các VM hiện không chạy/ngắt kết nối.
