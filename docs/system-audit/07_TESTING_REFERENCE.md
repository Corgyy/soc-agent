# 07 — Tài liệu Tham chiếu Phục vụ Kiểm thử & Debug (`Testing Reference`)

> **Phân loại tài liệu:** Technical System Audit (Read-Only Reference)  
> **Mục đích:** Cung cấp sẵn danh sách cổng, endpoint, cấu trúc truy vấn OpenSearch, lệnh CLI/API, nguồn log và danh mục Rule ID đã xác minh để kỹ sư/AI Agent tiếp theo thiết kế bài test và debug ngay mà không cần khảo sát lại từ đầu.  
> **Cảnh báo an toàn:** Toàn bộ các ví dụ dưới đây đều sử dụng placeholder cho credential; tuyệt đối không hardcode mật khẩu thật khi chạy hoặc lưu vào git.

---

## 1. Bảng Endpoints, Ports & Đường Truy cập Thực tế (`[VERIFIED]`)

| Thành phần | URL từ Windows Host | URL từ trong mạng `docker_default` | Cơ chế Auth | Health / Smoke Check |
|---|---|---|---|---|
| **SOC Agent (LangGraph API)** | `http://127.0.0.1:2024` | `http://soc-agent-server:2024` (container `172.18.0.4`) | Không bật auth | `GET http://127.0.0.1:2024/ok` -> `{"ok": true}`<br>`GET http://127.0.0.1:2024/docs` (Swagger/OpenAPI) |
| **Wazuh Indexer (OpenSearch)** | `https://127.0.0.1:9200` | `https://wazuh.indexer:9200` (`172.18.0.3`) | HTTP Basic Auth (`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`), self-signed TLS | `GET /_cluster/health` -> `"status": "green"` |
| **Wazuh Manager REST API** | `https://127.0.0.1:15150` *(LƯU Ý: không phải 55000)* | `https://wazuh.manager:55000` (`172.18.0.5`) | `POST /security/user/authenticate` (Basic Auth -> JWT Bearer) | `GET /manager/info` (kèm `Authorization: Bearer <JWT>`) |
| **Wazuh Dashboard** | `https://127.0.0.1:443` | `https://wazuh.dashboard:5601` (`172.18.0.6`) | Login UI (`DASHBOARD_USERNAME` / `INDEXER_USERNAME`) | `GET https://127.0.0.1:443/app/login` -> HTTP `200` |
| **Wazuh Agent Receiver** | `0.0.0.0:1514/tcp` (events), `1515/tcp` (authd) | `wazuh.manager:1514`, `:1515` | Wazuh Agent Key + TLS/TCP | `docker exec docker-wazuh.manager-1 /var/ossec/bin/agent_control -l` |
| **Wazuh Syslog Receiver** | `0.0.0.0:514/udp` | `wazuh.manager:514/udp` | Lọc IP nguồn (`allowed-ips`: `10.10.40.13`, `172.18.0.1`) | Kiểm tra `<remote>` trong [wazuh_manager.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/wazuh_cluster/wazuh_manager.conf#L33-L39) |

---

## 2. Mẫu Truy vấn OpenSearch Indexer Read-Only (`:9200`)

### 2.1. Kiểm tra Tình trạng Index & Số lượng Event theo Nguồn
- `GET /_cat/indices?v&s=index` — xem danh sách toàn bộ `wazuh-alerts-4.x-*` và `wazuh-archives-4.x-*`.
- `GET /_plugins/_ism/policies` — kiểm tra chính sách retention (hiện tại `0`).
- **Thống kê theo agent và nguồn log trong `wazuh-archives-*` (hoặc `logs-all`):**
```json
POST /wazuh-archives-*/_search
{
  "size": 0,
  "aggs": {
    "min_ts": { "min": { "field": "@timestamp" } },
    "max_ts": { "max": { "field": "@timestamp" } },
    "agents": { "terms": { "field": "agent.name", "size": 20 } },
    "locations": { "terms": { "field": "location", "size": 25 } }
  }
}
```

### 2.2. Truy vấn Alert vs Raw Event theo IOC (giống logic `WazuhLiveClient`)
> Lưu ý: Dùng `wazuh-alerts-*` để tìm cảnh báo đã khớp rule (`level >= 3`); dùng `wazuh-archives-*` (hoặc `wazuh-alerts-*,wazuh-archives-*` / `logs-all`) để tìm cả sự kiện Zeek/Suricata/Sysmon không sinh alert.
```json
POST /wazuh-alerts-*,wazuh-archives-*/_search
{
  "size": 100,
  "track_total_hits": true,
  "query": {
    "bool": {
      "filter": [
        { "range": { "timestamp": { "gte": "now-14d/d", "lte": "now" } } }
      ],
      "should": [
        { "match": { "data.srcip": "<TARGET_IOC>" } },
        { "match": { "data.dstip": "<TARGET_IOC>" } },
        { "match": { "agent.ip": "<TARGET_IOC>" } },
        { "match_phrase": { "data.win.eventdata.destinationIp": "<TARGET_IOC>" } },
        { "match_phrase": { "data.win.eventdata.sourceIp": "<TARGET_IOC>" } },
        { "match_phrase": { "data.win.eventdata.commandLine": "<TARGET_IOC>" } },
        { "match_phrase": { "data.win.eventdata.targetFilename": "<TARGET_IOC>" } },
        { "wildcard": { "full_log": "*<TARGET_IOC>*" } }
      ],
      "minimum_should_match": 1
    }
  },
  "sort": [{ "timestamp": { "order": "desc" } }]
}
```

### 2.3. Lọc Riêng Dữ liệu Đã Chuẩn hóa bởi `logs.bootstrap` (`soc_time`)
```json
POST /logs-all/_search
{
  "size": 50,
  "query": {
    "bool": {
      "filter": [
        { "range": { "soc_time": { "gte": "now-24h", "lte": "now" } } },
        { "term": { "event.module": "zeek" } }
      ]
    }
  },
  "sort": [{ "soc_time": { "order": "desc" } }]
}
```
*(Gợi ý tách dữ liệu test replay khỏi live VM: lọc loại trừ `location` bắt đầu bằng `soc-replay/`).*

---

## 3. Lệnh & Endpoint Thực thi SOC Agent (`[VERIFIED]` Schema & Entrypoints)

### 3.1. Truy vấn LangGraph Studio API (`http://127.0.0.1:2024`)
- **Kiểm tra graph & schema:**
  - `POST http://127.0.0.1:2024/assistants/search` với `{}` -> lấy `assistant_id` (`bf4592b2-e8c4-5aa6-8f43-7b5e2b926aea` cho `investigation_orchestrator`).
  - `GET http://127.0.0.1:2024/assistants/bf4592b2-e8c4-5aa6-8f43-7b5e2b926aea/schemas` -> xem input/output JSON schema.
- **Tạo thread & chạy điều tra Live (stateless `/runs/wait` hoặc theo thread):**
```json
POST http://127.0.0.1:2024/runs/wait
{
  "assistant_id": "investigation_orchestrator",
  "input": {
    "ioc": "10.10.10.11",
    "mode": "wazuh_live",
    "target_timestamp": "2026-11-13T00:00:00Z",
    "time_window_minutes": 15,
    "output_dir": "./reports/test_run_01"
  }
}
```
- **Time-First / Zero-IOC Hunting:** Đặt `"ioc": null` và truyền `"target_timestamp"` + `"time_window_minutes"`.

### 3.2. Các Script Tiện ích & CLI Đã Có Sẵn Trong Repo
| Tác vụ | Lệnh tham chiếu | Ghi chú |
|---|---|---|
| **Kiểm tra cấu hình LLM (không tốn token)** | `docker exec -w /app soc-agent-server python scripts/check_llm.py` | Thêm `--probe` nếu muốn test 1 request thật tới DeepSeek |
| **Xuất inventory & corpus độc lập từ Wazuh** | `docker exec -w /app soc-agent-server python scripts/inspect_live_evidence.py --ioc <IOC> --output ./reports/inv.json` | Read-only scroll query trực tiếp OpenSearch (`:9200`) |
| **Chạy 1 ca điều tra Live qua CLI (có `run_summary.json`)** | `docker exec -w /app soc-agent-server python scripts/run_live_case.py --ioc <IOC> --output-dir ./reports/case_01` | Xuất kèm `IR_REPORT_<IOC>.md`, `.html`, `ANALYST_EXECUTION_TRACE.md` |
| **Chạy CLI `main.py` qua `soc-cli`** | `doppler run -- docker compose run --rm soc-cli --mode wazuh_live --ioc <IOC> --target-timestamp <ISO8601> --output-dir ./reports/cli_01` | Lưu ý `main.py` chưa nhận `--mode wazuh_offline` (dùng `--mode botsv1_offline --alert-file ...` để chạy offline file Wazuh) |
| **Chạy Mini-SOAR Listener 1 lần (batch test)** | `docker exec -w /app soc-agent-server python scripts/wazuh_alert_listener.py --poll-once --min-level 10 --output-dir ./reports/soar_test` | Chỉ kích hoạt điều tra nếu có alert `level >= 10` trong `15` phút gần nhất |
| **Chạy bộ Unit/Integration Tests** | `python -m pytest` (trên môi trường dev) | Dùng `pytest.ini` tại root `soc-agent` |

---

## 4. Danh mục Log Sources, Locations & Custom Rule IDs

### 4.1. Nguồn Log Thực tế Đã Quan sát Trong OpenSearch (`[VERIFIED]`)

| Agent Name (ID) | Location trong OpenSearch | Nội dung |
|---|---|---|
| `soc` (`003`) | `/opt/zeek/logs/current/{telemetry,dns,conn,http,files,notice,stats,capture_loss}.log` | Zeek JSON logs (`community_id` bật; `data.zeek_id` đã normalize) |
| `soc` (`003`) | `/var/log/suricata/eve.json` | Suricata 8.0.7 EVE JSON |
| `windows01` (`005`) | `EventChannel` | Sysmon (`1,3,22` được xác nhận; `11` thiếu trong XPath cũ), PowerShell `4104`, Windows Security `4624/4625` |
| `app` (`004`) | `/var/log/audit/audit.log`, `journald`, `/var/log/nginx/access.log`, `syscollector`, `sca`, `syscheck`, `rootcheck` | Linux auth/SSH/sudo, Postfix/Dovecot mail, Nginx web access, Auditd process execution |
| `wazuh.manager` (`000`) | `172.18.0.1`, `syscollector`, `sca`, `vulnerability-detector`, `df -P`, `netstat listening ports`, `last -n 20` | Syslog từ pfSense qua Docker bridge (`172.18.0.1`) + telemetry nội bộ manager |

### 4.2. Bản đồ Custom Rule IDs ([docker/wazuh_local_rules.xml](file:///d:/D/TLCN/soc-home-lab/docker/wazuh_local_rules.xml))

- `100110–100112`: Zeek JSON base/notice/weird.
- `100100–100108`: Windows Sysmon EID 1 (HTA `mshta`, PS `-enc`, `whoami`, `systeminfo`, `dir /s`, PS file-read + exfil).
- `100120–100123`: Windows Sysmon EID 3 (C2 `:4444`, exfil `:9999`, pivot `:2222`, Linux SSH `:22`).
- `100130–100134`: Windows Recon tới `10.10.20.11` (`nmap`, `where`, `curl -I`, tìm SSH keys, PS TcpClient scan).
- `100140–100142`: Windows Pivot (`netsh portproxy`, `netsh advfirewall`, `netstat`/`findstr 2222`).
- `100200–100205`: SSH & Windows Brute-force + Success-after-bruteforce (`100204` level 13 cho user `soc`).
- `100300`, `100310–100313`: Firewall DROP portscan & Zeek/Suricata 4-port scan correlation.
- `101000–101013`: Extended Web attacks (SQLi, XSS, traversal, cmd injection, web scanners).
- `101100–101106`: Extended Mail attacks (Postfix SASL/relay abuse, Dovecot brute-force & compromise).
- `101200–101214`: Extended Network/DNS/File/IDS anomalies (generic 10-port scans, 30x NXDOMAIN, long DNS labels, dangerous Zeek file extensions).
- `101300–101321`: Extended Host & Attack Chains (non-`soc` SSH compromise `101301`, web/mail spawned shell `101310`, shadow-copy delete `101311`, generic `portproxy` `101312`, HTA->Exfil `101320`, HTA->EncodedPS `101321`).

---

## 5. Checklist Kiểm chứng Trước Khi Chạy Bài Test Thực nghiệm Tiếp Theo

1. **Kiểm tra VM & Agent Online:** Khởi động các VMware VMs (`pfSense`, `Ubuntu Sensor`, `windows01`, `app`), sau đó chạy `docker exec docker-wazuh.manager-1 /var/ossec/bin/agent_control -l` để xác nhận `soc`, `app`, `windows01` chuyển từ `Disconnected` sang `Active`.
2. **Kiểm tra đồng bộ đồng hồ (NTP / UTC):** Đảm bảo giờ trên Windows Host, các VM và OpenSearch khớp nhau (tránh sai lệch `> 5 phút` gây cảnh báo `clock_skew` trong `evidence.py` hoặc trượt cửa sổ thời gian của `WazuhLiveClient`).
3. **Xác nhận phạm vi Sensor & Sysmon:**
   - Nếu test tấn công đi từ Kali (`10.10.50.25`), kiểm tra `nftables` trên Ubuntu Sensor đã queue cả `10.10.50.0/24` vào Suricata NFQUEUE chưa.
   - Nếu cần bằng chứng `FileCreate` trên Windows, kiểm tra Sysmon config và Wazuh `ossec.conf` trên `windows01` đã thu Event ID `11` chưa.
4. **Xác nhận SOC Agent & LLM Ready:** Chạy `check_llm.py` (`--probe` nếu được phép test live) và kiểm tra `GET http://127.0.0.1:2024/ok` trước khi kích hoạt điều tra.
5. **Tái tạo container nếu chỉnh sửa Compose/Decoder:** Lưu ý `docker-wazuh.manager-1` và `soc-agent-server` hiện có bind-mount drift nhỏ so với `docker-compose.yml` của hai repo (đặc biệt `dovecot_4.9_compat_decoders.xml` trên `wazuh.manager`).
