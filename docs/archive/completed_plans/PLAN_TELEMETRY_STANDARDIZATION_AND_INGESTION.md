# Kế Hoạch Chuẩn Hóa Telemetry & Tích Hợp Wazuh SIEM Cho SOC Agent
*(Wazuh-Compliant Hybrid Pipeline & Telemetry Ingestion Plan)*

- **Tác giả:** Antigravity (AI Technical Architect) & SOC Engineering Team
- **Phiên bản:** `1.3.0` (Cập nhật Kiến Trúc Chuẩn Hóa: SOC Agent 100% Thuần JSON)
- **Mục tiêu:** Xây dựng quy trình chuẩn hóa kho log mẫu (`data/logs_example/`) về **JSON chuẩn Wazuh Schema** bằng **Project Skill** độc lập, đồng thời nâng cấp toàn diện các năng lực phân tích của SOC Agent để truy vấn và xử lý thuần thục các nguồn dữ liệu **Wazuh Document JSON**, sẵn sàng kết nối trực tiếp với cụm **Wazuh SIEM Live**.

---

> [!CAUTION]
> ## 🔴 RÀNG BUỘC BẮT BUỘC: TUYỆT ĐỐI KHÔNG ĐƯỢC SỬ DỤNG GIT
> - **Nghiêm cấm tuyệt đối việc sử dụng bất kỳ câu lệnh Git nào** (`git commit`, `git push`, `git checkout`, `git add`, `git reset`, `git clone`, `git branch`...).
> - Mọi thao tác quản lý phiên bản, kiểm tra lịch sử commit và đồng bộ repository do **chính người dùng kiểm soát bằng tay**.
> - Quá trình tải dữ liệu, sao chép tệp, chuẩn hóa schema bắt buộc phải sử dụng thư viện chuẩn của Python (`os`, `shutil`, `urllib`, `json`) hoặc PowerShell filesystem API, tuyệt đối không gọi Git CLI.

---

## 🏗️ 1. Phân Định Ranh Giới Kiến Trúc: Lớp Ingestion vs Lớp SOC Agent

```mermaid
flowchart TD
    subgraph RawLayer ["1. Lớp Nguồn Dữ Liệu Thô (Raw Telemetry)"]
        RawEVTX[".evtx Binary (Windows)"]
        RawCSV["pfSense filterlog (CSV Syslog)"]
        RawLinux["Linux auth_sshd.log (Text)"]
        RawZeek["Zeek conn.log / dns.log (TSV)"]
        RawSuri["Suricata eve.json"]
    end

    subgraph IngestionLayer ["2. Lớp Tiền Xử Lý & Chuẩn Hóa (Ingestion Layer)"]
        direction TB
        LiveWazuh["MÔI TRƯỜNG LIVE LAB:<br/>Wazuh Decoders & Ruleset Engine<br/>(/var/ossec/bin/wazuh-analysisd)"]
        OfflineSkill["MÔI TRƯỜNG OFFLINE LAB:<br/>Project Skill telemetry_normalizer<br/>(skills/telemetry_normalizer/normalize_telemetry.py)"]
    end

    subgraph JsonLayer ["3. Lớp Chuẩn Hóa Dữ Liệu (100% Standard JSON)"]
        WazuhDocs["Cấu trúc Wazuh Document Schema:<br/>[ { timestamp, rule, agent, data }, ... ]<br/>- data/logs_json/*.json (Offline Baseline)<br/>- Wazuh Indexer OpenSearch :9200 (Live SIEM)"]
    end

    subgraph AgentLayer ["4. Lớp Điều Tra & Phân Tích (SOC Agent Layer)"]
        direction TB
        TelemetryEngine["orchestrator/telemetry_engine.py<br/>(Bộ máy truy vấn & bộ nhớ đệm JSON)"]
        HostSkill["skills/log-collector/ (Host Analyzer)"]
        NetSkill["skills/network-analyzer/ (Network Analyzer)"]
        TriageSkill["skills/alert-triage/ (Alert Triage)"]
        CorrelateSkill["skills/correlation-analyzer/ (Event Correlator)"]
        LangGraph["orchestrator/nodes.py & graph.py (LangGraph CaseState)"]
    end

    RawLayer --> IngestionLayer
    IngestionLayer --> JsonLayer
    JsonLayer ==>|CHỈ ĐỌC DỮ LIỆU ĐÃ LÀ JSON| AgentLayer
    TelemetryEngine --> HostSkill
    TelemetryEngine --> NetSkill
    TelemetryEngine --> TriageSkill
    TelemetryEngine --> CorrelateSkill
    HostSkill & NetSkill & TriageSkill & CorrelateSkill --> LangGraph
```

### Nguyên tắc bất di bất dịch của hệ thống:
1. **SOC Agent KHÔNG BAO GIỜ phải đọc file nhị phân `.evtx` hay tự bóc tách CSV/Syslog thô:**
   - Việc chuyển đổi từ file thô (`.evtx`, CSV, TSV, Syslog) sang cấu trúc Document là trách nhiệm duy nhất của **Lớp Ingestion** (Wazuh Decoders trên Live Lab, hoặc Project Skill `telemetry_normalizer` ở môi trường Offline).
2. **SOC Agent là hệ thống THUẦN JSON (100% JSON-Native):**
   - Mọi truy vấn từ Agent (dù đọc từ `data/logs_json/*.json` hay từ API OpenSearch của Wazuh Indexer `:9200`) đều nhận về **dữ liệu JSON đã được chuẩn hóa**.
3. **Bản chất vấn đề cần giải quyết ở Giai đoạn 2:**
   - Các skill hiện tại (`log-collector`, `network-analyzer`) được viết cứng để đọc JSON theo cấu trúc Splunk BOTSv1 (`result._raw` chứa chuỗi XML và các trường phẳng `src_ip`, `dest_ip`).
   - Khi nhận dữ liệu JSON chuẩn của Wazuh, các skill này không hiểu được cấu trúc trường `data.srcip`, `data.dstip`, `data.win.eventdata`, `data.action`. Nhiệm vụ của Giai đoạn 2 là dạy cho Agent hiểu và phân tích thành thạo các cấu trúc **Wazuh JSON** này.

---

## 🐳 2. Hiện Trạng Cụm Wazuh Docker Đang Chạy (Live Environment)

Cụm máy chủ Wazuh v4.9.0 đang hoạt động trực tiếp trong Docker trên hệ thống:

| Tên Container | Hình ảnh (Image) | Trạng thái | Cổng dịch vụ (Ports) | Vai trò trong hệ thống |
| :--- | :--- | :---: | :--- | :--- |
| **`docker-wazuh.manager-1`** | `wazuh/wazuh-manager:4.9.0` | **Up (Active)** | `55000/tcp` (API), `514/udp` (Syslog), `1514-1515/tcp` | Lõi xử lý luật & giải mã (Analysis Engine & `wazuh-logtest`) |
| **`docker-wazuh.indexer-1`** | `wazuh/wazuh-indexer:4.9.0` | **Up (Active)** | `9200/tcp` (OpenSearch REST API) | Cơ sở dữ liệu lưu trữ Document JSON |
| **`docker-wazuh.dashboard-1`** | `wazuh/wazuh-dashboard:4.9.0` | **Up (Active)** | `443->5601/tcp` | Giao diện quản trị SOC Dashboard |
| **Mạng nội bộ (Network)** | `docker_default` | - | - | Mạng cầu nối giữa SOC Agent và cụm Wazuh |

---

## 📅 3. Kế Hoạch Triển Khai Chi Tiết 3 Giai Đoạn

### GIAI ĐOẠN 1: Xây Dựng Project Skill & Chuẩn Hóa Logs Sang Standard JSON (ĐÃ HOÀN THÀNH)
- [x] Tạo Project Skill độc lập `skills/telemetry_normalizer/` kèm `SKILL.md`.
- [x] Tái hiện các bộ Decoders của Wazuh (`0540-pfsense_rules.xml`, `0095-sshd_rules.xml`...).
- [x] Sử dụng `python-evtx` bóc tách nhị phân `.evtx` sang JSON chuẩn `EventData`.
- [x] Hoàn thành chuẩn hóa 3,661 sự kiện thành 6 tệp Standard JSON mảng trong `data/logs_json/`:
  - `pfsense_standard.json` (16 events, Rule 87701)
  - `linux_auth_standard.json` (519 events, Rule 5710)
  - `zeek_flows_standard.json` (1,479 events, Rule 87600)
  - `suricata_alerts_standard.json` (500 events, Rule 86600)
  - `mordor_sysmon_standard.json` (1,000 events, Rule 08102)
  - `windows_evtx_standard.json` (147 events, Rule 09010)

---

### GIAI ĐOẠN 2: Nâng Cấp SOC Agent Đọc & Phân Tích Wazuh Document JSON

Áp dụng phương pháp **Vertical Slicing** và **TDD (Test-Driven Development)**:

#### Task 2.1: Xây dựng Bộ Truy Vấn Dữ Liệu Hợp Nhất (`orchestrator/telemetry_engine.py`)
- **Mục tiêu**: Thay thế toàn bộ việc đọc file theo dòng bằng shell `findstr`/`grep`. Xây dựng một engine truy vấn dữ liệu JSON hiệu năng cao, đọc Standard JSON Array `[ {...} ]` và hỗ trợ tìm kiếm linh hoạt theo IOC, mốc thời gian và loại thiết bị.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [ ] Nạp trực tiếp các file JSON mảng trong `data/logs_json/` bằng `json.load()`.
  - [ ] Cung cấp các hàm truy vấn chuẩn:
    - `query_network_events(ioc: str, window_minutes: int) -> List[Dict]`
    - `query_host_events(ioc: str, window_minutes: int) -> List[Dict]`
    - `query_alerts(ioc: str) -> List[Dict]`
  - [ ] Thời gian truy vấn $< 50\text{ ms}$ cho mỗi lượt tìm kiếm 5,000 bản ghi.
- **Tệp chỉnh sửa/tạo mới**:
  - `orchestrator/telemetry_engine.py` (Mới)
  - `tests/test_telemetry_engine.py` (Mới)

#### Task 2.2: Nâng cấp `skills/log-collector/collect_logs.py` & Adapter
- **Mục tiêu**: Cập nhật logic phân tích để bóc tách thông tin tiến trình và xác thực từ cấu trúc JSON của Wazuh, đồng thời duy trì khả năng tương thích ngược (Backward Compatibility) với định dạng Splunk cũ.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [ ] Phân tích Windows Host JSON: Đọc trực tiếp `data.win.eventdata.image`, `commandLine`, `parentImage`, `hashes`.
  - [ ] Phân tích Linux Host JSON: Đọc các sự kiện đăng nhập thất bại / brute-force SSH từ `data.srcip`, `data.dstuser`, `rule.id == "5710"`.
  - [ ] Khi chạy trên `data/logs_json/mordor_sysmon_standard.json` hoặc `linux_auth_standard.json`, trích xuất chính xác danh sách tiến trình độc hại và danh sách tài khoản bị tấn công.
- **Tệp chỉnh sửa**:
  - `skills/log-collector/collect_logs.py`
  - `orchestrator/adapters.py`

#### Task 2.3: Nâng cấp `skills/network-analyzer/analyze_network.py` & Adapter
- **Mục tiêu**: Cập nhật logic phân tích lưu lượng mạng để hiểu các trường mạng của Wazuh Document Schema.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [ ] Phân tích pfSense Firewall JSON: Nhận diện trường `data.srcip`, `data.dstip`, đếm số gói tin bị drop/block (`data.action == "block"`), gắn cờ hành vi quét cổng hoặc tấn công từ chối dịch vụ.
  - [ ] Phân tích Zeek Network JSON: Nhận diện luồng kết nối, dịch vụ và thời lượng từ `data.srcip`, `data.dstip`, `data.protocol`.
  - [ ] Khi chạy trên `data/logs_json/pfsense_standard.json` với IOC `40.80.148.42`, phát hiện chính xác các cổng mục tiêu bị firewall chặn.
- **Tệp chỉnh sửa**:
  - `skills/network-analyzer/analyze_network.py`
  - `orchestrator/adapters.py`

#### Task 2.4: Nâng cấp Alert Triage, Correlation Analyzer & LangGraph Nodes
- **Mục tiêu**: Cập nhật `triage_alerts.py`, `correlation_analyzer.py` và các node trong `orchestrator/nodes.py` (`triage_node`, `network_node`, `host_node`, `correlation_node`, `report_node`) để liên kết chuỗi sự kiện đa nguồn.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [ ] `triage_node`: Nhận diện cảnh báo từ `suricata_alerts_standard.json` và kích hoạt luồng điều tra.
  - [ ] `correlation_node`: Tương quan thành công giữa hành vi bị chặn tại pfSense và hành vi tạo tiến trình trên Windows / brute-force trên Linux.
  - [ ] `report_node`: Xuất báo cáo điều tra Markdown chuẩn MITRE ATT&CK (`reports/IR_REPORT_*.md`) bao gồm bằng chứng từ cả 3 lớp: Firewall $\rightarrow$ Network $\rightarrow$ Host.
- **Tệp chỉnh sửa**:
  - `skills/alert-triage/triage_alerts.py`
  - `skills/correlation-analyzer/correlation_analyzer.py`
  - `orchestrator/nodes.py`

#### Task 2.5: Bộ Kiểm Thử Tự Động Toàn Diện (End-to-End Verification)
- **Mục tiêu**: Xây dựng test suite tự động kiểm tra toàn bộ luồng điều tra trên kho dữ liệu JSON chuẩn hóa.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [ ] Chạy lệnh `python -m pytest tests/test_phase2_telemetry_agent.py -v` đạt 100% Pass.
  - [ ] Chạy thử nghiệm CLI: `python main.py --ioc 40.80.148.42` sinh ra báo cáo sự cố hợp lệ trong `< 10` giây.

---

### GIAI ĐOẠN 3: Đấu Nối Cụm Wazuh SIEM Live (Tận Dụng Container Đang Chạy)

#### Task 3.1: Xây dựng `WazuhLiveClient` Kết Nối `docker-wazuh.indexer-1`
- **Mục tiêu**: Kết nối REST API tới cổng `9200` của Wazuh Indexer qua OpenSearch DSL Query.
- **Tiêu chí chấp nhận**:
  - [ ] Gửi request `POST https://localhost:9200/wazuh-alerts-*/_search` và nhận về JSON Document khớp 100% với cấu trúc đã xử lý ở Giai đoạn 2.

#### Task 3.2: Cơ Chế Chuyển Mạch Tự Động (Dual-Mode Switch)
- **Mục tiêu**: Khi bật cờ `"wazuh_config.enabled": true` trong `config.json`, SOC Agent tự động chuyển kênh truy vấn từ các tệp `data/logs_json/*.json` sang truy vấn trực tiếp cụm Live Wazuh SIEM mà không cần thay đổi bất kỳ dòng code giải thuật nào.
