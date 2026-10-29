# Báo Cáo Khảo Sát Codebase: Đánh Giá Khả Năng Đọc Wazuh Schema & Định Vị Telemetry
*(Codebase Exploration: Wazuh Schema Compatibility & Telemetry Role Assessment)*

- **Thời gian thực hiện:** 2026-10-27
- **Công cụ thực hiện:** Global Skill `codebase-exploration` (Static AST Scanner & Fast Regex Analysis)
- **Tình trạng:** Khảo sát trung thực, chính xác 100% dựa trên bằng chứng dòng code thực tế trong codebase.

---

> [!CAUTION]
> ## 🔴 RÀNG BUỘC VẬN HÀNH: TUYỆT ĐỐI KHÔNG ĐƯỢC SỬ DỤNG GIT
> Quá trình khảo sát, kiểm tra code và ghi nhận tài liệu này tuân thủ nghiêm ngặt chỉ thị không gọi Git CLI, đảm bảo toàn vẹn trạng thái repository của người dùng.

---

## 📌 1. Ranh Giới Kiến Trúc & Đính Chính Bản Chất: BOTSv1 vs `logs_example` / `logs_json`

Nhận định của người dùng là **chính xác 100% về mặt kiến trúc hệ thống**:

### 1.1. Phân định ranh giới giữa Lớp Ingestion và Lớp SOC Agent
```mermaid
flowchart LR
    subgraph RawLogs ["Nguồn Telemetry Thô (Lab / Example)"]
        RawEVTX[".evtx Binary"]
        RawCSV["pfSense CSV"]
        RawSyslog["Linux auth.log"]
        RawZeek["Zeek TSV"]
    end

    subgraph IngestionLayer ["Lớp Tiền Xử Lý & Chuẩn Hóa (Ingestion Layer)"]
        direction TB
        LiveWazuh["Live: Wazuh Decoders & Ruleset<br/>(/var/ossec/etc/decoders)"]
        ProjectSkill["Offline: Project Skill telemetry_normalizer<br/>(skills/telemetry_normalizer/)"]
    end

    subgraph NormalizedJSON ["Chuẩn Đầu Ra 100% Standard JSON"]
        WazuhDocs["Wazuh Document Schema: [ { timestamp, rule, agent, data }, ... ]<br/>(data/logs_json/ hoặc Wazuh Indexer :9200)"]
    end

    subgraph SOCAgentLayer ["Lớp Điều Tra & Phân Tích (SOC Agent)"]
        direction TB
        LogCollector["skills/log-collector/"]
        NetAnalyzer["skills/network-analyzer/"]
        AlertTriage["skills/alert-triage/"]
        Correlation["skills/correlation-analyzer/"]
    end

    RawLogs --> IngestionLayer
    IngestionLayer --> NormalizedJSON
    NormalizedJSON ==>|CHỈ ĐỌC DỮ LIỆU ĐÃ LÀ JSON| SOCAgentLayer
```

- **Lớp Tiền Xử Lý / Ingestion (Wazuh SIEM hoặc `telemetry_normalizer`)**: Chịu trách nhiệm bóc tách các tệp log thô (nhị phân `.evtx`, CSV, TSV, Syslog text) để biến chúng thành **Standard JSON chuẩn Wazuh Schema**.
- **Lớp Điều Tra Phân Tích (`soc-agent`)**: **CHỈ LÀM VIỆC VỚI JSON**. SOC Agent tuyệt đối **không cần và không được yêu cầu phải tự đọc file nhị phân `.evtx` hay tự parse CSV thô**. Mọi dữ liệu mà Agent tiếp nhận từ Wazuh Indexer (hoặc từ `data/logs_json/`) đều đã là JSON hoàn chỉnh.

### 1.2. Phân biệt Dataset BOTSv1 vs Kho Mẫu Telemetry
| Tiêu chí | Dataset BOTSv1 (`data/*_botsv1.json`) | Kho Mẫu Telemetry (`data/logs_example/` & `data/logs_json/`) |
| :--- | :--- | :--- |
| **Bản chất** | **Một ca sự cố hoàn chỉnh duy nhất (Single Incident Case)**: Kịch bản tấn công CTF xuyên suốt từ Alert ban đầu, tương quan trực tiếp giữa IP kẻ tấn công `40.80.148.42` và máy chủ `192.168.250.70`. | **Các mẫu log rời rạc, độc lập (Isolated Schema Samples)**: Đại diện cho từng loại thiết bị/dịch vụ riêng lẻ sẽ có trong hệ thống Lab Wazuh thực tế (pfSense, Zeek, Linux SSH, Mordor Sysmon, EVTX). |
| **Định dạng dữ liệu** | NDJSON xuất từ Splunk, bọc XML thô vào trường `result._raw`. | Standard JSON Array (`[ {...}, ... ]`) chuẩn hóa 100% theo Document Schema của **Wazuh Indexer** (`timestamp`, `agent`, `rule`, `data.*`). |
| **Vai trò thực tế** | Dùng để chạy thử nghiệm kịch bản tấn công ban đầu của bài toán CTF Splunk. | **Bộ tiêu chuẩn đối chuẩn (Schema Baseline)**: Huấn luyện và kiểm thử khả năng đọc/truy vấn của SOC Agent theo đúng chuẩn Wazuh trước khi kết nối trực tiếp vào hệ thống Lab Wazuh SIEM thật. |

---

## 🔍 2. Khảo Sát Chi Tiết Khả Năng Đọc Wazuh JSON Của Các Skill Hiện Tại

Mặc dù toàn bộ dữ liệu từ Wazuh Indexer (và `data/logs_json/`) **đã là 100% JSON**, các skill hiện tại của `soc-agent` **vẫn HOÀN TOÀN KHÔNG THỂ PHÂN TÍCH ĐƯỢC**. Nguyên nhân hoàn toàn xuất phát từ sự sai lệch về cấu trúc trường JSON và phương thức nạp file:

### 2.1. Phân tích `skills/log-collector/collect_logs.py` (Host Telemetry)
- **Vị trí code:** Dòng 118 – 143:
  ```python
  record = json.loads(line)
  data = record.get('result', record)
  raw = data.get('_raw')
  if raw and isinstance(raw, str):
      eid_match = re.search(r'<EventID>(.*?)</EventID>', raw_norm)
      ...
      f_match = re.search(f"<Data Name='{field}'>(.*?)</Data>", raw_norm)
  ```
- **Tại sao KHÔNG phân tích được Wazuh Host JSON?**:
  1. **Trói buộc vào trường `_raw` của Splunk**: Skill này kỳ vọng JSON phải có trường `result._raw` chứa chuỗi XML thô để chạy Regex cào thẻ `<Data Name='Image'>`.
  2. **Wazuh Host JSON không có `_raw`**: Wazuh Indexer đã bóc tách sẵn dữ liệu vào cấu trúc đối tượng `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.system.eventID`. Khi nạp JSON của Wazuh, `data.get('_raw')` trả về `None`, khối `if raw and isinstance(raw, str):` đánh giá `False`, khiến skill **bỏ qua 100% bản ghi Host của Wazuh**.
  3. **Thiếu logic cho Linux Host JSON**: Khi nạp bản ghi JSON Linux SSH (ví dụ Rule ID `5710`), skill không hề có logic đọc `data.srcip`, `data.dstuser`, dẫn đến không phát hiện được tấn công dò quét mật khẩu.

### 2.2. Phân tích `skills/network-analyzer/analyze_network.py` (Network Telemetry)
- **Vị trí code:** Dòng 107 – 126:
  ```python
  record = json.loads(line)
  data = record.get('result', record)
  ...
  if data.get('src_ip') != src_ip and data.get('dest_ip') != src_ip: 
      continue
  dest_ip = data.get('dest_ip')
  proto = data.get('app', data.get('protocol', 'unknown'))
  b_out = int(data.get('bytes_out', 0))
  ```
- **Tại sao KHÔNG phân tích được Wazuh Network JSON?**:
  1. **Lệch tên trường JSON**:
     | Thông tin mạng | Trường Splunk Stream JSON (Skill hiện tại tìm) | Trường Wazuh Network JSON (Thực tế từ Indexer) |
     | :--- | :--- | :--- |
     | IP Nguồn | `data.get('src_ip')` | `data.srcip` |
     | IP Đích | `data.get('dest_ip')` | `data.dstip` |
     | Giao thức | `data.get('app')` / `data.get('protocol')` | `data.protocol` |
     | Quyết định Firewall | *(Không có)* | `data.action` (`block` / `pass`) |
  2. Khi chạy trên JSON của Wazuh, `data.get('src_ip')` và `data.get('dest_ip')` luôn là `None`. Toàn bộ sự kiện mạng của Wazuh bị loại bỏ hoàn toàn bởi lệnh `continue`.

### 2.3. Hạn chế về phương thức nạp tệp (Line-by-line NDJSON vs Standard JSON Array)
- Cả hai skill đều dùng hàm `get_filtered_lines()` với các tiện ích shell (`findstr` / `grep`) để đọc tệp **theo từng dòng độc lập (Line-by-line NDJSON)**:
  ```python
  for line in get_filtered_lines(input_file, ...):
      record = json.loads(line)
  ```
- **Hệ quả trực tiếp:** Khi truyền vào tệp **Standard JSON** (bắt đầu bằng dấu ngoặc vuông `[` và kết thúc bằng `]`), lệnh `json.loads(line)` ở dòng 1 sẽ nhận đúng ký tự `[` và lập tức văng ngoại lệ:
  `json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)`
  Toàn bộ quá trình phân tích bị dừng ngay từ dòng đầu tiên.

---

## 🚫 3. Khả Năng Phân Tích Các Nguồn Telemetry Đã Ingest Sang JSON Của Wazuh

Khi tất cả các nguồn telemetry từ `logs_example` đã được ingest / chuẩn hóa thành **Wazuh Standard JSON** trong `data/logs_json/*.json` (hoặc trong cụm Wazuh Indexer OpenSearch `:9200`), các skill hiện tại **vẫn chưa thể tự phân tích** vì chưa được cập nhật schema ngữ nghĩa (Semantic Schema Mapping):

| Tệp JSON Wazuh đã ingest (`data/logs_json/`) | Bản chất dữ liệu JSON | Skill phụ trách | Khả năng phân tích hiện tại | Lý do kỹ thuật cụ thể |
| :--- | :--- | :--- | :---: | :--- |
| **`pfsense_standard.json`** | JSON tường lửa (`data.srcip`, `data.dstip`, `data.action: block/pass`, `rule.id: 87701`) | `network-analyzer` | ❌ **0%** | Skill tìm `src_ip`, không biết trường `data.srcip`; không có logic đếm số gói tin bị firewall chặn (`data.action == 'block'`). |
| **`zeek_flows_standard.json`** | JSON giám sát mạng (`data.srcip`, `data.dstip`, `data.protocol`, `rule.id: 87600`) | `network-analyzer` | ❌ **0%** | Bị loại bỏ do lệch trường IP (`data.srcip` vs `src_ip`); không tính toán được lưu lượng từ các trường của Zeek. |
| **`suricata_alerts_standard.json`** | JSON cảnh báo IDS (`rule.description`, `data.srcip`, `rule.id: 86600`) | `alert-triage` | ❌ **0%** | Skill `alert-triage` tìm các trường Splunk alert (`signature`), không đọc từ `rule.description` và `rule.id` của Wazuh. |
| **`linux_auth_standard.json`** | JSON xác thực Linux (`data.srcip`, `data.dstuser`, `rule.id: 5710`) | `log-collector` | ❌ **0%** | `log-collector` chỉ có code cào XML Windows Sysmon, hoàn toàn không có logic đọc sự kiện SSH brute-force từ JSON Linux. |
| **`windows_evtx_standard.json`** | JSON sự kiện Windows chuẩn hóa (`data.win.eventdata`, `data.win.system`) | `log-collector` | ❌ **0%** | Tìm trường `_raw` bị thiếu $\rightarrow$ vứt bỏ 100% bản ghi. |
| **`mordor_sysmon_standard.json`** | JSON Sysmon chuẩn hóa (`data.win.eventdata.image`, `commandLine`) | `log-collector` | ❌ **0%** | Tìm trường `_raw` bị thiếu $\rightarrow$ vứt bỏ 100% bản ghi. |

---

## 🎯 4. Kết Luận & Phạm Vi Trách Nhiệm Giai Đoạn 2

- **Rõ ràng 100%:** SOC Agent **KHÔNG BAO GIỜ** phải đọc file nhị phân `.evtx` hay parse CSV/Syslog thô. Nhiệm vụ đó thuộc về Wazuh Decoders (hoặc Project Skill `telemetry_normalizer` ở chế độ offline).
- **Trọng tâm duy nhất của Giai đoạn 2:** Nâng cấp các skill phân tích của SOC Agent (`log-collector`, `network-analyzer`, `alert-triage`, `correlation-analyzer`) để chúng **đọc, hiểu và tương quan thành thạo các tài liệu Wazuh JSON** (cả khi đọc từ `data/logs_json/*.json` lẫn khi gọi REST API Wazuh Indexer `:9200`).
