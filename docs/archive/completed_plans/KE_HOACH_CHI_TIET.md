# Kế Hoạch Chi Tiết: Nâng Cấp Codebase SOC Agent Xử Lý Wazuh Standard JSON
*(Detailed Engineering Plan: SOC Agent Modernization for Wazuh Telemetry)*

- **Tác giả:** Antigravity (AI Technical Architect) & SOC Engineering Team
- **Phiên bản:** `2.0.0`
- **Ngày lập:** 2026-10-27
- **Tình trạng:** Sẵn sàng thực thi (Actionable & Test-Driven)
- **Áp dụng bộ kỹ năng chuẩn:** `codebase-exploration`, `spec-driven-development`, `planning-and-task-breakdown`, `doubt-driven-development`, `test-driven-development`

---

> [!CAUTION]
> ## 🔴 RÀNG BUỘC VẬN HÀNH TUYỆT ĐỐI
> 1. **TUYỆT ĐỐI KHÔNG SỬ DỤNG GIT**: Nghiêm cấm chạy bất kỳ lệnh Git CLI nào (`git commit`, `git add`, `git checkout`, `git push`...). Quản lý phiên bản do người dùng kiểm soát bằng tay.
> 2. **SOC AGENT LÀ HỆ THỐNG 100% THUẦN JSON**: SOC Agent tuyệt đối không đọc file nhị phân `.evtx` hay tự bóc tách CSV/Syslog thô. Mọi dữ liệu đi vào Agent đều đã là Standard JSON (từ `data/logs_json/` hoặc Wazuh Indexer OpenSearch `:9200`).
> 3. **KIỂM THỬ SANDBOX AN TOÀN**: Nghiêm cấm chạy test trên dữ liệu thật hoặc tài liệu của người dùng. Mọi unit test phải tạo fixture giả lập trong `tempfile.TemporaryDirectory`.
> 4. **TUYỆT ĐỐI BẢO ĐẢM TÍNH TOÀN VẸN LOGIC HOẠT ĐỘNG (CORE LOGIC INVARIANT & ANTI-REWRITE RULE)**:
>    - Mọi nâng cấp và mở rộng bắt buộc phải thực hiện theo mô hình **Thích ứng & Bổ trợ (Adapter / Additive Pattern)**.
>    - **NGHIÊM CẤM TUYỆT ĐỐI HÀNH VI XÓA HẾT CODE CŨ ĐỂ VIẾT LẠI TỪ ĐẦU** làm mất mát các tính năng tinh chỉnh vốn có (*"không có kiểu xóa hết code rồi viết lại code mới thiếu tính năng tùm lum"*).
>    - Toàn bộ 100% logic giải thuật cốt lõi (C2 Beaconing Z-Score, Volume Outlier IQR, Shannon Entropy, Rarity Score, 3 quy tắc cộng điểm Cross-Evidence $+5000/+3000/+8000$, giải mã PowerShell UTF-16LE, đồ thị LangGraph 6 giai đoạn và tính tương thích ngược với Splunk BOTSv1) bắt buộc phải được bảo toàn nguyên vẹn.

---

## 🏛️ 1. Hiện Trạng Codebase & Bằng Chứng Khảo Sát Thực Tế (`codebase-exploration`)

### 1.1. Bản đồ kiến trúc tĩnh (AST Scanner Blueprint)
- **Tổng số tệp Python**: 19 files
- **Tổng số dòng code**: 3,519 LOC
- **Hợp đồng trạng thái cốt lõi (Core State Contract)**:
  - Định nghĩa tại [`orchestrator/state.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/state.py#L4-L45) với `CaseState (TypedDict)`.
  - Quản lý toàn vẹn dữ liệu điều tra qua 6 giai đoạn LangGraph StateGraph, tích hợp cơ chế gom vết `verification_chain: Annotated[List[Dict], operator.add]`.

### 1.2. Sơ đồ tương tác luồng dữ liệu hiện tại
```mermaid
flowchart TD
    subgraph InputSources ["Nguồn Dữ Liệu"]
        BOTS["BOTSv1 NDJSON<br/>(alerts, sysmon, network)"]
        WazuhArray["Wazuh Standard JSON Array<br/>(data/logs_json/*.json)"]
        LiveSIEM["Live Wazuh SIEM<br/>(OpenSearch :9200)"]
    end

    subgraph StateGraphFlow ["LangGraph StateGraph Workflow (orchestrator/graph.py)"]
        START([START]) --> Triage["Phase 0: triage_node<br/>(skills/alert-triage/)"]
        Triage --> Recon["Phase 1: recon_node<br/>(skills/recon-analyzer/)"]
        
        Recon -->|Fan-out Song song| Host["Phase 2a: host_node<br/>(skills/log-collector/)"]
        Recon -->|Fan-out Song song| Net["Phase 2b: network_node<br/>(skills/network-analyzer/)"]
        
        Host -->|Fan-in Hội tụ| Correlate["Phase 3: correlation_node<br/>(skills/correlation-analyzer/)"]
        Net -->|Fan-in Hội tụ| Correlate
        
        Correlate --> Pivot["Phase 4: pivot_node<br/>(skills/recon-analyzer/)"]
        Pivot --> Report["Phase 5: report_node<br/>(orchestrator/llm.py)"]
        Report --> END([END])
    end

    InputSources -.->|Đọc dữ liệu| Triage & Host & Net
```

### 1.3. Ba điểm nghẽn kỹ thuật cốt lõi được phát hiện
1. **Lỗi sập đọc tệp do cơ chế nạp dòng (`findstr` / line-by-line NDJSON)**:
   - Các skill [`collect_logs.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/log-collector/collect_logs.py#L117) và [`analyze_network.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/network-analyzer/analyze_network.py#L106) sử dụng `get_filtered_lines()` với tiện ích hệ thống `findstr` để nạp từng dòng rồi parse bằng `json.loads(line)`.
   - Khi chuyển sang tệp **Standard JSON Array** (`indent=2`) trong `data/logs_json/`, `json.loads()` nhận từng dòng phân mảnh (`[` hoặc `"action": "block",`) và lập tức văng `json.decoder.JSONDecodeError`.
2. **Lệch cấu trúc trường ngữ nghĩa (Semantic Field Mismatch)**:
   - `log-collector`: Tìm chuỗi XML trong `result._raw` của Splunk để regex thẻ `<Data Name="...">`. Trong Wazuh JSON, dữ liệu nằm ở `data.win.eventdata` (Windows) hoặc `data.srcip`, `data.dstuser` (Linux SSH Rule 5710), khiến skill bỏ qua 100% bản ghi.
   - `network-analyzer`: Lọc cứng `data.get('src_ip')` và `data.get('dest_ip')`. Khi gặp Wazuh JSON (`data.srcip`, `data.dstip`, `data.action`), toàn bộ bản ghi bị lệnh `continue` bỏ qua.
3. **Phát hiện Bug dữ liệu trong `suricata_alerts_standard.json`**:
   - Khảo sát thực tế tệp [`data/logs_json/suricata_alerts_standard.json`](file:///c:/Users/mcbao/Desktop/soc-agent/data/logs_json/suricata_alerts_standard.json) cho thấy **100% các trường `srcip`, `dstip`, `srcport`, `dstport` đang mang giá trị `null`**.
   - **Nguyên nhân**: Hàm [`normalize_suricata_event()`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/telemetry_normalizer/normalize_telemetry.py#L194) đọc trực tiếp `event.get("src_ip")`, trong khi dữ liệu gốc từ [`eve_alerts_sample.json`](file:///c:/Users/mcbao/Desktop/soc-agent/data/logs_example/02_network_telemetry/suricata_ids/eve_alerts_sample.json) được bọc trong đối tượng Splunk `{"result": { ... }}`. Lỗi này làm mất thông tin IP cảnh báo của IDS.

---

## 📐 2. Bản Đặc Tả Kỹ Thuật Chuẩn Hóa (`spec-driven-development`)

### 2.1. Hợp đồng dữ liệu sự kiện chuẩn hóa (Normalized Event Contract)
Để bảo đảm tính tương thích giữa mọi nguồn telemetry, xây dựng lớp chuyển đổi dữ liệu về cấu trúc chuẩn:
```python
# Cấu trúc nội bộ thống nhất cho Event Record
NormalizedEvent = {
    "timestamp": str,              # ISO 8601 UTC
    "event_type": str,             # "host_process" | "host_auth" | "network_flow" | "firewall" | "alert"
    "source_ip": Optional[str],
    "dest_ip": Optional[str],
    "source_port": Optional[int],
    "dest_port": Optional[int],
    "protocol": Optional[str],     # "tcp" | "udp" | "icmp"
    "action": Optional[str],       # "allow" | "block" | "pass"
    # Windows Host attributes
    "event_id": Optional[str],     # "1", "3", "11", "4104"
    "process_image": Optional[str],
    "command_line": Optional[str],
    "parent_image": Optional[str],
    "hashes": Dict[str, str],      # {"SHA256": "...", "MD5": "..."}
    # Linux Host attributes
    "auth_user": Optional[str],
    "rule_id": Optional[str],      # "5710", "87701", "87600", "86600"
    "raw": Dict[str, Any]
}
```

### 2.2. Ma trận ánh xạ trường dữ liệu (Field Mapping Matrix)

| Thuộc tính nghiệp vụ | Định dạng Splunk BOTSv1 cũ | Định dạng Wazuh Document JSON mới | Vị trí chuẩn hóa trong Event |
| :--- | :--- | :--- | :--- |
| **IP Nguồn** | `result.src_ip` | `data.srcip` | `event["source_ip"]` |
| **IP Đích** | `result.dest_ip` | `data.dstip` | `event["dest_ip"]` |
| **Giao thức** | `result.app` / `result.protocol` | `data.protocol` | `event["protocol"]` |
| **Hành động Tường lửa** | *(Không có)* | `data.action` (`block` / `pass`) | `event["action"]` |
| **Windows Event ID** | XML `<EventID>1</EventID>` | `data.win.system.eventID` (int) | `event["event_id"]` |
| **Đường dẫn tiến trình** | XML `<Data Name='Image'>` | `data.win.eventdata.image` / `Image` | `event["process_image"]` |
| **Dòng lệnh tiến trình** | XML `<Data Name='CommandLine'>` | `data.win.eventdata.commandLine` | `event["command_line"]` |
| **Tài khoản Người dùng** | *(Không có)* | `data.srcuser` / `data.dstuser` / `win.eventdata.TargetUserName` | `event["auth_user"]` |
| **Mức độ Nghiêm trọng** | *(Không có)* | `rule.level` (Thang điểm số học 1 đến 16) | `event["severity_level"]` |

### 2.3. Nguyên Tắc Bảo Toàn Logic Cốt Lõi & Cấm Viết Lại Từ Đầu (Core Logic Invariants & Anti-Regression)
> [!IMPORTANT]
> **YÊU CẦU BẮT BUỘC TỪ NGƯỜI DÙNG**:
> Việc nâng cấp và mở rộng bắt buộc phải tuân thủ nguyên tắc **Bảo toàn 100% tính toàn vẹn về mặt logic hoạt động của Agent**. Tuyệt đối **NGHIÊM CẤM HÀNH VI XÓA HẾT CODE CŨ RỒI VIẾT LẠI TỪ ĐẦU LÀM MẤT MÁT TÍNH NĂNG** (*"không có kiểu xóa hết code rồi viết lại code mới thiếu tính năng tùm lum"*).
>
> **5 Cam kết kiến trúc bất di bất dịch khi thực thi:**
> 1. **Bảo tồn toàn vẹn các mô hình toán học & giải thuật thống kê trong `old_design`**:
>    - Thuật toán C2 Beaconing Z-Score: $\sigma_{ip} < 0.2 \times \mu_{global}$.
>    - Thuật toán Ngưỡng lưu lượng IQR: $Q_3 + 1.5 \times IQR$.
>    - Thuật toán Shannon Entropy $H(X)$ & Mật độ ký tự Symbol Density.
>    - Thuật toán Chấm điểm độ hiếm Rarity Score cho tiến trình và thư mục.
>    - Ba quy tắc tương quan chéo Cross-Evidence ($+5000, +3000, +8000$ điểm).
>    - Thuật toán Reverse Seek $\mathcal{O}(1)$ đọc mốc thời gian file GB.
>    - Thuật toán giải mã PowerShell Base64 EncodedCommand dạng UTF-16LE.
> 2. **Áp dụng mẫu hình Additive Extension / Fallback Chain**:
>    - Mọi hàm phân tích dữ liệu đều triển khai theo cơ chế: Thử bóc tách theo cấu trúc Wazuh Document (`data.*`) trước; nếu không khớp thì lập tức fallback về cấu trúc Splunk BOTSv1 (`result._raw`, `src_ip`, XML Regex) như cũ.
> 3. **Bảo tồn toàn bộ hàm chức năng hiện hữu**:
>    - Không được lược bỏ, đổi tên hàm công khai (public API) hoặc xóa các khối xử lý phân loại EventID (1, 3, 11, 12-14, 19-21) đã được thiết kế hoàn thiện trong `collect_logs.py`.
> 4. **Giữ nguyên cấu trúc LangGraph 6 giai đoạn và `CaseState`**:
>    - Không làm thay đổi số lượng node, ranh giới song song fan-out/fan-in hay định dạng chuỗi kiểm chứng `verification_chain`.
> 5. **Cam kết Tương thích ngược 100% (Backward Compatibility)**:
>    - Sau khi hoàn thành nâng cấp, Agent vẫn phải chạy thành công và vượt qua kiểm thử trên tập dữ liệu cũ `BOTSv1` khi chạy ở chế độ `--mode botsv1`.

### 2.4. Bản Đặc Tả Zero-Hardcode Thực Thụ Cho Wazuh (True Zero-Hardcode Architecture)
> [!NOTE]
> **ĐỊNH CHÍNH TRIẾT LÝ ZERO-HARDCODE**:
> Thay vì hardcode Rule ID (ví dụ `rule.id == "5710"`) hoặc hardcode chuỗi ký tự (ví dụ `"authentication_failed" in rule.groups`), hệ thống áp dụng kiến trúc **3 lớp phổ quát**:
> 1. **Generic Entity Resolver (Bóc tách theo hình thái dữ liệu - Data Shape)**:
>    - Tự động trích xuất thực thể dựa trên sự hiện diện của trường dữ liệu mà không cần biết Rule là gì:
>      - `User`: Tìm trong `srcuser`, `dstuser`, `user`, `TargetUserName`.
>      - `Network`: Tìm trong `srcip`, `dstip`, `IpAddress`, `DestinationIp`.
>      - `Execution`: Tìm trong `commandLine`, `Image`, `command`.
>      - `Action`: Tìm trong `data.action` (`block`, `drop`, `pass`...).
> 2. **Metric-Driven Severity (Thang đo rủi ro số học định lượng)**:
>    - Sử dụng thang điểm `rule.level` (1 đến 16) có sẵn của Wazuh:
>      $$\text{Is\_High\_Risk} = (\text{record.rule.level} \ge \text{SEVERITY\_THRESHOLD})$$
>    - Tham số `SEVERITY_THRESHOLD` được đưa ra file [`config.json`](file:///c:/Users/mcbao/Desktop/soc-agent/config.json) (mặc định là `7`), hoàn toàn không hardcode trong code Python.
> 3. **Statistical Behavioral Modeling (Phát hiện tấn công bằng toán thống kê)**:
>    - Phát hiện hành vi dò quét mật khẩu (Brute-Force) bằng độ phân tán tài khoản (**User Diversity Entropy**):
>      Nếu một `srcip` gửi yêu cầu có `rule.level >= 4` tới $> 5$ tài khoản khác nhau hoặc $> 20$ lần thất bại liên tiếp $\implies$ Tự động gắn cờ hành vi Brute-Force mà không cần biết tên dịch vụ (SSH, RDP, FTP) hay tên luật Wazuh!

---

## 🛡️ 3. Phản Biện Hoài Nghi & Tháo Gỡ 5 Mâu Thuẫn Kiến Trúc Cốt Lõi (`doubt-driven-development`)

Dưới góc nhìn phản biện đối kháng (Adversarial Scrutiny), kế hoạch nhận diện 5 mâu thuẫn kỹ thuật cốt lõi và thiết lập các giải pháp tháo gỡ dứt điểm trước khi viết code:

| STT | Mâu thuẫn kỹ thuật tiềm ẩn | Rủi ro nếu không xử lý | Giải pháp kỹ thuật bắt buộc (Architectural Resolutions) |
| :---: | :--- | :--- | :--- |
| **1** | **Nghịch lý Dòng thời gian & Thực thể (Disjoint Sample Logs)**:<br/>Kho `data/logs_json/` gồm các file mẫu độc lập từ 2016 (Suricata), 2021 (pfSense) đến 2023 (Mordor Sysmon). | Bộ lọc thời gian $\pm 10$ phút của `main.py` sẽ lọc rỗng 100% bản ghi Host/Network $\implies$ Correlation thất bại. | Bổ sung cờ cấu hình `--dataset-mode lab_isolated` trong `TelemetryEngine`: Cho phép so khớp theo mẫu hành vi (Pattern/IOC matching) mà không chặn cứng năm khi kiểm thử trên dữ liệu mẫu rời rạc. |
| **2** | **Tính độc lập của CLI Skill vs Phụ thuộc Orchestrator**:<br/>Yêu cầu skill độc lập dùng chung `orchestrator/telemetry_engine.py`. | Chạy CLI riêng lẻ `python skills/...` văng `ModuleNotFoundError: No module named 'orchestrator'`. | Đóng gói bộ đọc `telemetry_engine` dạng module độc lập (hoặc tích hợp lớp fallback cục bộ trong từng skill), đảm bảo skill chạy CLI độc lập 100% không lỗi. |
| **3** | **Zero-Hardcode Thực Thụ vs Hardcode Rule ID / Group**:<br/>Lọc theo `rule.id == "5710"` hoặc `"authentication_failed"` là hardcode chuỗi. | Agent bị "mù" khi gặp Custom Rule mới hoặc Rule Group bị đổi tên. | **Áp dụng Bản Đặc Tả 2.4**: Bóc tách thực thể theo Data Shape (`GenericEntityResolver`), đánh giá định lượng qua `rule.level >= SEVERITY_THRESHOLD`, và phát hiện brute-force bằng User Diversity Entropy. |
| **4** | **Nạp `json.load()` vs Nguy cơ tràn RAM với tệp lớn**:<br/>Tệp `network_streams_botsv1.json` nặng 638MB nạp vào RAM chiếm tới 3-4GB. | Hai nhánh `host_node` và `network_node` chạy song song ngốn 6-8GB RAM $\implies$ Tràn bộ nhớ (`MemoryError`). | **Chiến lược nạp Lưỡng phân (Hybrid Ingestion)**: Tệp $< 50\text{MB}$ nạp nhanh bằng `json.load()` ($< 50\text{ms}$); Tệp $> 50\text{MB}$ dùng cơ chế Streaming đọc dòng, giữ RAM luôn $< 150\text{MB}$. |
| **5** | **Đảo ngược vai trò Attacker/Victim khi có C2 Outbound**:<br/>Triage đếm `src_ip` nhiều nhất $\implies$ Attacker. | Cảnh báo C2 Outbound có `src_ip` là máy nạn nhân nội bộ $\implies$ Triage đảo ngược vai trò 180 độ. | Tích hợp kiểm tra IP Public vs Private (RFC1918) qua `ipaddress.is_private`: Với cảnh báo Outbound, IP Public luôn là Attacker/C2, IP Private là máy nạn nhân (Compromised Host). |

---

## 🚀 4. Kế Hoạch Triển Khai Chi Tiết 6 Lát Cắt Dọc (`planning-and-task-breakdown` & `test-driven-development`)

### 📋 Task 1: Sửa lỗi bóc tách Suricata & Tái tạo tệp `suricata_alerts_standard.json`
- **Kích cỡ**: **S** (2 files chạm vào)
- **Mục tiêu**: Bóc tách chính xác đối tượng Splunk `result` trong hàm `normalize_suricata_event()` để khôi phục các trường `srcip`, `dstip`, `alert` không bị `null`.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [x] `normalize_suricata_event()` tự động bóc tách `event.get("result", event)`.
  - [x] Kiểm tra 500 bản ghi trong `data/logs_json/suricata_alerts_standard.json` có `data.srcip` và `data.dstip` hợp lệ.
  - [x] Test unit trong `tests/test_telemetry_normalizer.py` kiểm tra kịch bản bọc Splunk đạt 100% Pass.
- **Lệnh xác minh (Verification)**:
  ```powershell
  python -m pytest tests/test_telemetry_normalizer.py -v
  python skills/telemetry_normalizer/normalize_telemetry.py
  python -c "import json; d=json.load(open('data/logs_json/suricata_alerts_standard.json')); assert d[0]['data']['srcip'] is not None; print('Suricata verified!')"
  ```
- **Tệp chỉnh sửa**:
  - `skills/telemetry_normalizer/normalize_telemetry.py`
  - `tests/test_telemetry_normalizer.py`

---

### 📋 Task 2: Xây dựng Bộ máy Truy vấn Dữ liệu Hợp nhất `orchestrator/telemetry_engine.py` (Hybrid Ingestion)
- **Kích cỡ**: **M** (2 files chạm vào)
- **Mục tiêu**: Xây dựng module truy vấn dữ liệu hiệu năng cao, tự động nhận diện cả Standard JSON Array và NDJSON, áp dụng chiến lược nạp Lưỡng phân (Hybrid Ingestion) tránh tràn RAM, và bảo đảm tính độc lập khi skill chạy CLI riêng lẻ.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [x] **CHIẾN LƯỢC LƯỠNG PHÂN RAM (HYBRID INGESTION)**:
    - Tệp $< 50\text{MB}$ (như kho `data/logs_json/`): Nạp trực tiếp bằng `json.load()` đạt thời gian truy vấn $< 50\text{ms}$.
    - Tệp $> 50\text{MB}$ (như BOTSv1 638MB): Tự động chuyển sang chế độ Line/Chunk Streaming, đảm bảo lượng RAM tiêu thụ luôn $< 150\text{MB}$.
  - [x] **BẢO ĐẢM TÍNH ĐỘC LẬP CHO SKILL**: Thiết kế `TelemetryEngine` hoặc lớp wrapper sao cho khi các skill (`collect_logs.py`, `analyze_network.py`) được gọi trực tiếp từ dòng lệnh CLI ngoài root vẫn chạy độc lập bình thường mà không văng lỗi `ModuleNotFoundError`.
  - [x] Cung cấp các hàm chuẩn:
    - `load_telemetry_file(file_path: str, max_memory_mb: int = 150) -> Iterator[Dict[str, Any]]`
    - `query_events(records: Iterable[Dict], ioc: str, time_window: Optional[Tuple[datetime, datetime]] = None) -> List[Dict]`
    - `extract_generic_entities(record: Dict[str, Any]) -> Dict[str, Any]` (Triển khai Bản đặc tả 2.4).
  - [x] Không sử dụng bất kỳ câu lệnh shell phụ thuộc hệ điều hành nào (`findstr` / `grep`).
- **Lệnh xác minh (Verification)**:
  ```powershell
  python -m pytest tests/test_telemetry_engine.py -v
  ```
- **Tệp tạo mới**:
  - `orchestrator/telemetry_engine.py`
  - `tests/test_telemetry_engine.py`

---

### 📋 Task 3: Nâng cấp Host Forensics Với Triết Lý Zero-Hardcode (`collect_logs.py` & Adapter)
- **Kích cỡ**: **M** (3 files chạm vào)
- **Mục tiêu**: Cập nhật `collect_logs.py` áp dụng `GenericEntityResolver` để trích xuất tiến trình và danh tính từ mọi cấu trúc Wazuh JSON mà KHÔNG HARDCODE bất kỳ Rule ID hay tên chuỗi luật nào, đồng thời bảo tồn nguyên vẹn 100% logic cũ.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [x] **BẢO TỒN NGUYÊN VẸN**: Toàn bộ logic phân loại EventID 1, 3, 11, Registry (12-14), WMI (19-21) và hàm `decode_powershell()` UTF-16LE từ `old_design`.
  - [x] **BẢO TỒN FALLBACK**: Giữ nguyên nhánh bóc tách XML regex trong `result._raw` cho Splunk BOTSv1 cũ như một cơ chế fallback an toàn.
  - [x] **ZERO-HARDCODE CHO WAZUH**:
    - Trích xuất tiến trình Windows từ `data.win.eventdata` qua Data Shape (`image`, `commandLine`).
    - Nhận diện hành vi Brute-Force / Credential Stuffing bằng **Toán Thống Kê (User Diversity Entropy)**: Gắn cờ khi một `srcip` tương tác với $> 5$ tài khoản khác nhau hoặc có tần suất thất bại bất thường, **hoàn toàn không hardcode chuỗi `rule.id == "5710"` hay `"authentication_failed"`**.
    - Sử dụng ngưỡng định lượng số học: `record.rule.level >= SEVERITY_THRESHOLD` đọc từ `config.json`.
  - [x] Tự động giải mã PowerShell Base64 EncodedCommand từ cả `commandLine` và `ScriptBlockText`.
  - [x] Adapter `orchestrator/adapters.py` gọi thực thi thành công cả 2 định dạng file.
- **Lệnh xác minh (Verification)**:
  ```powershell
  python -m pytest tests/test_log_collector.py -v
  python skills/log-collector/collect_logs.py --dest-ip 192.168.250.70 --target-timestamp "2026-10-27T11:43:05Z" --window 60 --input-file data/logs_json/mordor_sysmon_standard.json
  ```
- **Tệp chỉnh sửa/tạo mới**:
  - `skills/log-collector/collect_logs.py`
  - `orchestrator/adapters.py`
  - `tests/test_log_collector.py` (Mới)

---

### 📋 Task 4: Nâng cấp Network Forensics (`analyze_network.py` & Adapter)
- **Kích cỡ**: **M** (3 files chạm vào)
- **Mục tiêu**: Cập nhật `analyze_network.py` để phân tích lưu lượng mạng từ cấu trúc Wazuh Network JSON (pfSense Firewall và Zeek Flows), hỗ trợ tương thích ngược với Splunk Stream mà không làm mất 8 giải thuật thống kê.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [x] **BẢO TỒN NGUYÊN VẸN**: Đầy đủ 8 thuật toán thống kê toán học từ `old_design` (Beaconing Z-Score, IQR Outlier, Dynamic Error Rate, Rare Port, Subdomain Entropy, URI Density, Basename Entropy, Rare Extension).
  - [x] **BẢO TỒN HÀM TIỆN ÍCH**: Giữ nguyên các hàm `calculate_entropy()`, `calculate_symbol_density()`, `get_iqr_threshold()`, `get_basename_and_ext()`.
  - [x] **ZERO-HARDCODE ACTION PARSING**: Bóc tách `data.action` (`block`, `drop`, `deny`) và đếm số gói tin bị chặn từ pfSense mà không phụ thuộc Rule ID `87701`.
  - [x] Phân tích Zeek Network (`zeek_flows_standard.json`): Đọc thông tin kết nối, giao thức (`data.protocol`) và dịch vụ (`data.service`) qua Generic Resolver.
  - [x] Tính toán Shannon Entropy và Symbol Density trên các trường domain/URI của Zeek/pfSense.
- **Lệnh xác minh (Verification)**:
  ```powershell
  python -m pytest tests/test_network_analyzer.py -v
  python skills/network-analyzer/analyze_network.py --src-ip 10.170.12.50 --target-timestamp "2026-10-27T11:43:05Z" --window 60 --input-file data/logs_json/pfsense_standard.json
  ```
- **Tệp chỉnh sửa/tạo mới**:
  - `skills/network-analyzer/analyze_network.py`
  - `orchestrator/adapters.py`
  - `tests/test_network_analyzer.py` (Mới)

---

### 📋 Task 5: Nâng cấp Triage, Correlation Analyzer & LangGraph Nodes
- **Kích cỡ**: **M** (3 files chạm vào)
- **Mục tiêu**: Nâng cấp `triage_alerts.py`, `correlation_analyzer.py` và [orchestrator/nodes.py](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/nodes.py) để tương quan chuỗi sự kiện đa nguồn, tích hợp thuật toán phân định vai trò RFC1918 chống đảo ngược vai trò khi có C2 Outbound.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [x] **THUẬT TOÁN ĐỊNH VỊ VAI TRÒ RFC1918 CHỐNG ĐẢO NGƯỢC VAI TRÒ**:
    - Trong `triage_alerts.py`, tích hợp kiểm tra IP Public vs Private qua `ipaddress.is_private`:
      Khi phát hiện luồng Outbound (IP nguồn Private nội bộ kết nối tới IP đích Public có cảnh báo C2/Trojan), thuật toán tự động xác định **IP Public là Attacker/C2** và **IP Private là Victim (Máy nội bộ bị xâm nhập)**, triệt tiêu hoàn toàn lỗi đảo ngược vai trò 180 độ.
  - [x] **BẢO TỒN NGUYÊN VẸN**: 3 quy tắc cộng điểm tương quan chéo ($+5000, +3000, +8000$ điểm) và thuật toán Dynamic Baseline Whitelisting ($>5\%$ noise filter) từ `old_design`.
  - [x] **BẢO TỒN NGÂN SÁCH TRINH SÁT**: Giữ nguyên cơ chế giới hạn ngân sách (tối đa 12 lệnh recon) trong `get_manifest()` để bảo vệ quota API.
  - [x] `report_node`: Xuất báo cáo Markdown tổng hợp đầy đủ bằng chứng từ cả 3 nguồn (Firewall $\rightarrow$ Network $\rightarrow$ Host).
- **Lệnh xác minh (Verification)**:
  ```powershell
  python -m pytest tests/test_correlation_wazuh.py -v
  ```
- **Tệp chỉnh sửa/tạo mới**:
  - `skills/alert-triage/triage_alerts.py`
  - `skills/correlation-analyzer/correlation_analyzer.py`
  - `orchestrator/nodes.py`
  - `tests/test_correlation_wazuh.py` (Mới)

---

### 📋 Task 6: Tích Hợp CLI, Chế Độ `--dataset-mode lab_isolated` & Bộ Kiểm Thử E2E
- **Kích cỡ**: **S** (3 files chạm vào)
- **Mục tiêu**: Bổ sung cờ cấu hình `--mode` và `--dataset-mode` trong CLI và [config.json](file:///c:/Users/mcbao/Desktop/soc-agent/config.json), giải quyết triệt để nghịch lý lệch dòng thời gian giữa các tệp mẫu biệt lập trong `data/logs_json/`, kiểm thử tự động toàn bộ luồng điều tra.
- **Tiêu chí chấp nhận (Acceptance Criteria)**:
  - [x] **GIẢI QUYẾT NGHỊCH LÝ DÒNG THỜI GIAN KHO MẪU**:
    - Bổ sung cờ `--dataset-mode lab_isolated`: Khi chạy trên kho mẫu biệt lập `data/logs_json/` (các file lệch năm 2016 vs 2021 vs 2023), hệ thống kích hoạt cơ chế căn chỉnh timeline giả lập hoặc so khớp theo mẫu IOC mà không bị bộ lọc thời gian loại bỏ 100% bản ghi.
    - Khi chạy ở chế độ chuẩn (`--dataset-mode standard`), bộ lọc thời gian $\pm \text{window}$ phút vẫn vận hành nghiêm ngặt.
  - [x] Thêm cấu hình đường dẫn `wazuh_paths` vào [config.json](file:///c:/Users/mcbao/Desktop/soc-agent/config.json).
  - [x] `main.py --ioc 40.80.148.42 --mode wazuh_offline --dataset-mode lab_isolated` chạy trơn tru qua toàn bộ đồ thị LangGraph trong $< 10$ giây và xuất ra báo cáo sự cố đầy đủ.
  - [x] Toàn bộ bộ test suite đạt 100% Pass.
- **Lệnh xác minh (Verification)**:
  ```powershell
  python -m pytest tests/ -v
  python main.py --ioc 40.80.148.42 --mode wazuh_offline --dataset-mode lab_isolated
  ```
- **Tệp chỉnh sửa/tạo mới**:
  - `main.py`
  - `config.json`
  - `tests/test_phase2_e2e.py` (Mới)

---

## 🚦 5. Ma Trận Điểm Chốt Chặn Kiểm Tra (Verification Gate Checkpoints)

```
        [Checkpoint 1]                      [Checkpoint 2]                      [Checkpoint 3]
  Hoàn thành Task 1 & Task 2          Hoàn thành Task 3 & Task 4          Hoàn thành Task 5 & Task 6
              │                                   │                                   │
              ▼                                   ▼                                   ▼
┌───────────────────────────┐       ┌───────────────────────────┐       ┌───────────────────────────┐
│ Dữ liệu Suricata chuẩn;   │       │ Host Forensics & Network  │       │ Luồng LangGraph E2E chạy  │
│ TelemetryEngine nạp thành │ ────► │ Forensics bóc tách bằng   │ ────► │ hoàn chỉnh từ Triage đến  │
│ công 6/6 file Wazuh JSON  │       │ chứng chuẩn xác trên      │       │ xuất Báo cáo sự cố MD.    │
│ không lỗi.                │       │ Wazuh JSON.               │       │ Sẵn sàng cho Phase 3.     │
└───────────────────────────┘       └───────────────────────────┘       └───────────────────────────┘
```

---

## 📝 6. Kết Luận & Sẵn Sàng Thực Thi
Kế hoạch này cô lập rủi ro theo từng lát cắt dọc, đảm bảo nguyên tắc bảo toàn hệ thống:
- Không phụ thuộc vào lệnh Git.
- Duy trì 100% tính tương thích ngược cho bộ dữ liệu Splunk cũ.
- Tận dụng tối đa kho 3,661 sự kiện Wazuh Standard JSON đã chuẩn hóa để xây dựng năng lực điều tra hiện đại trước khi đấu nối cụm Live Wazuh SIEM.
