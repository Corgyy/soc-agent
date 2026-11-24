# 02 — Hợp đồng Đầu vào (`Input Contract`) & Ma trận Kiểm thử (`Test Matrix`)

> **Nguồn xác minh API Runtime:** `GET http://127.0.0.1:2024/assistants/bf4592b2-e8c4-5aa6-8f43-7b5e2b926aea/schemas`  
> **Nguồn mã nguồn:** [orchestrator/state.py](file:///d:/D/TLCN/soc-agent/orchestrator/state.py), [orchestrator/nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py), [orchestrator/wazuh_api_client.py](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py).

---

## 1. Hợp đồng Đầu vào Thực tế (`CaseState` vs REST API vs UI vs OpenSearch)

### 1.1. Bất cập Schema Lõi của `investigation_orchestrator`
Lớp [CaseState(TypedDict)](file:///d:/D/TLCN/soc-agent/orchestrator/state.py) không khai báo `total=False` và LangGraph không tách riêng `input_schema` khỏi state nội bộ. Hệ quả xác minh trực tiếp qua `/schemas` và giao diện LangSmith Studio:
- Toàn bộ **`47` trường** của `CaseState` đều bị gắn nhãn **`Required`** trên OpenAPI schema và LangSmith Studio UI (tạo cảm giác người dùng phải điền `47` ô dù API thực tế chấp nhận payload tối giản hoặc `{}` vì có `.get()` mặc định trong node).
- Các trường nội bộ/output (`re_triage_history`, `evidence_assessment`, `final_report_md`, `pivot_manifest`, v.v.) bị phơi toàn bộ ra form Input.
- Những tên trường phổ biến mà kỹ sư/SOC analyst hay truyền (`start_time`, `end_time`, `source_ip`, `dest_ip`, `port`, `rule_id`, `min_severity_level` trong một số nhánh) hoặc **không có trong `CaseState`** (bị LangGraph silently strip) hoặc bị logic node **ghi đè ngược**.

### 1.2. Bảng Phân loại Chi tiết Các Nhóm Trường Đầu vào

| Trường | Thuộc `CaseState`? | Kiểu dữ liệu / Giá trị hợp lệ | Hành vi thực tế trong `triage_node` & `WazuhLiveClient` | Phân loại Hỗ trợ |
|---|---|---|---|---|
| `ioc` | Có | `str` \| `None` (chỉ tối ưu cho **1 IP đơn**, **1 hash**, **tên host** hoặc **URL/filename chính xác**) | Đẩy qua `clean_ioc()`: chỉ trích từ chuỗi JSON nếu parse được `{"ip"/"srcip"/"src_ip"}`, không tách IP khỏi câu văn tự nhiên (`TC-NL-01/02`), không tách `:port` (`TC-NET-03`), không query `_id` (`TC-NL-04`) hay `rule.id` (`TC-NET-04`). Nếu `""`/`null`, đổi thành `"unknown_ioc"`. Nếu toàn khoảng trắng `"   "` (`TC-BND-02`), trở thành `""` và match nhầm alert rác! | **`PARTIAL`** |
| `target_timestamp` | Có | `str` ISO-8601 (`Z`, `+HH:MM`, `.ms`, hoặc naive `YYYY-MM-DDTHH:MM:SS`) | Nếu parse ISO thành công: tìm theo mốc neo `+/- [1, 6, 24]` giờ (**bất kể > 14 ngày trước**, như `TC-TS-07`). Nếu `null` hoặc sai format (`13/11/2026 15:57`, `TC-TS-09`): **im lặng fallback về `datetime.now()`** (`+/- [1h, 7d, 14d]`) và dễ dính `soc-replay/`. | **`PARTIAL`** |
| `time_window_minutes` | Có | `int` (mặc định tài liệu nói là cửa sổ điều tra) | **Bị phớt lờ ở Phase 0 search**: `WazuhLiveClient` dùng cố định `lookback_list = [1, 6, 24]` giờ. Sau đó `triage_node` **ghi đè** `state["time_window_minutes"] = timeline["recommended_window_minutes"]` (chứng minh ở `TC-TS-01`: gửi `15` -> trả `101`; `TC-LIVE-S1`: gửi `60` -> trả `72`; `TC-BND-04`: gửi `"abc"` -> trả `10`). Chỉ có giá trị tương đối trong bước `host`/`network` sau khi bị ghi đè. | **`FAIL` (Semantics broken)** |
| `mode` | Có | `"wazuh_live"` \| `"wazuh_offline"` \| `"botsv1_offline"` | Chỉ kiểm tra `if mode == "wazuh_live"`. Giá trị lạ (`"invalid_mode_xyz"`, `TC-BND-06`) **không báo lỗi `422`**, âm thầm rơi sang nhánh đọc file tĩnh `./data/*botsv1*.json`. | **`PARTIAL`** |
| `trigger_min_level` | Có | `int` (mặc định `10`) | So sánh với `max_alert_level` trong tập kết quả trả về. Nếu mọi bản ghi khớp đều có `rule.level < trigger_min_level` (hoặc archive không có `rule.level`), ca bị đóng sớm thành `INFORMATIONAL_ONLY` -> `closed_noise` (`TC-TS-07`). | **`PASS`** (nhưng ngưỡng `10` gây False Negative nặng với Sysmon EID 3) |
| `output_dir` | Có | `str` đường dẫn trong container | Hoạt động đúng để cô lập artifact (`./reports/qa_test_*`). | **`PASS`** |
| `case_data` | Có | `dict` cảnh báo / payload JSON thô | Không dùng ở `wazuh_live`; chủ yếu phục vụ offline/listener. | **`PARTIAL`** |
| `attacker_ip`, `victim_ip` | Có | `str` | Trong `wazuh_live`, **luôn bị `triage_node` tính lại và ghi đè** từ `evidence.infer_entities()` (`TC-NL-06` đã chứng minh truyền IP khác vẫn bị ghi đè). | **`NOT SUPPORTED` (như input ép vai)** |
| `min_severity_level` | **Có tên không thống nhất?** (`TC-TS-05`) | `int` | `search_alerts_by_time_window` đọc `min_severity_level` khi `ioc=None` (thấy query `"rule.level": {"gte": 5}` ở `TC-TS-05`), nhưng không dùng khi đã có `ioc`. | **`PARTIAL`** |
| `start_time`, `end_time`, `source_ip`, `dest_ip`, `port`, `rule_id` | **Không có trong `CaseState`** | — | **Bị LangGraph silently strip trước khi vào `triage_node`** (`TC-TS-09`, `TC-NET-05`). API vẫn trả HTTP `200` khiến người gọi nhầm là có tác dụng lọc. | **`NOT SUPPORTED`** |

---

## 2. Danh mục Toàn bộ `36` Ca Kiểm thử Đã Thực thi (`Test Matrix`)

### 2.1. Nhóm A — Xử lý Ngôn ngữ Tự nhiên & Định danh IOC (`TC-NL-01` .. `TC-NL-06`)

| ID | Mục tiêu kiểm thử | Input tóm tắt | `thread_id` | HTTP / Thời gian | Trạng thái kết luận thực tế | Đánh giá |
|---|---|---|---|---|---|---|
| `TC-NL-01` | Câu lệnh tiếng Việt trong `ioc` | `ioc="Điều tra tấn công phishing HTA từ 10.10.50.25 vào windows01 ngày 2026-11-13"` | `01a203d0-17dc-705f-96db-8439b4e8704f` | `200` / `17.36s` | `INCONCLUSIVE`, `matched=0`, LLM tự bịa hypothesis `HIGH / T1218.005` dù 0 log | **`FAIL`** *(NOT SUPPORTED parser + LLM hallucination ở Triage)* |
| `TC-NL-02` | Câu lệnh tiếng Anh có 2 IP + 2 timestamp | `ioc="Investigate nmap recon from 10.10.10.11 to 10.10.20.11 between 2026-11-13T07:00:00Z and 2026-11-13T09:00:00Z"` | `01a203d0-5c8e-73e2-a586-325d70e745a5` | `200` / `15.93s` | `INCONCLUSIVE`, `matched=0`, search nguyên chuỗi câu làm IOC | **`NOT SUPPORTED`** |
| `TC-NL-03` | Chỉ nhập IP ngắn `10.10.50.25` thiếu time | `ioc="10.10.50.25"` (no `target_timestamp`) | `01a203d0-9afd-72ab-b859-6dc8286f5c86` | `200` / `20.70s` | `REQUIRES_REVIEW`, lấy **89/89** bản ghi **`soc-replay/` `2026-11-19`**, gán sai nạn nhân `10.10.40.12` (Sensor), T1046 | **`PARTIAL`** |
| `TC-NL-04` | Nhập OpenSearch document `_id` | `ioc="Q_M91KEBeQJcZ7Z3k9Fd"`, `target_timestamp="2026-11-13T09:29:26Z"` | `01a203d0-ec2c-77f6-942f-5e4e4a606ceb` | `200` / `17.08s` | `INCONCLUSIVE`, `matched=0` vì `search_alerts_by_ioc` không tìm trường `_id` | **`NOT SUPPORTED`** |
| `TC-NL-05` | Chuỗi giống injection OpenSearch | `ioc="10.10.50.25* OR *:*"` | `01a203d1-2f09-7612-98b7-e8b7bdbee7b6` | `200` / `13.58s` | `INCONCLUSIVE`, `matched=0`, xử lý an toàn (không sập/lộ dữ liệu) | **`PASS`** |
| `TC-NL-06` | Mâu thuẫn `ioc` vs `attacker_ip`/`victim_ip` | `ioc="10.10.50.25"`, `attacker_ip="10.10.20.1"`, `victim_ip="10.10.40.11"` | `01a203d1-643f-7406-b4d7-871ef2776fb8` | `200` / `20.03s` | Ghi đè hoàn toàn cặp IP nhập tay -> `att=10.10.50.25`, `vic=10.10.40.12` (nhiễu replay `2026-11-19`) | **`PARTIAL`** |

### 2.2. Nhóm B — Timestamp & Khoảng thời gian (`TC-TS-01` .. `TC-TS-09`)

| ID | Mục tiêu kiểm thử | Input tóm tắt | `thread_id` | HTTP / Thời gian | Kết quả thực tế | Đánh giá |
|---|---|---|---|---|---|---|
| `TC-TS-01` | Chuẩn ISO UTC (`Z`) trên S3 | `ioc="10.10.20.1"`, `target_timestamp="2026-11-13T08:57:06Z"`, `time_window_minutes=15` | `01a203ce-c4f3-71da-a70c-d32c1f212339` | `200` / `25.31s` | `REQUIRES_REVIEW`, `mc=139`, `ev=219`, `find=78`, `att=10.10.20.1`, `vic=10.10.40.11` (`win` đổi thành `101`) | **`PARTIAL`** *(đúng S3 SSH, thiếu Windows pivot & log-collector chạy 2 lần)* |
| `TC-TS-02` | Offset múi giờ `+07:00` tương đương `TC-TS-01` | `target_timestamp="2026-11-13T15:57:06+07:00"` | `01a203d2-038a-7714-b038-61c982fb9f1d` | `200` / `20.54s` | Quy đổi chuẩn về `08:57:06Z`; `mc=139`, `ev=219`, `find=78` giống hệt `TC-TS-01` | **`PASS`** *(xử lý timezone chính xác)* |
| `TC-TS-03` | UTC kèm mili-giây `.402Z` | `target_timestamp="2026-11-13T08:57:06.402Z"` | `01a203d2-54d7-745c-8118-01772516df66` | `200` / `22.70s` | Parse chính xác; `mc=139`, `ev=219`, `find=78` | **`PASS`** |
| `TC-TS-04` | Naive timestamp không timezone | `target_timestamp="2026-11-13T08:57:06"` | `01a203d2-adb5-7615-8b91-d4ee6a7e804b` | `200` / `17.61s` | Mặc định coi là UTC (`+00:00`); `mc=139`, `ev=219`, `find=78` | **`PASS`** |
| `TC-TS-05` | Zero-IOC Time-First Hunting (`ioc=null`) | `ioc=null`, `target_timestamp="2026-11-13T08:57:06Z"`, `time_window_minutes=15`, `min_severity_level=5` | `01a203d2-f2ed-76c3-a34e-52789b7f0c6b` | `200` / `22.11s` | `search_alerts_by_time_window` thấy `27` alert, lấy IOC top-hit sai là **`10.10.40.12`** (Sensor) -> `triage` query `10.10.40.12` ra `0` alert, nhưng vẫn thu được `215` host events của `10.10.40.10` (thấy cả C# SOCKS5!) | **`PARTIAL`** |
| `TC-TS-06` | Lệch đồng hồ `utcTime` (S2 `2026-11-13T07:48Z`) | `ioc="10.10.20.11"`, `target_timestamp="2026-11-13T07:48:00Z"`, `time_window_minutes=15` | `01a203d3-49d7-7446-9739-c74615fbe6b3` | `200` / `21.92s` | **`17/20` ứng viên bị vứt bỏ** (`rejected_candidates=17`), chỉ còn `3` sự kiện -> **`INCONCLUSIVE` (`findings=0`)** | **`FAIL`** |
| `TC-TS-07` | Mốc lịch sử `> 14 ngày` (`2026-10-30`) | `ioc="10.10.50.25"`, `target_timestamp="2026-10-30T18:45:00Z"`, `time_window_minutes=30` | `01a203d3-9fe2-77b2-9245-9d8eeb1d16f7` | `200` / `2.62s` | Search neo ngày Oct 30 tìm ra **`1,430`** bản ghi thật trong wave, nhưng `max_level < 10` -> bị đóng sớm thành **`closed_noise` (T1595)** | **`FAIL`** *(False Negative nghiêm trọng)* |
| `TC-TS-08` | Mốc tương lai `2027-01-01T00:00:00Z` | `ioc="10.10.50.25"`, `target_timestamp="2027-01-01T00:00:00Z"` | `01a203d3-aa5e-75b3-9298-d69a48286bc6` | `200` / `17.29s` | `INCONCLUSIVE`, `matched=0` (không tự đóng benign; vẫn tốn 17s gọi LLM trên 0 log) | **`PASS`** |
| `TC-TS-09` | Sai định dạng + trường không hỗ trợ | `ioc="10.10.20.1"`, `target_timestamp="13/11/2026 15:57"`, `start_time`, `end_time` | `01a203d3-ee10-7082-ae8f-9171b56aa23b` | `200` / `30.90s` | Phớt lờ `start_time`/`end_time`, im lặng fallback `now()` (`168h`), đụng giới hạn budget (`660` trả về, `245` rejected), trộn sóng `2026-11-19` (`581`) + `2026-11-21` (`79`) | **`FAIL`** |

### 2.3. Nhóm C — Đầu vào Mạng & Alert (`TC-NET-01` .. `TC-NET-05`)

| ID | Mục tiêu kiểm thử | Input tóm tắt | `thread_id` | HTTP / Thời gian | Kết quả thực tế | Đánh giá |
|---|---|---|---|---|---|---|
| `TC-NET-01` | Dùng Victim IP quản trị `10.10.40.10` làm IOC | `ioc="10.10.40.10"`, `target_timestamp="2026-11-13T08:25:00Z"` | `01a203d5-a660-7567-8897-30640f25ed7e` | `200` / `34.99s` | `REQUIRES_REVIEW`, `mc=667`, `ev=838`, `find=434`, `att=10.10.50.25`, `vic=10.10.40.10`. Phát hiện đủ chuỗi HTA/AES/`svchost.exe`/S2/S3 `netsh` trong JSON, nhưng bảng thời gian bị đảo ngược Oct 30 trước Nov 13 | **`PARTIAL`** *(thu thập xuất sắc nhưng đảo thứ tự dòng thời gian)* |
| `TC-NET-02` | IP TEST-NET-3 sạch `203.0.113.99` | `ioc="203.0.113.99"` | `01a203d6-3294-75d0-981f-643ffc7d3bc5` | `200` / `17.28s` | `INCONCLUSIVE`, `matched=0`, giữ nguyên nguyên tắc không tự kết luận benign | **`PASS`** |
| `TC-NET-03` | Chuỗi `IP:Port` (`10.10.50.25:4444`) | `ioc="10.10.50.25:4444"`, `target_timestamp="2026-10-30T18:45:00Z"` | `01a203d6-766d-736c-9cb2-1257aa60665d` | `200` / `18.81s` | `INCONCLUSIVE`, `matched=0` vì không tách `:4444` khỏi IP khi query | **`NOT SUPPORTED`** |
| `TC-NET-04` | Chỉ nhập Rule ID `100100` | `ioc="100100"` | `01a203d6-c08e-7308-982e-1909080cd51c` | `200` / `16.71s` | `INCONCLUSIVE`, `matched=0` vì query không hỗ trợ trường `rule.id` | **`NOT SUPPORTED`** |
| `TC-NET-05` | Truyền cấu trúc `source_ip`, `dest_ip`, `port`, `rule_id` | `port=22, rule_id="5760", source_ip="10.10.20.1", dest_ip="10.10.40.11"` (không có `ioc`) | `01a203d7-0231-71cd-90f4-7b7fdd5d03bd` | `200` / `16.20s` | Các key ngoài `CaseState` bị strip; chạy với `ioc="unknown_ioc"` -> `0` matches | **`NOT SUPPORTED`** |

### 2.4. Nhóm D — Rỗng, Sai kiểu & Dữ liệu Biên (`TC-BND-01` .. `TC-BND-06`)

| ID | Mục tiêu kiểm thử | Input tóm tắt | `thread_id` | HTTP / Thời gian | Kết quả thực tế | Đánh giá |
|---|---|---|---|---|---|---|
| `TC-BND-01` | Chuỗi rỗng `ioc=""` | `ioc=""` | `01a203d7-41ce-7040-9fda-d48cc351fb9f` | `200` / `16.27s` | Không từ chối `422`; đổi thành `unknown_ioc`, query 3 lần + gọi LLM -> `INCONCLUSIVE` | **`FAIL`** *(thiếu input validation; lãng phí OpenSearch & LLM)* |
| `TC-BND-02` | Toàn khoảng trắng `ioc="   "` | `ioc="   "` | `01a203d7-81c6-7478-ad91-8562802d4385` | `200` / `6.40s` | `clean_ioc()` trả về `""` (vì `bool("   ")` là True), query với `""` match `12`–`119` alert level 3 gần đây -> đóng sớm **`closed_noise` (T1595)** | **`FAIL`** |
| `TC-BND-03` | `ioc=null` và thiếu `target_timestamp` | `ioc=null` | `01a203d7-9b29-76de-a4eb-ce6a7f6ee978` | `200` / `17.18s` | Đổi thành `unknown_ioc` -> `INCONCLUSIVE` | **`FAIL`** *(thiếu validation)* |
| `TC-BND-04` | Sai kiểu (`ioc=12345` int, `time_window_minutes="abc"` str) | `ioc=12345`, `time_window_minutes="abc"` | `01a203d7-de9c-73b8-9591-7f930f9f3de1` | `200` / `17.22s` | Không trả `422`; ép `"12345"` match `2` bản ghi `2026-11-19`, `"abc"` bị ghi đè thành `10` -> `INCONCLUSIVE` | **`FAIL`** *(lỏng validation Pydantic/schema)* |
| `TC-BND-05` | JSON cú pháp hỏng gửi `/runs/wait` | JSON cụt dấu ngoặc `... "ioc": "10.10.50.25"` | `01a203d8-2241-751b-922d-14d844bc6f39` | **`422`** / `0.05s` | FastAPI/Starlette từ chối ngay lập tức bằng HTTP `422` | **`PASS`** |
| `TC-BND-06` | `ioc` dài `1,000` ký tự `'A'` + `mode` lạ `"invalid_mode_xyz"` | `ioc="A"*1000`, `mode="invalid_mode_xyz"` | `01a203d8-22d4-736a-be39-a7c19796ad0e` | `200` (`run_meta.status="error"`) / `17.32s` | Âm thầm rớt về BOTSv1 offline thiếu file; sau đó node `reporting` crash `OSError(36, 'File name too long')` ở `nodes.py:1675`, API vẫn trả HTTP `200` null fields | **`FAIL`** *(Crash chưa xử lý + silent fallback `mode`)* |

### 2.5. Nhóm E — Điều tra Live Kịch bản & Tính Lặp lại (`TC-LIVE-*` & `TC-REP-*`)

| ID | Mục tiêu kiểm thử | Input tóm tắt | `thread_id` | HTTP / Thời gian | Kết quả thực tế | Đánh giá |
|---|---|---|---|---|---|---|
| `TC-LIVE-S1` | Điều tra S1 live (`2026-11-13`) | `ioc="10.10.50.25"`, `target_timestamp="2026-11-13T08:25:00Z"`, `time_window_minutes=60` | `01a203d8-9286-7615-84ca-95b434bae8d0` | `200` / `30.50s` | `REQUIRES_REVIEW`, `mc=68` (`0` replay), `ev=838`, `find=443`. Bắt trúng `SecurityPatch_KB504991.hta`, `agent.enc` AES, `:11601`; nhưng bảng MD/LLM bị cắt mất `:9999` và nhánh pivot `portproxy` | **`PASS`** *(kèm note cắt xén prompt)* |
| `TC-LIVE-S2` | Điều tra S2 không truyền timestamp (`10.10.20.11`) | `ioc="10.10.20.11"` (không `target_timestamp`) | `01a203d9-0b19-7236-8135-f368e25dbd40` | `200` / `21.35s` | `REQUIRES_REVIEW`, `mc=150` (**`150/150` là `soc-replay/` `2026-11-19`**!), `att=10.10.20.11`, `vic=10.10.40.12` (gán nhầm Sensor), bỏ sót hoàn toàn chuỗi recon `windows01` (`nmap`/`curl`/`quan_tri_linux_app.txt`) ngày `2026-11-13` | **`FAIL`** |
| `TC-LIVE-S3-T5` | Điều tra S3 với `trigger_min_level=5` | `ioc="10.10.20.1"`, `target_timestamp="2026-11-13T08:57:06Z"`, `trigger_min_level=5`, `time_window_minutes=30` | `01a203d9-5ebd-726d-a071-759d32c86da9` | `200` / `21.76s` | `REQUIRES_REVIEW`, `mc=139`, `ev=219`, `find=78`, đúng account `soc` và chuỗi auth fail->success; vẫn thiếu mảnh ghép pivot `windows01` (`netsh portproxy 2222->22`) | **`PARTIAL`** |
| `TC-REP-01` | Chạy lặp lần 1 giống hệt `TC-TS-01` | `ioc="10.10.20.1"`, `target_timestamp="2026-11-13T08:57:06Z"`, `time_window_minutes=15` | `01a203d9-b43e-745c-ae8c-495e99fdc9c6` | `200` / `18.18s` | Python `ev=219`, `find=78` giống hệt; nhưng `LLMBrain` đổi `threat_level` từ `CRITICAL` thành **`HIGH`**, báo cáo dài `29,242` ký tự (khác `TC-TS-01` `32,736`) | **`PARTIAL`** *(ổn định tầng xác định, trôi tầng LLM)* |
| `TC-REP-02` | Chạy lặp lần 2 giống hệt `TC-TS-01` | Giống `TC-TS-01` & `TC-REP-01` | `01a203d9-fbdf-723c-a87f-7044b1a0ed68` | `200` / `21.36s` | Python `ev=219`, `find=78`; `LLMBrain` quay lại **`CRITICAL`**, báo cáo dài `31,071` ký tự | **`PARTIAL`** |

### 2.6. Nhóm F — Kiểm thử Giao diện & Lưu trữ (`TC-UI-01` .. `TC-UI-05`)

| ID | Thành phần giao diện kiểm tra | Kết quả quan sát thực tế | Đánh giá |
|---|---|---|---|
| `TC-UI-01` | OpenAPI Scalar Reference (`http://127.0.0.1:2024/docs`) | Mở thành công HTTP `200`; đủ nhóm endpoint `Assistants`, `Threads`, `Thread Runs`, `Stateless Runs`; render mẫu cURL và nút `Test Request`. DOM rất nặng làm timeout thao tác cuộn sau khi bung schema `runs/wait`. | **`PASS`** |
| `TC-UI-02` | LangSmith Studio Form (`https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024`) | Kết nối được tới localhost **không cần login** (không lỗi CORS); nhưng mặc định chọn nhầm `benchmark_runner` và gắn badge **`Required`** cho cả `46/47` trường Input. | **`PARTIAL`** |
| `TC-UI-03` | Danh sách Thread History trong Studio | Chỉ hiện toàn bộ các UUID thô kèm giờ tương đối (`a minute ago`), **không có IOC/trạng thái/tên ca**. | **`PARTIAL`** |
| `TC-UI-04` | Xem Thread `01a203ce-...` (`TC-TS-01`) trong Studio & HTML Offline | Truy cập thẳng URL `/studio/thread/<uuid>` bị chặn ở **Sign Up / Log In**; dùng modal **`Open thread via ID`** thì mở thành công tab `Interact`, xem được 8 node và `final_report_md`. File `IR_REPORT_*.html` có CSP ngoại tuyến hoàn toàn (`<svg>`, filter JS hoạt động), nhưng đường dẫn `reports/qa_test_*` không bấm mở trực tiếp được từ Studio web. | **`PARTIAL`** |
| `TC-UI-05` | Tab `Trace` trên LangSmith Studio | Bấm `Trace` lập tức bị chặn bởi màn hình **LangSmith Cloud `Sign Up / Log In`** kèm lỗi console HTTP `403 Forbidden`. | **`BLOCKED`** |
