# 08 — Báo cáo Tổng kết Kiểm thử Live SOC Agent (`Final Test Summary`)

> **Ngày kết thúc kiểm thử:** `2026-11-22`  
> **Tổng phạm vi thực thi:** `36` test cases (`31` Live HTTP API runs + `5` Frontend/UI validation suites)  
> **Kho lưu trữ bằng chứng:** [test-records/](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/test-records) (`31` tệp JSON), [screenshots/](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots) (`9` ảnh PNG), [reports/qa_test_*](file:///d:/D/TLCN/soc-agent/reports).

---

## 1. Thống kê Tổng hợp Kết quả Kiểm thử (`36 Test Cases`)

| Nhóm Kiểm thử | Tổng | `PASS` | `PARTIAL` | `FAIL` | `NOT SUPPORTED` | `BLOCKED` | Ghi chú nổi bật |
|---|---:|---:|---:|---:|---:|---:|---|
| **A. Ngôn ngữ Tự nhiên & Định danh IOC (`TC-NL-01..06`)** | `6` | `1` | `2` | `1` | `2` | `0` | An toàn trước wildcard injection (`TC-NL-05`), nhưng NL/DocID chưa hỗ trợ và `TC-NL-01` bị LLM bịa hypothesis `HIGH` khi `0` log. |
| **B. Timestamp & Khoảng thời gian (`TC-TS-01..09`)** | `9` | `4` | `2` | `3` | `0` | `0` | Offset `+07:00`/`.ms`/naive hoạt động tốt; lộ 3 lỗi nặng: `utcTime` drop `17/20` docs (`TC-TS-06`), `closed_noise` False Negative (`TC-TS-07`), silent fallback `now()` (`TC-TS-09`). |
| **C. Đầu vào Mạng & Alert (`TC-NET-01..05`)** | `5` | `1` | `1` | `0` | `3` | `0` | Victim IP `10.10.40.10` (`TC-NET-01`) thu `838` events; chưa hỗ trợ `IP:Port`, `rule.id`, structured keys. |
| **D. Rỗng, Sai kiểu & Biên (`TC-BND-01..06`)** | `6` | `1` | `0` | `5` | `0` | `0` | JSON hỏng trả `422` chuẩn (`TC-BND-05`); mọi biên logic khác (`""`, `"   "`, `null`, sai type, `1000`-char `ioc` gây `OSError 36` crash) đều lỗi xử lý. |
| **E. Kịch bản Live & Lặp lại (`TC-LIVE-*`, `TC-REP-*`)** | `5` | `1` | `3` | `1` | `0` | `0` | S1 (`TC-LIVE-S1`) rất tốt khi neo ngày `11-13`; S2 (`TC-LIVE-S2`) bị trôi 100% sang `soc-replay/`; Python tái hiện 100% còn LLM trôi `CRITICAL/HIGH`. |
| **F. Giao diện & Lưu trữ (`TC-UI-01..05`)** | `5` | `1` | `3` | `0` | `0` | `1` | `/docs` hoạt động; Studio vào được tab `Interact` qua `Open thread via ID`, tab `Trace` bị chặn `BLOCKED` bởi login LangSmith Cloud. |
| **TỔNG CỘNG** | **`36`** | **`9` (`25.0%`)** | **`11` (`30.6%`)** | **`10` (`27.8%`)** | **`5` (`13.9%`)** | **`1` (`2.8%`)** | **Tầng Python thu thập/bảo vệ bằng chứng khá vững khi truyền đúng IOC+Time; lỗ hổng nằm ở Input Contract, Filter `utcTime`/`replay`, Fast-Path, và Debugger Singleton.** |

---

## 2. Đánh giá Tổng quan Khả năng Sẵn sàng Vận hành (`Readiness Verdict`)

SOC Agent phiên bản hiện tại **`ĐỦ KHẢ NĂNG ĐIỀU TRA HỖ TRỢ ANALYST` khi thỏa 3 điều kiện chặt**:
1. Người dùng cung cấp **chính xác 1 IP đơn** (`ioc`) thuộc sự cố,
2. Cung cấp **chính xác mốc thời gian ISO-8601 (`target_timestamp`)**,
3. Hệ thống SIEM không bị lẫn `soc-replay/` và sự kiện không bị lệch `utcTime` hoặc bị bỏ dưới ngưỡng `trigger_min_level=10`.

Trong điều kiện lý tưởng đó (`TC-LIVE-S1`, `TC-TS-01`), Agent thực hiện **xuất sắc** việc kết hợp dữ liệu `wazuh-alerts-*` + `wazuh-archives-*`, trích xuất command line PowerShell giải mã AES/C# SOCKS5 kèm `_id` chứng cứ, và sinh báo cáo AI tôn trọng ranh giới bằng chứng (không tự kết luận email phishing hay rò rỉ dữ liệu nếu thiếu telemetry).

Ngược lại, hệ thống **CHƯA ĐẠT CHUẨN TỰ ĐỘNG HÓA ĐỘC LẬP / MINI-SOAR** trước khi khắc phục các lỗi P0/P1 dưới đây, vì dễ đóng nhầm tấn công thật (`TC-TS-07`), trộn lẫn trace giữa các ca (`BUG-02`), hoặc trôi toàn bộ sang dữ liệu replay cũ (`TC-LIVE-S2`).

---

## 3. Lộ trình Khắc phục Ưu tiên (`Prioritized Remediation Roadmap`)

### Mức P0 — Phải sửa ngay (An toàn Triage & Cô lập Ca Điều tra)
1. **Cách ly trạng thái `AnalystDebugger` theo `thread_id`/`run_id`** (`BUG-02`): Hủy bỏ việc dùng global singleton không reset trên API server; khởi tạo debugger instance riêng theo mỗi run để chấm dứt rò rỉ trace sang ca khác.
2. **Chặn đóng nhầm `closed_noise` trên `fast_path` khi có telemetry nguy hiểm trong `wazuh-archives-*`** (`BUG-01`): Không chỉ kiểm tra `max_alert_level < 10`, phải quét dấu hiệu tiến trình/mạng bất thường (`mshta`, `netsh portproxy`, cổng `:4444`/`:9999`/`:1080`, `powershell -enc`) trước khi cho phép `fast_path`, và tuyệt đối không in cứng văn bản giả định *"T1595 bị firewall chặn"*.
3. **Sửa logic thời gian `utcTime` trong `normalize_event()` vs `WazuhLiveClient`** (`BUG-03`): Dùng `@timestamp` / `_ingest_timestamp` làm trường lọc `max_allowed_delta`, chỉ lưu `utcTime` làm metadata hiển thị + cảnh báo `clock_skew`, không dùng nó để loại bỏ bản ghi vừa khớp OpenSearch hay làm đảo lộn bảng thời gian.

### Mức P1 — Nâng độ chính xác Đầu vào & Dữ liệu Live
4. **Thêm lọc loại trừ `soc-replay/` (hoặc tham số `exclude_replay: bool = True`)** (`BUG-04`) để điều tra live không bị dữ liệu test ngày `2026-11-19` che khuất sự cố thật.
5. **Chuẩn hóa Input Schema bằng Pydantic + Tách `InputState` (`BUG-05`, `BUG-07`, `BUG-08`, `BUG-09`):**
   - Dùng `CaseInputState` riêng cho API/Studio (chỉ giữ `ioc`, `mode`, `target_timestamp`, `time_window_minutes`, `output_dir`, `trigger_min_level`) để hết 46 nhãn `Required` giả.
   - Từ chối bằng HTTP `422` khi `ioc` rỗng/whitespace, `target_timestamp` sai định dạng, hoặc `mode` không hợp lệ; hỗ trợ chính thức `start_time`/`end_time`, `IP:Port`, `rule.id`, và `_id`.
   - Rút gọn và sanitize an toàn tên file báo cáo ở `nodes.py:1675` (`<= 64` ký tự) tránh crash `OSError(36)`.
   - Tôn trọng thật sự tham số `time_window_minutes` khi truy vấn thay vì hardcode `[1, 6, 24]` rồi ghi đè ngược.
6. **Không gọi `LLMBrain` sinh hypothesis `HIGH` khi `matched_records_count == 0`** (`BUG-11`), và loại trừ `agent.name == "soc"` / Sensor IDS khỏi ứng viên `victim_ip` / `attacker_ip` trong `infer_entities()` (`BUG-06`).

### Mức P2 — Chất lượng Lý giải, Tương quan & Vận hành UI
7. **Chống mất bằng chứng khi cắt prompt (`BUG-12`):** GOM/nhóm các dòng lệnh & phát hiện trùng mẫu thay vì cắt thô `[:15]`/`[:48]`, giúp giữ lại `:9999`, `:4444`, và `netsh portproxy` trong các ca nhiều sự kiện (`> 400` findings).
8. **Chống chạy lặp `host_investigation`/`network_investigation`, đặt `temperature=0.0`** cho Touchpoint 1 (`LLMBrain`) để ổn định `CRITICAL`/`HIGH`, và bổ sung liên kết pivot `windows01 <-> app` qua mạng/portproxy (`S3`).
9. **Persistence & Studio UX:** Gắn Docker volume cho `/app/.langgraph_api` (hoặc Postgres checkpointer), cập nhật metadata `ioc`/`status` cho thread để hiển thị dễ nhận diện trên Studio, và cung cấp endpoint tải/mở trực tiếp `IR_REPORT_*.html` trên cùng server `:2024` thay vì chỉ là đường dẫn file nội bộ container.
