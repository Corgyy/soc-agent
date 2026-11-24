# 03 — Kiểm chứng Xử lý Timestamp, Cửa sổ Tìm kiếm & Sai lệch Đồng hồ (`Timestamp & Query Validation`)

> **Bằng chứng thực nghiệm:** [TC-TS-01.json](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/test-records/TC-TS-01.json) .. [TC-TS-09.json](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/test-records/TC-TS-09.json), [wazuh_api_client.py](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py#L278-L355), [evidence.py](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py#L107-L111), [nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L358).

---

## 1. Đối chiếu Kết quả 9 Test Case Nhóm Timestamp (`TC-TS-01` .. `TC-TS-09`)

| Case | `target_timestamp` đầu vào | `time_window_minutes` đầu vào -> đầu ra | Cửa sổ query OpenSearch thực tế (`lookback_hours`) | `returned_count` / `rejected_candidates` | Kết quả & Phát hiện |
|---|---|---|---|---|---|
| `TC-TS-01` | `"2026-11-13T08:57:06Z"` | `15` -> **`101`** | `[07:57:06Z .. 09:57:06Z]` (`1h`) | `141` / `11` | Chuẩn UTC; phớt lờ `15` ở bước tìm IOC; tự ghi đè `101` (`91+10`). |
| `TC-TS-02` | `"2026-11-13T15:57:06+07:00"` | `15` -> **`101`** | `[07:57:06Z .. 09:57:06Z]` (`1h`) | `141` / `11` | **Khớp 100%** `TC-TS-01`: offset `+07:00` quy đổi chính xác sang UTC. |
| `TC-TS-03` | `"2026-11-13T08:57:06.402Z"` | `15` -> **`101`** | `[07:57:06Z .. 09:57:06Z]` (`1h`) | `141` / `11` | **Khớp 100%** `TC-TS-01`: hỗ trợ tốt mili-giây ISO. |
| `TC-TS-04` | `"2026-11-13T08:57:06"` *(naive)* | `15` -> **`101`** | `[07:57:06Z .. 09:57:06Z]` (`1h`) | `141` / `11` | Naive datetime được gán mặc định `timezone.utc`. *(Lưu ý: nếu người dùng nhập giờ VN thiếu `+07:00`, hệ thống sẽ tìm lệch 7 tiếng).* |
| `TC-TS-05` | `"2026-11-13T08:57:06Z"` (`ioc=null`, `min_severity_level=5`) | `15` -> **`10`** | `[08:42:06Z .. 09:12:06Z]` (`+/- 15m` đúng nghĩa!) | `27` / `0` | **Riêng nhánh `search_alerts_by_time_window`** TÔN TRỌNG `time_window_minutes=15`! Nhưng lại chọn `10.10.40.12` làm IOC rồi quay sang lỗi `0` alert trước khi `enrich` lấy `10.10.40.10`. |
| `TC-TS-06` | `"2026-11-13T07:48:00Z"` (`ioc="10.10.20.11"`) | `15` -> `15` | `[06:48:00Z .. 08:48:00Z]` (`1h`) | `3` / **`17`** | **BUG NGHIÊM TRỌNG:** `17/20` ứng viên bị vứt bỏ vì `utcTime` nội tại là `2026-10-30`! Rớt từ `full_ir` xuống `INCONCLUSIVE`. |
| `TC-TS-07` | `"2026-10-30T18:45:00Z"` (`ioc="10.10.50.25"`) | `30` -> **`10`** | `[17:45..19:45]` (`1h` -> `28`), `6h` -> `28`, `24h` -> `1,432` | `1,430` (wave 2) | Chứng minh hệ thống **tìm được dữ liệu `> 14 ngày` trước** nếu neo `target_timestamp`. Nhưng lại bị đóng nhầm thành **`closed_noise` (T1595)** vì `rule.level <= 5`. |
| `TC-TS-08` | `"2027-01-01T00:00:00Z"` *(tương lai)* | `15` -> `10` | `[2026-12-31 .. 2027-01-02]` (`1h, 6h, 24h`) | `0` / `0` | Trả về `INCONCLUSIVE` an toàn (không tự đánh dấu benign). |
| `TC-TS-09` | `"13/11/2026 15:57"` + `start_time`/`end_time` | Default -> **`18`** | `now()` `[14:15..15:15]` -> `168h` `[2026-11-15..22]` | `660` / **`245`** (`result_limit_reached: true`) | **BUG NGHIÊM TRỌNG:** Sai định dạng **không báo lỗi 422**, im lặng lùi về `now()`, bỏ qua hoàn toàn `start_time`/`end_time`, đụng trần `budget` và kéo `129` bản ghi `soc-replay/` `2026-11-19` lẫn `2026-11-21`. |

---

## 2. Hai Cơ chế Gây Sai Lệch Cốt lõi Đã Chứng minh Tại Runtime

### 2.1. Bẫy Ghi đè Timestamp Nội tại (`normalize_event` + `max_allowed_delta`)
1. Khi `search_alerts_by_ioc()` truy vấn OpenSearch, bộ lọc DSL sử dụng trường ingest `timestamp` (`2026-11-13T07:36–07:50Z`), trả về đúng **20 ứng viên** liên quan tới `10.10.20.11` trong `TC-TS-06`.
2. Ngay sau đó, `WazuhLiveClient._query_indexer()` gọi `normalize_event(hit)` ([evidence.py:L107-L111](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py#L107-L111)), hàm này **ưu tiên ghi đè `source["timestamp"] = data["UtcTime"]`** (tức `2026-10-30T19:57..20:11Z`) và cất giờ ingest vào `_ingest_timestamp`.
3. Ở [wazuh_api_client.py:L348-L351](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py#L348-L351), vòng hậu lọc lại tính khoảng cách từ `h["timestamp"]` (lúc này đã bị đổi thành `2026-10-30`) tới `anchor_ts` (`2026-11-13T07:48:00Z`): `|Nov 13 - Oct 30| = 13.5 ngày > max_allowed_delta (= max(hours * 3600 * 2, 86400) = 24h)` -> **ném bỏ `17/20` bằng chứng thật (`rejected_candidates=17`)**, chỉ giữ lại 3 sự kiện Sysmon/Suricata không mang `UtcTime` lệch, khiến S2 thất bại hoàn toàn ở `TC-TS-06`!
4. Hệ quả thứ hai quan sát thấy trong báo cáo `TC-NET-01` ([IR_REPORT_10.10.40.10.md:L16-L79](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-NET-01/IR_REPORT_10.10.40.10.md#L16-L79)): trong cùng một cửa sổ điều tra `2026-11-13T07:25..09:25Z`, toàn bộ dòng `2026-10-30T19:46..20:37` (lấy `UtcTime`) bị xếp lên trước `2026-11-13T07:25..08:24`, **đảo lộn 14 ngày trình tự nhân quả** trong bảng tiến trình và timeline.

### 2.2. Sự Mất Ý nghĩa của `time_window_minutes` và Rủi ro Khi `target_timestamp = null`
- Khi đã truyền `ioc`, `search_alerts_by_ioc()` luôn bỏ qua `time_window_minutes` mà quét theo nấc `[1h, 6h, 24h]` quanh `target_timestamp` (`2h`, `12h`, `48h` rộng) — ví dụ gửi `time_window_minutes=15` (`TC-TS-01`) nhưng OpenSearch vẫn quét `07:57Z..09:57Z` (120 phút), sau đó `triage_node` tự ý ghi đè `state["time_window_minutes"] = 101`.
- Nếu `target_timestamp` bị bỏ trống hoặc sai định dạng (`13/11/2026 15:57`), `lookback_list` nhảy vọt thành `[1h, 168h (7 ngày), 336h (14 ngày)]` tính từ đồng hồ server hiện tại (`2026-11-22`). Trên lab hiện có `200,682` archives + `3,487` alerts của **`soc-replay/` ngày `2026-11-19`**, nên `cluster_alert_waves()` **luôn chọn cụm sóng mới nhất là `2026-11-19`** (dữ liệu replay) và bỏ qua đợt tấn công thực tế ngày `2026-11-13` (minh chứng ở `TC-NL-03`, `TC-NL-06`, `TC-TS-09`, `TC-LIVE-S2`).
- Ngoài ra, OpenSearch DSL của `WazuhLiveClient` lọc thuần trên trường `timestamp`, không kiểm tra `soc_time` của pipeline `logs.bootstrap` (`logs-all`).
