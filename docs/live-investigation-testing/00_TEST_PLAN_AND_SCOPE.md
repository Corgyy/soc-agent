# 00 — Kế hoạch Kiểm thử & Phạm vi Đánh giá (`Test Plan & Scope`)

> **Phân loại tài liệu:** Live Validation & QA Report (Read-Only against SIEM/Infra, Live API calls to SOC Agent)  
> **Ngày thực hiện kiểm thử:** `2026-11-22` (`15:10Z` – `15:23Z`)  
> **Đối tượng kiểm thử:** SOC Agent (`investigation_orchestrator` @ `http://127.0.0.1:2024`, container `soc-agent-server`) kết nối trực tiếp tới Wazuh Indexer (`https://wazuh.indexer:9200`, `green`) và DeepSeek LLM (`deepseek-chat`).

---

## 1. Mục tiêu Kiểm thử

Đợt kiểm thử này kiểm chứng thực tế hệ thống SOC Agent ở trạng thái đang vận hành, trả lời 8 nhóm câu hỏi trọng tâm:
1. Khả năng điều tra live trên dữ liệu Wazuh thật (`wazuh-alerts-4.x-*` và `wazuh-archives-4.x-*`).
2. Độ chính xác, tính ổn định và ràng buộc schema của đầu vào API (`CaseState` vs LangGraph REST API vs UI).
3. Cách xử lý định dạng `target_timestamp`, `time_window_minutes`, dữ liệu lệch đồng hồ (`utcTime` clock skew) và dữ liệu `soc-replay/`.
4. Mức độ khớp kết quả điều tra với **Ground Truth** của 3 kịch bản tấn công thực tế (`S1`, `S2`, `S3`).
5. Tính chính xác của đồ thị điều phối 10 node (`triage` -> `step_executor`/`re_triage_router` -> `recon`/`host`/`network` -> `correlation` -> `reporting`), kỹ năng con và phẩm chất suy luận LLM (`LLMBrain`) / cơ chế chống ảo giác (`code_sanity_guardrail`).
6. Hoạt động thực tế của giao diện OpenAPI (`/docs`), LangSmith Studio UI (`https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024`), HTML viewer ngoại tuyến và khả năng lưu trữ thread/checkpoint.
7. Khả năng tái hiện (`repeatability`) và ổn định giữa các lần chạy lặp lại cùng input.
8. Tổng hợp danh sách lỗi (`BUG`), hạn chế thiết kế (`LIMITATION`) kèm nguyên nhân gốc (`root cause`) trong mã nguồn làm cơ sở nâng cấp về sau.

---

## 2. Giới hạn & Ranh giới An toàn Đã Tuân thủ

- **Không sửa code/cấu hình:** Không chỉnh sửa mã nguồn Python trong `orchestrator/`, `skills/`, prompt LLM, `langgraph.json`, `config.json`, `docker-compose.yml`, hay rule/decoder Wazuh.
- **Không tác động SIEM / VM / Container:** Không restart/rebuild/stop container, không xóa/reindex/replay dữ liệu Wazuh, không chạy lại hành vi tấn công hay sinh alert giả.
- **Cô lập đầu ra kiểm thử:** Mọi API request truyền tham số `"output_dir": "./reports/qa_test_<TC_ID>"` để tách biệt hoàn toàn artifact của từng test case và không ghi đè báo cáo vận hành.
- **Bảo mật thông tin nhạy cảm:** Không lưu API key, mật khẩu Wazuh Indexer/Manager, token hay nội dung `.env` vào báo cáo hay `test-records/*.json`.
- **Side effects có kiểm soát:** Đã thực thi tổng cộng `31` API runs thông qua [run_qa.ps1](file:///C:/Users/ASUS/.gemini/antigravity/brain/2f0e749f-ae0a-4b73-b6f7-ed505ce2e7df/scratch/run_qa.ps1), lưu `31` hồ sơ JSON trong [test-records/](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/test-records), `9` ảnh chụp UI trong [screenshots/](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots) và tạo `32` thread/checkpoint trong RAM của container `soc-agent-server`.

---

## 3. Tiêu chuẩn Đánh giá (`Verdict Taxonomy`)

| Nhãn kết luận | Ý nghĩa áp dụng trong bộ báo cáo |
|---|---|
| **`PASS`** | Hành vi thực tế khớp kỳ vọng nghiệp vụ/kỹ thuật, phát hiện đúng bằng chứng cốt lõi với `thread_id`/`run_id` và artifact đầy đủ. |
| **`PARTIAL`** | Hệ thống phản hồi HTTP `200` và hoàn tất pipeline, nhưng kết quả thiếu ngữ cảnh quan trọng (bị trôi sang dữ liệu `soc-replay`, gán sai vai trò IP hạ tầng/sensor, bỏ sót bằng chứng nhánh pivot, hoặc bị cắt xén khi truyền sang LLM). |
| **`FAIL`** | Xảy ra lỗi chức năng nghiêm trọng so với kỳ vọng: đóng nhầm ca tấn công thật thành `closed_noise` (False Negative), vứt bỏ phần lớn telemetry hợp lệ do ghi đè timestamp, LLM suy diễn khi 0 alert, rò rỉ trace xuyên ca, hoặc crash node (`run_meta.status = "error"`). |
| **`BLOCKED`** | Chức năng thuộc về hệ thống bên ngoài hoặc bị khóa bởi cổng xác thực (ví dụ tab `Trace` hoặc URL thread trực tiếp trên LangSmith Cloud yêu cầu đăng nhập tài khoản). |
| **`NOT SUPPORTED`** | Tính năng người dùng kỳ vọng nhưng hợp đồng `CaseState` / truy vấn OpenSearch hiện tại chưa hỗ trợ theo thiết kế (ví dụ: nhập ngôn ngữ tự nhiên, `IP:Port`, `Rule ID`, `_id` OpenSearch, hoặc cặp `start_time`/`end_time`). |

---

## 4. Môi trường Kiểm thử Thực tế (`Verified Runtime Baseline`)

| Thành phần | Trạng thái tại thời điểm test (`2026-11-22`) | Bằng chứng / Ghi chú |
|---|---|---|
| **`soc-agent-server`** | `Up / healthy`, cổng host `127.0.0.1:2024` | `GET /ok` -> `HTTP 200`; chạy `langgraph_api 0.17.1`, `langgraph 1.2.20` chế độ `langgraph dev` (in-memory runtime + `watchfiles`) |
| **Assistant đích** | `investigation_orchestrator` (`bf4592b2-e8c4-5aa6-8f43-7b5e2b926aea`) | Song song tồn tại `benchmark_runner` (`44ea7664-eba5-585f-adf4-4ae4edcf0339`, bị Studio chọn mặc định khi mở UI) |
| **`docker-wazuh.indexer-1`** | `green`, `https://127.0.0.1:9200` | `wazuh-alerts-4.x-*`: `8,104` docs (`4,617` live/non-replay, `3,487` `soc-replay/`); `wazuh-archives-4.x-*`: `443,539` docs (`242,857` non-replay, `200,682` `soc-replay/`) |
| **Wazuh VM Agents (`windows01`, `app`, `soc`, `SENSOR`)** | Đều `Disconnected` / `Never connected` | Truy vấn điều tra hoàn toàn dựa trên dữ liệu lịch sử đã index (`2026-10-25` tới `2026-11-22`) |
| **DeepSeek LLM (`LLMBrain`)** | Hoạt động bình thường (`DEEPSEEK_API_KEY=<SET>`, `deepseek-chat`) | `Content-Type` HTTP response của LangGraph API là `application/json` (không kèm `charset=utf-8`; client PowerShell 5.1 cần đọc stream UTF-8 tường minh) |

---

## 5. Bộ Tài liệu Đầu ra (`9 Files`)

- [00_TEST_PLAN_AND_SCOPE.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/00_TEST_PLAN_AND_SCOPE.md) — Kế hoạch, phạm vi, tiêu chuẩn phân loại.
- [01_SCENARIO_GROUND_TRUTH.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/01_SCENARIO_GROUND_TRUTH.md) — Ground truth chi tiết 3 kịch bản từ `.docx`, tài liệu phân tích và OpenSearch thật.
- [02_INPUT_CONTRACT_AND_TEST_MATRIX.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/02_INPUT_CONTRACT_AND_TEST_MATRIX.md) — Hợp đồng đầu vào đầy đủ (`47` trường `CaseState`) và ma trận `36` test case (`31` API + `5` UI).
- [03_TIMESTAMP_AND_QUERY_VALIDATION.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/03_TIMESTAMP_AND_QUERY_VALIDATION.md) — Kiểm chứng chuẩn múi giờ, `target_timestamp`, `utcTime` clock skew và `lookback_list`.
- [04_LIVE_INVESTIGATION_RESULTS.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/04_LIVE_INVESTIGATION_RESULTS.md) — Đối chiếu từng kịch bản live (`S1`, `S2`, `S3`), nhiễu `soc-replay/` và khoảng trống cắt xén bằng chứng.
- [05_AGENT_WORKFLOW_AND_LLM_EVALUATION.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/05_AGENT_WORKFLOW_AND_LLM_EVALUATION.md) — Phân tích thực thi đồ thị, skill, LLMBrain, guardrail, và kết quả repeatability (`TC-TS-01` / `TC-REP-01` / `TC-REP-02`).
- [06_FRONTEND_UI_AND_PERSISTENCE.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/06_FRONTEND_UI_AND_PERSISTENCE.md) — Kiểm thử UI `/docs`, LangSmith Studio, HTML Viewer, checkpoint `/threads/*` và ảnh chụp.
- [07_BUGS_LIMITATIONS_AND_ROOT_CAUSES.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/07_BUGS_LIMITATIONS_AND_ROOT_CAUSES.md) — Danh mục lỗi kỹ thuật (`BUG-01..BUG-13`) và giới hạn thiết kế kèm vị trí mã nguồn chính xác.
- [08_FINAL_TEST_SUMMARY.md](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/08_FINAL_TEST_SUMMARY.md) — Bảng tổng kết PASS/FAIL/PARTIAL/BLOCKED/NOT SUPPORTED và khuyến nghị sửa lỗi theo thứ tự ưu tiên.
