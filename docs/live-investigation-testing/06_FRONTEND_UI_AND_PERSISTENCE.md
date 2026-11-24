# 06 — Kiểm thử Giao diện Người dùng & Khả năng Lưu trữ (`Frontend UI & Persistence`)

> **Phạm vi kiểm tra UI thực tế:** Browser subagent trên `http://127.0.0.1:2024/docs` và `https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024` (đã xác thực qua `BROWSER_HOST_FACTS`: `visited_origins: http://127.0.0.1:2024, https://smith.langchain.com`, `blocked_origins: none`), kiểm tra HTML Viewer (`IR_REPORT_*.html`) và API persistence (`/threads/search`, `/threads/{id}/history`, `/app/.langgraph_api`).

---

## 1. Local OpenAPI API Reference (`TC-UI-01` — `PASS`)

- **URL kiểm chứng:** `http://127.0.0.1:2024/docs` (Scalar API Reference `"LangSmith Deployment 0.1.0 · OpenAPI 3.1.0"`, Server `http://0.0.0.0:2024`).
- **Kết quả quan sát:**
  - Giao diện tải HTTP `200` sạch, không có lỗi CORS/network. Hiển thị đầy đủ các nhóm endpoint `Assistants`, `Threads`, `Thread Runs`, `Stateless Runs`, `Crons`, `Store`, `A2A`, `MCP`, `System`, `Streaming`, `Models`.
  - Hỗ trợ `Test Request`, cURL generator và tài liệu schema chi tiết cho `POST /threads/{thread_id}/runs/wait` và `POST /runs/wait`.
  - **Nhược điểm UI:** DOM của Scalar rất nặng khi bung chi tiết schema của `runs/wait`, gây chậm/timeout khi thao tác cuộn DOM trên trình duyệt yếu tài nguyên.
- **Ảnh bằng chứng:** [TC-UI-01_openapi_intro.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-01_openapi_intro.png), [TC-UI-01_openapi_runs_wait.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-01_openapi_runs_wait.png).

---

## 2. LangSmith Studio Web UI (`TC-UI-02` .. `TC-UI-05`)

### 2.1. Kết nối Localhost & Form Nhập liệu (`TC-UI-02` — `PARTIAL`)
- Truy cập `https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024` kết nối trực tiếp tới `soc-agent-server` **không bị cổng đăng nhập chặn và không có lỗi CORS**. *(Ghi nhận lỗi telemetry nền không ảnh hưởng UI: `PUT https://api.smith.langchain.com/me/onboarding_state/lgstudio_completed_at -> 403 Forbidden`).*
- **Hai lỗi trải nghiệm người dùng nghiêm trọng trên form:**
  1. **Chọn nhầm Graph mặc định:** Khi mở URL gốc, Studio mở vào **`benchmark_runner`** (`44ea7664-...`) thay vì **`investigation_orchestrator`**, buộc người dùng phải tự bấm dropdown góc trái trên để chuyển graph.
  2. **Tất cả `46` trường hiển thị đều gắn nhãn `Required`:** Bao gồm cả `Case Data`, `Alert File`, `Sysmon File`, `Errors`, `Verification Chain`, `Initial Recon`, `Final Report Md`, v.v. Người dùng lần đầu gần như không biết trường nào thực sự cần nhập.
- **Ảnh bằng chứng:** [TC-UI-02_studio_default_benchmark.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-02_studio_default_benchmark.png), [TC-UI-02_studio_orchestrator_form.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-02_studio_orchestrator_form.png).

### 2.2. Danh sách Lịch sử Thread (`TC-UI-03` — `PARTIAL`)
- Mở dropdown `New Thread` hiển thị các thread gần nhất của `investigation_orchestrator`.
- **Hạn chế:** Toàn bộ lịch sử chỉ hiện chuỗi **UUID thô** (`01a203d3-ee10-...`, `01a203d3-aa5e-...`) kèm thời gian tương đối (`a minute ago`). Không hiển thị IOC, status (`REQUIRES_REVIEW` / `INCONCLUSIVE`), hay tên test case -> rất khó tìm lại ca cũ nếu không copy sẵn `thread_id`.
- **Ảnh bằng chứng:** [TC-UI-03_studio_thread_history.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-03_studio_thread_history.png).

### 2.3. Xem Lại Ca Đã Hoàn thành & Tab `Trace` (`TC-UI-04` `PARTIAL` / `TC-UI-05` `BLOCKED`)
- Mở thử trực tiếp URL `/studio/thread/01a203ce-c4f3-71da-a70c-d32c1f212339?baseUrl=...` -> bị chuyển hướng sang trang **`Sign Up / Log In` của LangSmith Cloud**!
- Workaround thực tế hoạt động: mở từ trang Studio đã nối localhost rồi bấm nút **`Open thread via ID`** và dán UUID `01a203ce-c4f3-71da-a70c-d32c1f212339` (`TC-TS-01`). Khi đó:
  - Tab **`Interact`** hiển thị đầy đủ 8 node theo thứ tự thực thi (`__start__` -> `triage` -> `step_executor` -> `recon` -> `host_investigation` -> `network_investigation` -> `correlation` -> `reporting`), cùng toàn bộ state đầu ra (`status: REQUIRES_REVIEW`, `final_report_md`, `final_report_html_path`, `verification_chain`, `errors`).
  - **Hạn chế hiển thị kết quả:** `final_report_md` hiện dạng chuỗi Markdown thô chưa render bảng trên preview node, còn `final_report_html_path` (`reports/qa_test_TC-TS-01/IR_REPORT_10.10.20.1.html`) là đường dẫn tương đối bên trong container nên không bấm mở trực tiếp trên trình duyệt web được.
- Bấm sang tab **`Trace`** lập tức bị chặn bởi màn hình **`Sign Up / Log In` của LangSmith Cloud** (`403 Forbidden`) -> **`BLOCKED`** nếu không có phiên đăng nhập LangSmith Cloud.
- **Ảnh bằng chứng:** [TC-UI-04_direct_thread_url_login_gate.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-04_direct_thread_url_login_gate.png), [TC-UI-04_interact_reporting_output.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-04_interact_reporting_output.png), [TC-UI-04_interact_node_history.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-04_interact_node_history.png), [TC-UI-05_trace_tab_login_gate.png](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/screenshots/TC-UI-05_trace_tab_login_gate.png).

---

## 3. Kiểm tra Giao diện HTML Báo cáo Ngoại tuyến (`IR_REPORT_*.html`)

Kiểm tra cấu trúc trực tiếp trên [IR_REPORT_10.10.20.1.html](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-TS-01/IR_REPORT_10.10.20.1.html) (`99,303 B`) và [IR_REPORT_10.10.50.25.html](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-LIVE-S1/IR_REPORT_10.10.50.25.html) (`732,973 B`):
- **Tự chứa ngoại tuyến & Bảo mật CSP (`PASS`):** Khai báo `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">`, không phụ thuộc bất kỳ thư viện CDN ngoài nào (`ext_urls=57` trong `TC-LIVE-S1` đều nằm trong text lệnh `curl http://10.10.50.25:8080/...` của dữ liệu log).
- **Tính năng UI:** Có sidebar điều hướng 5 phần (`Tổng quan`, `Attack path`, `Timeline graph`, `Bằng chứng chi tiết`, `Giới hạn`), sơ đồ `<svg>` nội tuyến, ô tìm kiếm / lọc `stage-filter` / checkbox `Chỉ mục cần xác minh`, nút phân trang `+8`/`+25`, liên kết `Báo cáo gốc ↗` trỏ sang file `.md` cùng thư mục, và nút `In / lưu PDF`.
- **Lỗi đồng bộ dữ liệu sang HTML:** Kế thừa nguyên trạng lỗi đảo mốc thời gian `utcTime` (`TC-NET-01`), và thiếu các sự kiện bị cắt quá giới hạn dòng hiển thị.

---

## 4. Kiểm tra Khả năng Lưu trữ, Truy xuất & Tái hiện State (`Persistence`)

| Kiểm tra Persistence | Kết quả quan sát lúc `15:21Z` (`2026-11-22`) | Đánh giá |
|---|---|---|
| **`POST /threads/search` (`{"limit": 100}`)** | Trả về **`32` threads** đang lưu trong RAM tiến trình `soc-agent-server` (kèm `thread_id`, `status`, `created_at`, `metadata.graph_id`). Không lưu tự động `ioc` hay `test_case_id` vào `metadata` thread (nên UI chỉ hiện UUID). | **`PARTIAL`** |
| **`GET /threads/{id}/history`** (`TC-TS-01`) | Trả về trọn vẹn **`8` checkpoints** (`step -1` tới `step 6`), khôi phục được đầy đủ trạng thái trung gian qua từng node và toàn bộ `final_report_md` / `errors`. | **`PASS`** (khi server còn chạy) |
| **Lưu trữ Disk trong Container (`/app/.langgraph_api`)** | `docker exec soc-agent-server ls -lh /app/.langgraph_api` cho thấy khi server đang chạy `langgraph_runtime_inmem`, trên disk hiện tại chỉ có `store.pckl` (`6 B`) và `store.vectors.pckl` (`6 B`), nằm trong **writable layer của container** (chưa khai báo Docker named volume riêng trong `docker-compose.yml`). | **`PARTIAL` (Rủi ro mất lịch sử thread nếu `docker compose down`/xóa container)** |
| **Lưu trữ Artifact trên Bind Mount (`./reports/qa_test_*`)** | Mọi ca chạy ghi ra `d:\D\TLCN\soc-agent\reports\qa_test_<TC_ID>\` trên host Windows (`live_wazuh_alerts.json`, `live_case_evidence.json`, `triage_context.json`, `evidence_assessment.json`, `llm_triage_trace.json`, `IR_REPORT_*.md`, `IR_REPORT_*.html`), giúp tái hiện đầy đủ đầu vào/đầu ra ngay cả khi mất state RAM. | **`PASS`** |
| **Nhật ký kiểm toán `ANALYST_EXECUTION_TRACE.md`** | Có đủ dấu vết nhưng **bị ô nhiễm tích lũy từ các ca trước** do `AnalystDebugger` singleton không `.reset()` mỗi run -> không thể coi file trace của ca thứ `N` là bản ghi độc lập sạch sẽ. | **`FAIL`** |
