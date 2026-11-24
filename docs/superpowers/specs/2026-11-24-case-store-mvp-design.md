# Case Store MVP + Q&A read-only — Design

> **Ngày:** 2026-11-24
> **Trạng thái:** Approved — 2026-11-24 (bao gồm §3.7 run isolation là prerequisite)
> **Phạm vi:** Web analyst experience (`/#cases`), dựa trên artifact trong `reports/`
> **Cách triển khai đã chọn:** A (Case sidecar + adapter trong `web_api.py`) + fallback C (deterministic search khi LLM không dùng được)

## 1. Mục tiêu và lý do

Case Store biến mỗi lần điều tra thành một **hồ sơ sự cố** có thể mở lại, ghi chú và hỏi đáp, thay vì một folder report rời hoặc một LangGraph thread không có ngữ cảnh. Việc này bám theo `docs/architecture/DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH_VA_WAZUH_QUERY_SKILL.md` §1.4.4 (Case Store & Case-First Retrieval) và reference UI `docs/SOC_WEB_BUILD_KIT/reference/Home_SOC_AI_Studio_V3_Refined.html`.

MVP tập trung vào trải nghiệm analyst:
- Xem danh sách case, trạng thái, IOC, thời gian, số finding/query.
- Mở case để xem summary, evidence, query history, report.
- Ghi chú và đổi trạng thái case.
- Hỏi đáp **read-only** trên dữ liệu đã lưu trong case, trả lời kèm evidence ref.
- Khi case thiếu dữ liệu: nói rõ thiếu gì và **gợi ý query** (không tự chạy).

### Goals
1. Case identity ổn định, đọc được từ `reports/` mà không cần DB.
2. Analyst notes/status được lưu bền qua `case.json`.
3. Q&A grounded, mọi khẳng định có citation kiểm chứng được.
4. Fallback deterministic khi LLM lỗi/không có key.
5. Không tăng tải SIEM, không tự chạy query.

### Non-goals
- Không tự động chạy query SIEM hoặc sửa case ngoài notes/status.
- Không multi-turn persistence, không streaming, không vector DB, không SQLite.
- Không gán LangGraph thread thành case.
- Không thay thế History/Reports; Cases là lớp hồ sơ bổ sung.
- Không auth/assignment/multi-user.

### Anti-goals (coi như thất bại nếu xảy ra)
- Bịa evidence ref hoặc trả lời ngoài dữ liệu case.
- Tự ý gọi indexer khi analyst chỉ hỏi.
- Làm hỏng/ghi đè report cũ.
- Phá DEMO workspace hoặc các panel hiện có khi backend lỗi.

## 2. Hiện trạng liên quan

- `reports/<dir>/` chứa tối đa ~38 artifact: `IR_REPORT_*.md/.html`, `evidence_assessment.json`, `live_case_evidence.json`, `triage_context.json`, `pivot_manifest.json`, `soc_analyst_debug_trace.json`, `ANALYST_EXECUTION_TRACE.md`, có thể có `html_report_context.json`, `query_trace.json`, `wazuh_queries.http`.
- Query history: `triage_context.json.query_history` (live run; offline thường rỗng) và `queries_history` trong LangGraph state. Audit entry có `index_pattern`, `query` (DSL), `pages`, `returned_count`, `truncated`, `status` — **không có kết quả**.
- `web_api.py` đã có adapter Reports (`artifacts_sync`) và History (`sessions`), path safety qua `artifact_id`/`artifact_path`, redaction qua `public()`.
- `/#cases` hiện là placeholder trong `LiveWorkspace.tsx`; `liveAdapter.listCases/getCase/runQuery` trả rỗng.
- `llm.py` chỉ có single-turn `invoke`, không multi-turn/streaming.
- `check_case_first` là stub tìm `cached_results` nhưng audit không lưu kết quả → Case-First cho agent chưa hoạt động. MVP này **không** sửa cache agent; chỉ làm Case Store cho analyst.

## 3. Thiết kế

### 3.1 Case identity và discovery

- Một case = một thư mục trực tiếp trong `reports/`.
- `case_id` = `artifact_id(path)` hiện có (base64url của path tương đối). Không dùng path thô trên URL.
- Discovery: quét `reports/*/`, bỏ qua thư mục không có ít nhất một trong `triage_context.json`, `evidence_assessment.json`, `IR_REPORT_*.md`, `html_report_context.json`.
- Metadata derived (tính mỗi lần list, không ghi):
  - `title` = tên thư mục
  - `updated_at` = mtime lớn nhất trong các artifact chính
  - `finding_count`, `query_count`, `has_report`, `has_evidence`, `has_triage`, `has_html`
  - `session_id`/`run_id` chỉ điền nếu tìm thấy liên kết đáng tin (ví dụ `output_dir` trong checkpoint); nếu không, để null — **không đoán**.

**Quy tắc precedence (đã kiểm tra trên dữ liệu thật):**

| Field | Nguồn chuẩn | Fallback | Ghi chú |
|---|---|---|---|
| `ioc`, `victimIp`, `attackerIp` | `triage_context.ioc_investigated` + `inferred_entities` | `html_report_context` nếu khớp/nhất quán | `run_manual_latest` có html ctx `BENCHMARK_ALL` nhưng triage là investigation thật → triage thắng |
| `mode` | `html_report_context.mode` **chỉ khi** html `ioc` null hoặc bằng triage `ioc` | `"mixed"` | `run_manual_latest` (benchmark + investigation trong cùng folder) hiển thị `mixed`; thêm `reportMode` để xem giá trị gốc |
| `runStatus` | `html_report_context.status` | null | Trạng thái của lần chạy, tách khỏi `analystStatus` |
| `findingCount`, evidence cho Q&A | `evidence_assessment.json` standalone | assessment nhúng trong `triage_context` | `engine_cmp_core5`: standalone 1021 event/688 finding vs nhúng 94/118 → standalone là bản cuối |
| `queries` | `triage_context.query_history` | `query_trace.json.queries` | Không parse `wazuh_queries.http` (bản human-readable); dedupe theo hash DSL |
| `window` | range trong `query_history` nếu có | min/max timestamp của evidence assessment | **Không dùng `triage_context.timeline.first_seen`**: `run_manual_latest`/`phishing` có first_seen 2026-10-28 trong khi sự kiện thật 2026-11-13 |
| `final_report_path` | **basename** của path trong html ctx, chỉ đọc nếu file cùng tên tồn tại **trong folder case** | file `IR_REPORT_*.md` đầu tiên trong folder | Path có thể tương đối, container hoặc Windows absolute; absolute path bị quy về basename để không đọc ngoài `reports/` |

`CaseSummary` phơi cả `analystStatus` và `runStatus`; filter `?status=` chỉ áp cho `analystStatus`.

### 3.2 `case.json` sidecar (analyst-owned)

Chỉ ghi khi analyst đổi status/notes; không tự tạo cho mọi folder cũ.

```json
{
  "schema_version": 1,
  "case_id": "<artifact_id>",
  "title": "run_manual_latest",
  "analyst": {
    "status": "new | investigating | needs_review | closed",
    "notes": [{"at": "ISO-8601", "author": "analyst", "text": "..."}]
  },
  "updated_at": "ISO-8601"
}
```

`analyst.status` là analyst workflow status; `runStatus` của lần chạy chỉ đọc từ report context, không ghi vào sidecar.

- Ghi atomic (tmp file + replace) trong thư mục case.
- Nếu file hỏng/không đọc được: trả case ở trạng thái derived, kèm `case_json_error`; không làm hỏng list.
- Derived fields luôn tính lại; `case.json` chỉ chứa dữ liệu analyst sở hữu.

### 3.3 API mới (Starlette routes trong `web_api.py`)

| Method | Path | Body / query | Trả về |
|---|---|---|---|
| GET | `/web/cases?search=&status=` | — | `{items: CaseSummary[], total}` |
| GET | `/web/cases/{id}` | — | `CaseDetail` |
| PATCH | `/web/cases/{id}` | `{analystStatus?, note?}` | `CaseDetail` (sau khi ghi) |
| POST | `/web/cases/{id}/ask` | `{question}` (≤2000 ký tự) | `CaseAnswer` |
| POST | `/web/cases/{id}/query-plan` | `{question?, entity_type?, params?, time_range?}` | `{dsl, index_pattern, reason, warnings}` |

`CaseSummary`: `{id, title, mode, reportMode, ioc, victimIp, attackerIp, analystStatus, runStatus, updatedAt, window, findingCount, queryCount, hasReport, hasEvidence, hasHtml}`

`query-plan` chỉ dùng trích xuất deterministic (keyword + entity trong câu hỏi + slot do client gửi). Không gọi LLM planner và không gọi indexer. Nếu thiếu `time_range` hoặc không suy ra được anchor, trả `warnings` và **không tạo DSL**.

`CaseDetail`: summary + `analyst`, `coverage` (artifact nào có, số query, số event thô ước lượng), `queries[]` (rút gọn từ `query_history`: index_pattern, pages, returned_count, truncated, status, DSL), `report` (markdown nếu file tồn tại và ≤ giới hạn; nếu không, chỉ path/tên), `notes`.

`CaseAnswer`:
```json
{
  "mode": "llm | search",
  "answerable": true,
  "answer": "...",
  "citations": [{"ref": "alerts/1794557916", "kind": "finding|query|process|auth_chain|event", "label": "...", "timestamp": "..."}],
  "missing": ["SSH success after 09:25"],
  "suggestedQuery": null
}
```
`missing` luôn có khi `answerable=false`. `suggestedQuery` chỉ có khi đủ slot để tạo DSL.

Mọi response đi qua `public()`; lỗi trả `{error, reason}` với status 400/404/503 như các endpoint hiện có.

### 3.4 Q&A pipeline (read-only)

1. **Load case bundle** (size-capped): `triage_context.json`, `evidence_assessment.json` (bản standalone là chuẩn), `pivot_manifest.json`, `query_history` (fallback `query_trace.json.queries`); raw events chỉ khi cần và chỉ đọc tối đa 500 dòng. **Report markdown không nằm trong bundle Q&A**: đây là văn bản do LLM sinh trước đó, dùng làm nguồn sẽ tạo lập luận vòng tròn; report chỉ hiển thị ở tab Report.
2. **Retrieval deterministic**:
   - Trích hint từ câu hỏi: IP/hash/domain, host, user, technique, từ khóa kind (auth, process, file, network, query, report).
   - Chọn rows: findings (ưu tiên suspicious/critical + khớp entity), processes, connections, auth/auth_chains, timeline, query history.
   - Giới hạn: 40 findings, 20 process, 20 connection, 20 auth/timeline, 20 query; context ≤ ~60 KB.
   - Tạo `coverage` map để biết case có loại dữ liệu nào.
3. **Nếu không có LLM**: trả `mode=search`, `answer` là tóm tắt các row khớp (bullet), `citations` là refs của chúng, `missing` từ coverage. Không gọi mạng.
4. **Nếu có LLM**: gọi hàm mới `answer_case_question()` trong `llm.py` với prompt:
   - Chỉ dùng các row được cung cấp; không kiến thức ngoài; không suy đoán.
   - Trả JSON `{answerable, answer, citations[], missing[]}`; trả lời cùng ngôn ngữ câu hỏi.
   - Nếu không đủ dữ liệu: `answerable=false`, `answer` nêu rõ thiếu gì.
5. **Code validate citation**:
   - Tập ref hợp lệ = refs của các row đã chọn. Citation lạ bị loại; nếu sau khi loại không còn citation cho câu trả lời có khẳng định → hạ `answerable=false` và trả thông báo thiếu dữ liệu.
   - Không tin LLM ở bước này.
6. **Suggested query**:
   - `CaseAnswer.suggestedQuery` **luôn null** ở MVP; không gọi thêm LLM để sinh query trong lúc trả lời (tránh tăng latency và một prompt nữa phải kiểm soát).
   - Khi analyst bấm **Generate query**, frontend gọi `/query-plan` với `entity_type`, `params`, `time_range` (prefill từ case nếu có).
   - Server dùng `build_wazuh_query` (Schema-Constrained Slot-Filling) để có DSL + index pattern; thiếu slot → `warnings`, không DSL.
   - Tuyệt đối không gọi indexer.

### 3.4.1 Citation ref và hành vi click

- Ref nội bộ của row:
  - Finding/process/connection/auth: `index/id` nếu có đủ, ngược lại `id`.
  - Query row: `query:{ordinal}` (index trong danh sách logical queries).
  - Không có ref cho report (report không phải nguồn).
- `CaseAnswer.citations[]` gồm `{ref, kind, label, timestamp}`; validator chỉ chấp nhận ref thuộc tập row đã chọn. LLM trả ref lạ → bị loại; nếu câu trả lời còn khẳng định mà không còn citation → `answerable=false`.
- Click chip:
  - Ref dạng `index/id` hoặc `id`: mở tab evidence của case, gọi `GET /web/artifacts/{caseId}/events?search={id}` (route sẵn có) để hiển thị raw event khớp; nếu folder không có `live_case_evidence.json`, hiển thị metadata ref thay vì báo 404.
  - Ref `query:{n}`: mở tab Queries và highlight dòng tương ứng.
  - Không hứa chip luôn mở được raw event; UI ghi rõ khi chỉ có metadata.

### 3.5 Frontend (`LiveWorkspace.tsx`, `live.ts`)

- Thay placeholder Cases bằng:
  - **List**: search, filter theo `analystStatus`, hiển thị IOC/mode/window/finding/query count; badge riêng cho `runStatus`; click mở detail.
  - **Detail** (hash `#cases/{id}`):
    - Header: title, `analystStatus` badge, `runStatus` badge, mode/reportMode, IOC, window, updated.
    - Tabs/panels: Overview (summary + coverage + artifacts), Queries (bảng logical queries, DSL expand; empty state ghi rõ case không ghi query history), Chat (Q&A), Report (markdown/link sang Reports).
    - Analyst panel: status select (`new/investigating/needs_review/closed`) + note textarea + Save (PATCH); ghi rõ “lưu vào case.json”.
    - Chat: ô hỏi, câu trả lời, citation chips click được theo §3.4.1, danh sách missing với nút **Generate query**.
    - Generate query: mở form nhỏ gồm `entity_type`, `params`, `time_range` (prefill từ query history hoặc min/max evidence timestamp; **không** dùng `first_seen`); gọi `/query-plan`, hiển thị DSL preview + copy; nếu Query workspace hỗ trợ prefill thì điều hướng `#query` với query đã điền. Không tự chạy.
    - Thời gian: nếu không xác định được `time_range`, nút Generate query yêu cầu analyst nhập trước khi gọi.
- `live.ts`: thêm `listCases`, `getCase`, `updateCase`, `askCase`, `caseQueryPlan`; `liveAdapter` map sang `listCases/getCase/runQuery` để tái dùng type nếu hợp lý.
- Mọi panel bọc `PanelBoundary`; lỗi backend → empty state, không trắng trang.
- DEMO workspace không đổi.

### 3.6 Giới hạn và an toàn

- Localhost-only như hiện tại; không auth (ghi rõ trong README).
- `case_id` qua `artifact_path`; không nhận path thô.
- Note/question giới hạn độ dài; escape khi render; không render HTML từ LLM.
- Không đưa secret vào prompt: dùng dữ liệu đã qua `public()` ở response; log LLM chỉ giữ metadata.
- Citation chỉ từ dữ liệu case; câu trả lời gắn nhãn “từ case evidence”, không gắn nhãn “live”.
- Case.json không chứa raw evidence; chỉ metadata/notes.

### 3.7 Run isolation & case integrity (prerequisite)

**Vấn đề đã xác nhận trong code và dữ liệu thật:**
- Web hiện tạo `reports/web_<thread-uuid>` mỗi lần Start → an toàn cho lần đầu, nhưng **chạy lại cùng thread** sẽ ghi đè cùng folder.
- Studio/CLI: `output_dir` là optional; nếu bỏ trống, các node dùng `state.get("output_dir", "./reports")` và ghi **tên file cố định** (`triage_context.json`, `recon_result.json`, `log_collector_result.json`, `pivot_manifest.json`, debug trace…) vào `reports/` root. Chạy lần hai cùng IOC sẽ ghi đè lần một.
- Bằng chứng: `reports/` root hiện có `html_report_context.json` + benchmark files từ một lần chạy; `run_manual_latest/html_report_context.json` bị lẫn metadata `mode=benchmark`, `ioc=BENCHMARK_ALL` dù triage là investigation thật.

**Quy tắc (đã chốt):**
1. Tại `triage_node` (hoặc helper resolve dùng chung), nếu `output_dir` rỗng/None/`./reports`/`reports`:
   - Tạo `reports/<UTC YYYYMMDDTHHMMSSZ>_<safe_ioc_or_no-ioc>_<uuid8>`.
   - Ghi giá trị đã resolve vào state để mọi node downstream dùng cùng folder.
2. Nếu `output_dir` là path tùy chỉnh:
   - Tôn trọng path đó.
   - Nếu folder đã có `case.json` hoặc artifact của một run khác (fingerprint khác), **không ghi đè**: tạo sibling `<dir>_2`, `_3`… và trả cảnh báo trong report/state.
3. Web: đổi thành `reports/web_<thread>_<run_id>` để rerun cùng thread không đè.
4. `case.json` lưu thêm `run_id` (nếu biết) và `fingerprint` = SHA-256 của `evidence_assessment.json` + `triage_context.json`. Khi load:
   - Fingerprint khớp → case bình thường.
   - Fingerprint khác → `integrity: "changed"` + cảnh báo “evidence đã thay đổi sau khi note được tạo”; Q&A vẫn chạy trên dữ liệu hiện tại nhưng citation/notes được đánh dấu là có thể lệch thời điểm.
5. Không xóa/rename folder cũ tự động trong MVP; chỉ tránh ghi đè.

**Vì sao là prerequisite:** Case Store gắn notes/status vào folder; nếu folder bị run mới ghi đè, note trỏ sai evidence và Q&A trả lời trên dữ liệu khác với thời điểm analyst review.

## 4. Kiểm thử

- `tests/test_case_store.py`:
  - discovery bỏ qua thư mục không hợp lệ.
  - precedence: `run_manual_latest` (html `BENCHMARK_ALL` vs triage thật) → ioc/victim/attacker lấy từ triage, `mode=mixed`, `reportMode=benchmark`; `engine_cmp_core5` → findingCount lấy standalone 688, không lấy 118.
  - query history: `triage_context` thắng; fallback `query_trace.json`; folder không có cả hai → `queryCount=0` + empty-state.
  - `analystStatus` mặc định `new`; `runStatus` tách riêng; filter chỉ theo analystStatus.
  - case.json ghi/đọc atomic; file hỏng → derived + error; path traversal bị chặn.
- `tests/test_case_qa.py`:
  - retrieval lọc đúng entity/kind; coverage/missing khi thiếu artifact; report không có trong bundle.
  - citation lạ bị loại; không citation → answerable=false; ref `query:{n}` hợp lệ khi trỏ đúng query row.
  - LLM không có key → mode=search; FakeLLM trả JSON hợp lệ.
  - query-plan: đủ slot + time_range → DSL; thiếu time_range/slot → warnings, không DSL; không dùng `first_seen`.
  - không có lời gọi indexer trong mọi test.
- `tests/test_run_isolation.py`:
  - hai lần chạy với `output_dir` mặc định → hai folder khác nhau, không file nào bị ghi đè.
  - `output_dir` tùy chỉnh đã có `case.json`/artifact run khác → tạo `_2`, dữ liệu cũ nguyên vẹn.
  - web rerun cùng thread → `web_<thread>_<run>` khác nhau.
  - fingerprint đổi → case load báo `integrity=changed`.
- `tests/test_web_cases_api.py`: endpoints qua Starlette TestClient (200/404/400), `public()` redaction.
- Frontend: mapper/type tests (node), `npm run build`, manual smoke trên dữ liệu thật (`reports/run_manual_latest`, `reports/engine_cmp_core5`).

## 5. Tài liệu và vận hành

- Cập nhật `WEB_INTEGRATION.md`: capability `case-store` → true với operations `list/get/update/ask`; ghi rõ read-only + no auto query.
- Cập nhật `web/README.md` mục Cases và URL.
- Ghi chú trong `docs/PROGRESS.md` khi hoàn thành.

## 6. Rủi ro và cách giảm

| Rủi ro | Giảm |
|---|---|
| Folder report không đồng nhất | Derived metadata chấp nhận thiếu file; coverage hiển thị rõ; không đoán session/run |
| LLM bịa citation | Validate refs bằng code; hạ answerable nếu không còn citation |
| LLM trả lời ngoài phạm vi | Prompt chỉ dùng rows; missing rõ ràng; nhãn nguồn |
| Note/status ghi đè nhầm | Chỉ PATCH field analyst; atomic write; backup file cũ nếu parse lỗi |
| Tải lớn khi mở case | Cap file size, query/row limits, markdown cap |
| Lộ dữ liệu nhạy cảm | Localhost, `public()`, không log raw prompt/answer, không đưa key vào prompt |

## 7. Quyết định đã chốt sau builder check

1. **Precedence artifact** theo bảng §3.1: triage thắng cho identity, standalone assessment thắng cho evidence/findingCount, html chỉ dùng `runStatus`/`mode` khi nhất quán. Lý do: dữ liệu thật cho thấy html ctx có thể lẫn benchmark (`run_manual_latest`) và assessment nhúng bị cắt (`engine_cmp_core5`).
2. **Query history**: `triage_context.query_history` → fallback `query_trace.json.queries`; không parse `wazuh_queries.http`; folder không có query hiển thị empty-state trung thực. Query count = logical queries.
3. **Query plan**: deterministic, không LLM planner, không execute; `time_range` bắt buộc (prefill từ query history hoặc min/max evidence timestamp), không dùng `first_seen`.
4. **Status**: tách `analystStatus` (sidecar, mặc định `new`) và `runStatus` (derived); filter theo analystStatus.
5. **Citation ref**: `index/id` hoặc `id`; query dùng `query:{n}`; click mở raw event qua route events hiện có, fallback metadata; validator chỉ nhận ref từ row đã chọn.
6. **Report không phải nguồn Q&A**: report do LLM sinh, không đưa vào bundle/citation; chỉ hiển thị ở tab Report.

## 8. Việc để builder quyết

- Tên field JSON cuối cùng và versioning.
- Ngưỡng retrieval/context và heuristic trích entity từ câu hỏi.
- Có lưu chat transcript trong `case.json` hay chỉ sessionStorage (MVP đề xuất sessionStorage).
- Cách prefill Query workspace (state/hash) tùy cấu trúc component hiện có.
- Component split/styling trong `LiveWorkspace.tsx`.

## 9. Ước lượng

**Size M**: backend `case_store.py` + `case_qa.py` + routes, frontend Cases UI + adapter, tests; khoảng 6–8 file, 3–5 ngày làm việc. Không cần DB.

**Prerequisite riêng (S–M):** run isolation (§3.7) + fingerprint. Ước lượng thêm 0.5–1 ngày, chạm `nodes.py`/`web_api.py` và test; phải làm trước hoặc cùng task đầu của Case Store, vì nếu không case sẽ trỏ vào folder có thể bị ghi đè.
