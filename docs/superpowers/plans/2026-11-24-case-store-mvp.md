# Case Store MVP + Q&A read-only — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Thêm trang `/#cases` để analyst xem hồ sơ điều tra từ `reports/`, lưu status/notes, và hỏi đáp read-only trên artifact của case với citation kiểm chứng được.

**Architecture:** Mỗi lần chạy điều tra có một folder riêng trong `reports/` (prerequisite run isolation). `orchestrator/case_store.py` đọc folder, áp precedence artifact, quản lý `case.json`; `orchestrator/case_qa.py` retrieval deterministic + LLM tùy chọn, validate citation; `web_api.py` phơi API; React `CasesWorkspace` hiển thị list/detail/chat. Không DB, không tự chạy query SIEM.

**Tech Stack:** Python 3.9, Starlette, LangGraph state, pytest; React 19 + TypeScript + Vite; Node 22 container cho build/test frontend.

**Spec:** `docs/superpowers/specs/2026-11-24-case-store-mvp-design.md`

## Global Constraints

- **Không chạy git write**: user chưa cho phép `git add/commit/checkout/push`. Mỗi task kết thúc bằng test verification, không commit. Nếu sau này user cho phép, commit theo task.
- Không thêm dependency Python/JS mới; không DB, không service mới.
- Case endpoints **không được** gọi Wazuh indexer/manager và không tự chạy query. `POST /ask` chỉ đọc artifact.
- Mọi path đọc/ghi phải nằm trong `reports/`; dùng `case_id` base64, không nhận path thô.
- Python 3.9-compatible syntax; shell là PowerShell.
- Frontend build/test chạy trong Node 22 container vì host npm bị hạn chế.
- Test Python: `python -m pytest <file> -q`; full: `python -m pytest -m "not live" -q`.
- Không log raw prompt/answer/case evidence; response đi qua `public()` như các endpoint hiện có.

## Review Focus

1. Folder case chỉ có `triage_context.json`, thiếu assessment — list/get phải chạy, Q&A trả “insufficient” thay vì crash.
2. `case_id` sai/không tồn tại hoặc cố path traversal — trả 404/400, không đọc file ngoài `reports/`.
3. LLM trả JSON hỏng hoặc citation không tồn tại — fallback deterministic, không hiển thị citation bịa.
4. `case.json` hỏng hoặc ghi dở — `GET` vẫn trả case derived + cảnh báo, không 500.
5. Case offline không có query history — tab Queries empty-state; Generate query yêu cầu `time_range` thay vì đoán.

---

### Task 1: Run isolation (prerequisite §3.7)

**Files:**
- Create: `orchestrator/run_paths.py`
- Modify: `orchestrator/nodes.py` (đầu `triage_node`, khoảng dòng 101; dict return cuối hàm)
- Modify: `orchestrator/web_api.py:302`
- Test: `tests/test_run_isolation.py`

**Interfaces:**
- Produces: `resolve_output_dir(output_dir: Optional[str], ioc: Optional[str], run_id: Optional[str] = None, root: Path = Path("reports"), now: Optional[datetime] = None) -> str`
- `triage_node` state update phải chứa `"output_dir": out_dir` để mọi node downstream dùng cùng folder.

- [ ] **Step 1: Write failing tests**

`tests/test_run_isolation.py` — dùng `tmp_path`, `datetime(2026,11,24,15,30,tzinfo=timezone.utc)`:

```python
def test_default_output_dir_is_isolated(tmp_path):
    a = resolve_output_dir(None, "10.10.50.25", "run1", root=tmp_path, now=FIXED)
    b = resolve_output_dir(None, "10.10.50.25", "run2", root=tmp_path, now=FIXED)
    assert a != b and a.startswith(str(tmp_path / "20261124T153000Z_10.10.50.25_"))

def test_default_aliases_are_isolated(tmp_path):
    for alias in ("", ".", "./reports", "reports", "reports/"):
        assert resolve_output_dir(alias, "x", "r", root=tmp_path, now=FIXED) != alias

def test_explicit_output_dir_is_honored(tmp_path):
    assert resolve_output_dir(str(tmp_path/"custom"), "x", root=tmp_path) == str(tmp_path/"custom")

def test_explicit_dir_with_case_json_gets_suffix(tmp_path):
    custom = tmp_path/"custom"; custom.mkdir(); (custom/"case.json").write_text("{}")
    assert resolve_output_dir(str(custom), "x", root=tmp_path) == str(tmp_path/"custom_2")

def test_ioc_slug_is_sanitized(tmp_path):
    path = Path(resolve_output_dir(None, "host name/../../evil", "r", root=tmp_path, now=FIXED))
    assert path.parent == tmp_path and ".." not in path.name and "/" not in path.name
```

- [ ] **Step 2: Run tests, verify failure**

Run: `python -m pytest tests/test_run_isolation.py -q`
Expected: FAIL (`ModuleNotFoundError` hoặc `resolve_output_dir` chưa có).

- [ ] **Step 3: Implement `orchestrator/run_paths.py`**

Quy tắc:
- Alias mặc định: `None`, `""`, `"."`, `"./reports"`, `"reports"`, `"reports/"`.
- Default: `<root>/<YYYYMMDDTHHMMSSZ>_<slug>_<run8>`; `slug` = `ioc` đã thay ký tự ngoài `[A-Za-z0-9._-]` bằng `_`, cắt 40, rỗng → `no-ioc`; `run8` = 8 ký tự đầu của `run_id` đã sanitize hoặc `uuid4().hex[:8]`.
- Nếu path tồn tại và có `case.json` → thêm `_2`, `_3`… cho tới khi trống.
- `mkdir(parents=True, exist_ok=True)` và trả `str`.

- [ ] **Step 4: Wire vào `triage_node`**

Thay `out_dir = state.get("output_dir", "./reports")` bằng `out_dir = resolve_output_dir(state.get("output_dir"), state.get("ioc"))`; thêm `"output_dir": out_dir` vào dict mà `triage_node` trả về. Đổi `web_api.py:302` thành `f'reports/web_{identifier}_{uuid4().hex[:8]}'`.

- [ ] **Step 5: Run tests + full suite**

Run: `python -m pytest tests/test_run_isolation.py -q` → PASS
Run: `python -m pytest -m "not live" -q` → PASS (không regression).

---

### Task 2: Case store read model

**Files:**
- Create: `orchestrator/case_store.py`
- Test: `tests/test_case_store.py`

**Interfaces:**
- Produces:
  - `REPORTS = Path(__file__).resolve().parent.parent / "reports"`
  - `ANALYST_STATUSES = ("new", "investigating", "needs_review", "closed")`
  - `class CaseNotFound(LookupError)`
  - `case_id_for(path: Path, root: Path = REPORTS) -> str`
  - `case_path(case_id: str, root: Path = REPORTS) -> Path`
  - `list_cases(search: str = "", analyst_status: str = "", root: Path = REPORTS) -> list[dict]`
  - `get_case(case_id: str, root: Path = REPORTS) -> dict`
  - `fingerprint(directory: Path) -> str`
- `CaseSummary` keys: `id,title,mode,reportMode,ioc,victimIp,attackerIp,analystStatus,runStatus,updatedAt,window,findingCount,queryCount,hasReport,hasEvidence,hasHtml,integrity`.
- `CaseDetail` = summary + `analyst{status,notes}`, `coverage{hasTriage,hasAssessment,hasEvidence,hasReport,hasHtml,rawEvents,queries}`, `queries[]`, `report{name,markdown}`.
- Precedence §3.1: triage cho ioc/victim/attacker; standalone `evidence_assessment.json` cho findingCount; html chỉ `runStatus`/`reportMode`; `mode` = html mode nếu html ioc null hoặc bằng triage ioc, `"mixed"` nếu lệch, `"unknown"` nếu không có html. `analystStatus` mặc định `"new"` khi chưa có `case.json`.
- Queries: `triage_context.query_history`; nếu rỗng dùng `query_trace.json.queries`; dedupe theo hash `json.dumps(query, sort_keys=True)`.
- Window: range timestamp trong DSL query history nếu có; nếu không min/max `timestamp` của findings; không dùng `timeline.first_seen`.
- Report: `final_report_path` nếu file tồn tại; fallback file `IR_REPORT_*.md` đầu tiên; markdown chỉ đọc nếu ≤ 2 MB.

- [ ] **Step 1: Write failing tests**

Tạo fixture trong `tmp_path` cho 3 case:
1. `mixed_case`: `triage_context` ioc `10.10.40.10` + entities; `html_report_context` mode `benchmark`, ioc `BENCHMARK_ALL`; `evidence_assessment` 20 findings, bản nhúng trong triage 3 findings.
2. `core_case`: không html; triage ioc `10.10.50.25`; assessment 10 findings; `query_trace` 2 queries.
3. `empty_case`: chỉ `triage_context`, không query.

Assertions (test names):
- `test_list_uses_triage_identity_when_html_conflicts`: `mixed_case` ioc/victim/attacker từ triage; `mode=="mixed"`, `reportMode=="benchmark"`.
- `test_finding_count_prefers_standalone_assessment`: `mixed_case.findingCount==20`.
- `test_query_history_falls_back_to_query_trace`: `core_case.queryCount==2`; `empty_case.queryCount==0`.
- `test_window_uses_findings_not_first_seen`: window từ timestamps findings.
- `test_partial_case_is_still_listed`: `empty_case` (chỉ triage) xuất hiện trong `list_cases`; `analystStatus=="new"`, `mode=="unknown"`, `reportMode is None`.
- `test_case_id_rejects_path_traversal`: `case_path("../x")` raises `CaseNotFound`/`ValueError`.
- `test_report_path_fallback_uses_folder_report`: report name là `IR_REPORT_x.md`.

- [ ] **Step 2: Run tests, verify failure**

Run: `python -m pytest tests/test_case_store.py -q` → FAIL.

- [ ] **Step 3: Implement `orchestrator/case_store.py`**

`case_id_for` = base64url của `path.relative_to(root)` bỏ `=`; `case_path` decode + `resolve()` + kiểm tra `is_relative_to(root)` và `is_dir()`. Discovery bỏ folder không có `triage_context.json`/`evidence_assessment.json`/`IR_REPORT_*.md`/`html_report_context.json`. `updatedAt` = mtime lớn nhất của các artifact chính. `integrity`: `ok` nếu `case.json.fingerprint` khớp `fingerprint(directory)`, `changed` nếu khác, `unknown` nếu chưa có fingerprint.
`fingerprint` = SHA-256 của bytes `evidence_assessment.json` + `triage_context.json` (file thiếu = b""), đúng như spec §3.7.

- [ ] **Step 4: Run tests**

Run: `python -m pytest tests/test_case_store.py -q` → PASS.

---

### Task 3: Case store write + integrity

**Files:**
- Modify: `orchestrator/case_store.py`
- Test: `tests/test_case_store.py`

**Interfaces:**
- Produces: `update_case(case_id: str, analyst_status: Optional[str] = None, note: Optional[str] = None, root: Path = REPORTS) -> dict`
- `case.json`: `{schema_version:1, case_id, title, analyst:{status,notes:[{at,author,text}]}, updated_at, fingerprint}`.
- Atomic write: temp file cùng folder + `os.replace`.
- Status sai → `ValueError`; note rỗng/`>4000` ký tự → `ValueError`.

- [ ] **Step 1: Write failing tests**

- `test_update_case_persists_status_and_note_atomically`: update → đọc lại `case.json`; status/notes đúng; không còn file `.tmp`.
- `test_invalid_status_is_rejected`: `update_case(..., "done")` raises `ValueError`.
- `test_fingerprint_change_marks_integrity_changed`: update lần đầu (ghi fingerprint), sửa `evidence_assessment.json`, `get_case` → `integrity=="changed"`.
- `test_corrupt_case_json_does_not_break_get`: ghi `case.json` = `"{"`; `get_case` trả 200-equivalent dict, `analystStatus=="new"`, `case_json_error` có mặt.

- [ ] **Step 2: Run tests, verify failure** — `python -m pytest tests/test_case_store.py -q` → FAIL.

- [ ] **Step 3: Implement `update_case`**

Ghi note mới vào cuối `notes` với `at=utc now`, `author="analyst"`; giữ note cũ; cập nhật `updated_at` + `fingerprint` hiện tại; trả `get_case(case_id)`.

- [ ] **Step 4: Run tests** → PASS.

---

### Task 4: Case Q&A retrieval + citation validation

**Files:**
- Create: `orchestrator/case_qa.py`
- Test: `tests/test_case_qa.py`

**Interfaces:**
- Produces:
  - `build_bundle(directory: Path) -> dict`
  - `retrieve(bundle: dict, question: str) -> dict` → `{rows, refs, coverage, hints}`
  - `answer_question(directory: Path, question: str, llm_call: Optional[Callable[[str], Optional[str]]] = None) -> dict`
  - `CaseAnswer` keys: `mode, answerable, answer, citations[], missing[], suggestedQuery` (`suggestedQuery` luôn `None`).
- Row keys: `{kind, label, timestamp, ref, data}`; `kind ∈ finding|process|connection|auth|auth_chain|query|scan|gap`.
- Ref: `index/id` nếu đủ, ngược lại `id`; query row `query:{ordinal}`. Report không tạo row.
- Retrieval caps: 40 findings, 20 process/connection/auth/timeline, 20 query; context ≤60 KB.
- Nếu `llm_call` None: thử `get_deepseek_llm(temperature=0)`; không có → `mode="search"`.
- LLM prompt yêu cầu JSON `{answerable, answer, citations:[ref...], missing:[...]}`; chỉ dùng rows; không kiến thức ngoài; trả lời cùng ngôn ngữ câu hỏi.
- Validate: citation lạ bị loại; nếu `answerable=true` mà không còn citation → `answerable=false`, answer nêu thiếu dữ liệu.
- Không import/khởi tạo `WazuhLiveClient`.

- [ ] **Step 1: Write failing tests** (fake bundle hoặc folder tối giản)

- `test_retrieval_filters_by_entity_and_kind`: câu hỏi chứa `10.10.50.25` + `ssh` chỉ trả auth/auth_chain/network rows khớp.
- `test_report_text_is_not_a_citation_source`: bundle có report markdown nhưng rows/refs không chứa report.
- `test_hallucinated_citation_is_dropped`: fake LLM trả citation `alerts/does-not-exist` → không có trong kết quả; nếu không còn ref → answerable false.
- `test_no_citation_downgrades_to_missing`: LLM trả answerable true + citations [] → answerable false, `missing` không rỗng.
- `test_llm_absent_returns_deterministic_search`: monkeypatch `get_deepseek_llm` → None; `mode=="search"`, `citations` là refs thật.
- `test_malformed_llm_json_falls_back`: fake trả `"not json"` → `mode=="search"` và không raise.
- `test_no_wazuh_client_is_created`: monkeypatch `orchestrator.wazuh_api_client.WazuhLiveClient` raise; gọi `answer_question` → không raise.

- [ ] **Step 2: Run tests, verify failure** → FAIL.

- [ ] **Step 3: Implement retrieval + answer pipeline**

Thứ tự: `build_bundle` → `retrieve` → nếu không LLM, format deterministic (`\n- [{ref}] {label} ({timestamp})`) → nếu LLM, build prompt từ rows JSON → parse JSON (bỏ code fence) → `validate_citations` → trả. `missings` lấy từ coverage/rows rỗng + LLM.

- [ ] **Step 4: Run tests** → PASS.

---

### Task 5: Query plan (no execution)

**Files:**
- Modify: `orchestrator/case_qa.py`
- Test: `tests/test_case_qa.py`

**Interfaces:**
- Produces: `query_plan(directory: Path, entity_type: Optional[str] = None, params: Optional[dict] = None, time_range: Optional[dict] = None, question: str = "") -> dict` → `{dsl, index_pattern, reason, warnings}`.
- `time_range = {"start": ISO, "end": ISO}`; thiếu/sai → `dsl=None`, warning.
- `entity_type ∈ process|network|auth|file`; nếu thiếu, map keyword trong câu hỏi; vẫn thiếu → warning.
- Dùng `build_wazuh_query(entity_type, params, time_anchor=start, window_minutes_before=0, window_minutes_after=ceil((end-start)/60))`.
- Không LLM, không indexer.

- [ ] **Step 1: Write failing tests**

- `test_query_plan_requires_time_range`: không có range → `dsl is None` + warning `time_range`.
- `test_query_plan_builds_dsl_for_auth`: range hợp lệ + `entity_type="auth"` + params `{"src_ip": "10.10.50.25"}` → DSL có `range` timestamp và index pattern.
- `test_query_plan_infers_entity_from_question`: câu hỏi “SSH login” không truyền entity → `auth`.
- `test_query_plan_reports_missing_slots`: câu hỏi mơ hồ → `dsl is None`, warnings liệt kê slot thiếu.

- [ ] **Step 2: Run tests, verify failure** → FAIL.

- [ ] **Step 3: Implement** → `python -m pytest tests/test_case_qa.py -q` → PASS.

---

### Task 6: Web API endpoints

**Files:**
- Modify: `orchestrator/web_api.py`
- Test: `tests/test_web_cases_api.py`

**Interfaces:**
- Routes: `GET /web/cases`, `GET /web/cases/{identifier}`, `PATCH /web/cases/{identifier}`, `POST /web/cases/{identifier}/ask`, `POST /web/cases/{identifier}/query-plan`.
- Handlers dùng `case_store.case_path` → directory; `case_store.CaseNotFound` → 404; `ValueError` → 400; lỗi khác → 503 `{error, reason}`.
- PATCH body `{analystStatus?, note?}`; ask `{question}` ≤2000; query-plan `{question?, entity_type?, params?, time_range?}`.
- `capabilities` case-store: `ready=True`, operations `['list','get','update','ask']`, source `reports/*/case.json + artifacts`.

- [ ] **Step 1: Write failing tests** — `TestClient(app)`; monkeypatch `case_store.REPORTS` → `tmp_path`, tạo 1 case tối thiểu; monkeypatch `case_qa.answer_question`/`query_plan` nếu cần.

- `test_list_and_get_cases`: 200, items có case; get đúng id.
- `test_unknown_case_returns_404`.
- `test_patch_rejects_invalid_status`: 400.
- `test_ask_returns_case_answer_shape`: 200, keys `mode,answerable,answer,citations,missing,suggestedQuery`.
- `test_query_plan_returns_dsl`.

- [ ] **Step 2: Run tests, verify failure** → FAIL.

- [ ] **Step 3: Implement handlers + routes; wrap response bằng `public()`**.

- [ ] **Step 4: Run tests** → PASS; chạy `python -m pytest -m "not live" -q`.

---

### Task 7: Frontend data layer

**Files:**
- Create: `web/src/data/cases.ts` (types + pure mappers; không import `live.ts`)
- Modify: `web/src/data/live.ts` (API funcs dùng `request`)
- Test: `web/tests/cases.test.mjs`

**Interfaces:**
- `cases.ts`: `CaseSummary`, `CaseDetail`, `CaseAnswer`, `CaseQueryPlan`; `mapCaseSummary(raw)`, `mapCaseDetail(raw)`, `mapCaseAnswer(raw)`, `citationLabel(c)`, `defaultTimeRange(window)`; normalize null/missing thành `[]`/`null`. `defaultTimeRange` trả `{start,end}` từ `window` hoặc `null`; không dùng `first_seen`.
- `live.ts`: `listCases(signal?)`, `getCase(id, signal?)`, `updateCase(id, body)`, `askCase(id, question)`, `caseQueryPlan(id, body)`; paths `web/cases...`.
- Test dùng `typescript.transpileModule` như `web/tests/live.test.mjs`; không import `live.ts`.

- [ ] **Step 1: Write failing node tests** — map summary giữ `analystStatus`/`runStatus`; answer thiếu `citations` → `[]`; citation label ưu tiên `label`, fallback `ref`; `defaultTimeRange` trả range từ window và `null` khi window null.
- [ ] **Step 2: Run** `docker run --rm -v "${PWD}/web:/app" -w /app node:22-alpine sh -c "npm ci && npm test"` → FAIL.
- [ ] **Step 3: Implement `cases.ts` + `live.ts` additions.**
- [ ] **Step 4: Run tests** → PASS.

---

### Task 8: Cases UI

**Files:**
- Create: `web/src/live/CasesWorkspace.tsx`
- Modify: `web/src/live/LiveWorkspace.tsx` (render khi `page === "cases"`, truyền `caseId`; bỏ placeholder)
- Modify: `web/src/styles.css`
- Test: build + manual checklist (không có test component tự động trong repo).

**Interfaces:**
- Props: `{ caseId?: string; onOpenCase(id: string): void; onOpenQueryPlan?(plan: CaseQueryPlan): void }`.
- Dùng `listCases/getCase/updateCase/askCase/caseQueryPlan` từ `live.ts`.
- List: search + filter `analystStatus`; badge `runStatus`; empty/error state.
- Detail: Overview, Queries (DSL expand, empty-state), Chat, Report; analyst status + note + Save; citation chip mở panel metadata + fetch `/web/artifacts/{caseId}/events?search={id}` khi ref có id; query ref mở tab Queries.
- Generate query: form `entity_type`, `params`, `time_range` prefill bằng `defaultTimeRange(detail.window)`; nếu null, bắt analyst nhập; gọi `caseQueryPlan`; hiện DSL + copy; không chạy.

- [ ] **Step 1: Implement UI skeleton + data wiring.**
- [ ] **Step 2: Build** — `docker run --rm -v "${PWD}/web:/app" -w /app node:22-alpine sh -c "npm ci && npm run build"` → PASS.
- [ ] **Step 3: Manual smoke** — mở `http://localhost:8080/#cases`; xác nhận list có `engine_cmp_core5`/`run_manual_latest`; mở detail; lưu note; hỏi “Có bằng chứng SSH thành công không?”; citation chip hiển thị; Generate query thiếu time → warning, có time → DSL. Ghi kết quả vào PR/notes.

---

### Task 9: Docs, capabilities, end-to-end verification

**Files:**
- Modify: `WEB_INTEGRATION.md`, `web/README.md`, `docs/PROGRESS.md`, `docs/BUGFIX_CHECKLIST.md`

- [ ] **Step 1: Cập nhật capability table** — case-store `Connected`, operations, read-only, no auto query; ghi URL Cases và giới hạn (offline không có query, LLM optional).
- [ ] **Step 2: Ghi PROGRESS** — task/commit summary, test counts thật.
- [ ] **Step 3: Full verification**

Run: `python -m pytest -m "not live" -q` → PASS
Run: `docker run --rm -v "${PWD}/web:/app" -w /app node:22-alpine sh -c "npm ci && npm test && npm run build"` → PASS
Run: `python scripts/detection_parity.py --events data/engine_compare/ossec-alerts-13.json --packs core` → exit 0 (không hồi quy engine).

- [ ] **Step 4: Run isolation smoke** — chạy CLI **không** truyền `output_dir` với một case offline nhỏ; xác nhận folder mới dạng `reports/<timestamp>_<ioc>_<id>` và lần chạy thứ hai không đè folder thứ nhất.

---

## Self-Review Notes

- Spec coverage: §3.1 Task 2; §3.2 Task 3; §3.3 Task 6; §3.4 Task 4; §3.4.1 Task 4; §3.5 Task 8; §3.6 Task 6/7; §3.7 Task 1; §4 tests trong Task 1–7/9; §5 Task 9.
- Type consistency: `CaseSummary`/`CaseDetail`/`CaseAnswer`/`QueryPlan` names dùng thống nhất ở Task 2/4/6/7.
- Không task nào tự chạy git; commit để user quyết sau.
