# BUGFIX CHECKLIST — SOC Agent (Handover 2026-11-22)

> **Mục tiêu:** Theo dõi và sửa **toàn bộ** lỗi, giới hạn, sai lệch cấu hình và nợ kỹ thuật được ghi nhận trong gói bàn giao `SOC_AGENT_FIX_HANDOVER_20261122`.
>
> **Nguồn gốc (đã có trong repo):**
> - `docs/live-investigation-testing/07_BUGS_LIMITATIONS_AND_ROOT_CAUSES.md`
> - `docs/live-investigation-testing/08_FINAL_TEST_SUMMARY.md`
> - `docs/system-audit/06_AUDIT_FINDINGS_AND_GAPS.md`
> - Bộ `docs/live-investigation-testing/test-records/TC-*.json` (31 ca) và `screenshots/` (9 ảnh)
>
> **Cập nhật 2026-11-24 (pull web-only):** repo nhận thêm `web/`, `orchestrator/web_api.py`, `web_query.py`, `web_query_agent.py`, `tests/test_web_api.py`, `tests/test_web_pagination.py`, `WEB_INTEGRATION.md` và đưa `docs/system-audit/` + `docs/live-investigation-testing/` vào repo. **Backend lõi không đổi** (`nodes.py`, `evidence.py`, `wazuh_api_client.py`, `state.py`, `graph.py`, `llm.py`) → 13 BUG vẫn nguyên. Checklist bổ sung `BASE-05`, `DEPS-01` và cập nhật `LIM-08/09/10`, `DEAD-01/03`, `SEC-03`, `OPS-06`.
>
> **Trạng thái:** File này là checklist theo dõi. Đánh dấu `- [x]` **chỉ khi** code đã sửa, có test hồi quy, test pass và tài liệu đã cập nhật.
>
> **Baseline 2026-11-24 (sau suppression engine):** `python -m pytest -m "not live" -q` → **270 passed, 2 skipped, 2 deselected** (274 test collect). Đã xong 13 BUG, toàn bộ LIM/M, OPS-07, DEAD, SEC, BASE-05, DEPS-01, NEW-01..07, Detection Pack A, loader/engine sau feature flag (default OFF), và lượt chạy thật legacy vs core khớp 688/688 finding kể cả detail + thứ tự. Còn OPS-01..06 và BASE-01..04. Frontend theo `web/LIVE_TEST_RESULTS.md`: 21 test pass trong Node 22 container.

---

## 0. Quy ước & Definition of Done

### 0.1. Quy ước ID

| Tiền tố | Nhóm | Số lượng |
|---|---|---:|
| `BUG-xx` | 13 lỗi kỹ thuật đã xác nhận | 13 |
| `M-xx` | Sai lệch cấu hình / tài liệu (`MISMATCH`) | 11 |
| `LIM-xx` | Giới hạn thiết kế / tính năng chưa hỗ trợ | 10 |
| `OPS-xx` | Lỗ hổng vận hành, visibility, hạ tầng | 7 |
| `DEAD-xx` | Dead code / thành phần chưa tích hợp | 5 |
| `SEC-xx` | Vấn đề bảo mật | 3 |
| `DEPS-xx` | Phụ thuộc build/test còn thiếu | 1 |
| **Tổng hạng mục sửa** | | **50** |

> `BASE-xx` (5 task setup) và các checkpoint `CP-xx` được theo dõi riêng, không tính vào 50 hạng mục sửa.

### 0.2. Definition of Done cho mỗi hạng mục

Một hạng mục chỉ được đánh `[x]` khi thỏa **tất cả**:

- [ ] Code đã sửa đúng root cause (không chỉ vá triệu chứng).
- [ ] Có test hồi quy mới hoặc test cũ được mở rộng, tái hiện đúng lỗi trước khi sửa.
- [ ] `python -m pytest -m "not live" -q` pass toàn bộ.
- [ ] `python -m pytest tests/test_doc_drift.py -v` pass.
- [ ] `docs/PROGRESS.md` đã cập nhật dòng tương ứng (theo `.agents/rules/doc_sync.md`).
- [ ] Không đưa secret/credential thật vào code, test, log hay tài liệu.
- [ ] Nếu có thay đổi hành vi live: ghi lại test-record trước/sau hoặc mô tả bằng chứng trong PR.

### 0.3. Lệnh kiểm thử chuẩn

```powershell
# Baseline nhanh (không cần Wazuh/LLM)
python -m pytest -m "not live" -q

# Riêng bài kiểm tra tài liệu
python -m pytest tests/test_doc_drift.py -v

# Live (chỉ khi Wazuh Docker + .env/Doppler sẵn sàng)
python -m pytest -m live -v
```

### 0.4. Bảng tổng hợp tiến độ (cập nhật số khi làm)

| Nhóm | Tổng | Đã xong | Còn lại |
|---|---:|---:|---:|
| Phase 0 — Setup (`BASE-xx`) | 5 | 1 | 4 |
| P0 — Critical bugs | 2 | 2 | 0 |
| P1 — High bugs | 6 | 6 | 0 |
| P2 — Medium/Low bugs | 5 | 5 | 0 |
| Sai lệch cấu hình `M-xx` | 11 | 11 | 0 |
| Giới hạn `LIM-xx` | 10 | 10 | 0 |
| Vận hành `OPS-xx` | 7 | 1 | 6 |
| Dead code `DEAD-xx` | 5 | 5 | 0 |
| Bảo mật `SEC-xx` | 3 | 3 | 0 |
| Phụ thuộc `DEPS-xx` | 1 | 1 | 0 |
| **TỔNG** | **55** | **45** | **10** |

> `DEAD-03` đã được xử lý bởi pull web (`probe_sources` dùng JWT `/agents`) — sẽ tick `[x]` trong master checklist, nhưng vẫn giữ trong bảng để lưu vết.

### 0.5. Master checklist — tick tại đây

> Chi tiết root cause, cách sửa, acceptance criteria và lệnh verify nằm ở các section tương ứng bên dưới.

**Phase 0 — Setup (5)**
- [ ] `BASE-01` — Chốt baseline `pytest -m "not live"`
- [ ] `BASE-02` — Chốt phạm vi thay đổi (git chỉ khi được cho phép)
- [ ] `BASE-03` — Dựng fixtures offline từ `test-records/`
- [ ] `BASE-04` — Tạo `FakeIndexer` / `FakeLLM` cho test
- [x] `BASE-05` — Loại bản giải nén ZIP khỏi pytest collection

**P0 — Critical (2)**
- [x] `BUG-01` — Bỏ hẳn `fast_path` (A2): mọi ca đi full IR
- [x] `BUG-02` — Debugger singleton rò rỉ trace xuyên ca

**P1 — High (6)**
- [x] `BUG-03` — `UtcTime` ghi đè timestamp, mất 17/20 bằng chứng
- [x] `BUG-04` — Nhiễu `soc-replay/` chiếm 100% kết quả
- [x] `BUG-05` — Timestamp sai format fallback `now()`; mất `start/end_time`
- [x] `BUG-06` — Gán nhầm Sensor `10.10.40.12` thành victim/attacker
- [x] `BUG-07` — `OSError(36)` khi IOC dài; API trả 200 null
- [x] `BUG-08` — Thiếu validation input; `"   "` khớp alert rác

**P2 — Medium/Low (5)**
- [x] `BUG-09` — 47 trường `Required`; Studio mặc định sai graph
- [x] `BUG-10` — `time_window_minutes` bị bỏ qua rồi ghi đè
- [x] `BUG-11` — LLM bịa hypothesis khi 0 kết quả
- [x] `BUG-12` — Cắt `[:15]`/`[:48]` làm mất bằng chứng
- [x] `BUG-13` — Chạy lặp skill; `threat_level` trôi CRITICAL↔HIGH

**Sai lệch cấu hình / tài liệu (11)**
- [x] `M-01` — Port Manager API `:55000` vs `15150`
- [x] `M-02` — Đường dẫn custom rules sai
- [x] `M-03` — Bind-mount drift `soc-agent-server`
- [x] `M-04` — Bind-mount drift decoder Dovecot
- [x] `M-05` — Tên network `wazuh-docker_default` vs `docker_default`
- [x] `M-06` — `main.py` thiếu `--mode wazuh_offline`
- [x] `M-07` — Guide kiến trúc v3 lệch code
- [x] `M-08` — `OPENAI_API_KEY` fallback gửi sang DeepSeek
- [x] `M-09` — Credential mặc định trong repo
- [x] `M-10` — Ground truth cũ lệch topology
- [x] `M-11` — `timestamp` vs `soc_time`

**Giới hạn thiết kế (10)**
- [x] `LIM-01` — Hỗ trợ `IP:Port`
- [x] `LIM-02` — Hỗ trợ truy vấn `rule.id`
- [x] `LIM-03` — Hỗ trợ truy vấn OpenSearch `_id`
- [x] `LIM-04` — Hỗ trợ `start_time`/`end_time`/`source_ip`/`dest_ip`/`port`
- [x] `LIM-05` — Chính sách với câu ngôn ngữ tự nhiên
- [x] `LIM-06` — Tương quan xuyên máy S3 (portproxy pivot)
- [x] `LIM-07` — Hỗ trợ trường `soc_time`
- [x] `LIM-08` — Studio Trace / direct thread URL (web đã có Agent Execution)
- [x] `LIM-09` — Thread metadata & persistence (web đã có metadata; còn volume)
- [x] `LIM-10` — Tải/mở báo cáo HTML (web đã có artifact viewer/Markdown export)

**Vận hành & visibility (7)**
- [ ] `OPS-01` — Bật lại 4 VM agent
- [ ] `OPS-02` — Sửa nftables/Suricata Sensor
- [ ] `OPS-03` — Bật Sysmon EID 11
- [ ] `OPS-04` — OpenSearch ISM retention
- [ ] `OPS-05` — Dữ liệu offline cho `botsv1_offline`/`benchmark`
- [ ] `OPS-06` — Ổn định `soc-agent-server`
- [x] `OPS-07` — Timeout cho subprocess skill

**Dead code (5)**
- [x] `DEAD-01` — `check_case_first`/`calculate_time_window` chưa dùng trong production
- [x] `DEAD-02` — Router `route_investigation_mode` chết
- [x] `DEAD-03` — JWT Wazuh Manager không dùng → **đã xử lý bởi pull web** (`probe_sources` gọi `/agents`)
- [x] `DEAD-04` — `soc-cli`/`soc-listener` profile không chạy
- [x] `DEAD-05` — `telemetry_normalizer` chưa tích hợp

**Bảo mật (3)**
- [x] `SEC-01` — Credential mặc định trong repo
- [x] `SEC-02` — OpenAI key fallback sai endpoint
- [x] `SEC-03` — API `:2024` + `/web/*` không authentication; CORS `*`

**Phụ thuộc (1)**
- [x] `DEPS-01` — Thiếu `starlette` (và khai báo `httpx`) trong `requirements.txt`

---

## 1. Bảng tra cứu nhanh 13 BUG

| ID | Mức độ | Tóm tắt | Ca tái hiện | File gốc | Trạng thái |
|---|---|---|---|---|---|
| BUG-01 | CRITICAL | **A2:** bỏ hẳn `fast_path`; `INFORMATIONAL_ONLY` → full IR; không còn `closed_noise` | TC-TS-07, TC-BND-02 | `orchestrator/graph.py`, `nodes.py`, `state.py` | [x] |
| BUG-02 | CRITICAL | Debugger singleton rò rỉ trace xuyên ca | TC-TS-05, TC-TS-06 | `orchestrator/analyst_debugger.py` | [x] |
| BUG-03 | HIGH | `normalize_event` ghi đè timestamp bằng `UtcTime` | TC-TS-06, TC-NET-01 | `orchestrator/evidence.py`, `wazuh_api_client.py` | [x] |
| BUG-04 | HIGH | Nhiễu `soc-replay/` chiếm 100% kết quả | TC-NL-03, TC-TS-09, TC-LIVE-S2 | `orchestrator/wazuh_api_client.py` | [x] |
| BUG-05 | HIGH | Timestamp sai định dạng fallback `now()`; mất `start/end_time` | TC-TS-09 | `orchestrator/state.py`, `wazuh_api_client.py` | [x] |
| BUG-06 | HIGH | Gán nhầm Sensor `10.10.40.12` thành victim/attacker | TC-NL-03, TC-LIVE-S2, TC-TS-05 | `orchestrator/evidence.py` | [x] |
| BUG-07 | HIGH | `OSError(36)` khi IOC dài; API trả 200 null | TC-BND-06 | `orchestrator/nodes.py` | [x] |
| BUG-08 | HIGH | Thiếu validation input; `"   "` khớp alert rác | TC-BND-01..04, TC-BND-06 | `orchestrator/nodes.py`, `state.py` | [x] |
| BUG-09 | MEDIUM | 47 trường `Required`; Studio mặc định sai graph | TC-UI-02 | `orchestrator/state.py`, `langgraph.json` | [x] |
| BUG-10 | MEDIUM | `time_window_minutes` bị bỏ qua rồi ghi đè | TC-TS-01..04, TC-LIVE-S1 | `wazuh_api_client.py`, `nodes.py` | [x] |
| BUG-11 | MEDIUM | LLM bịa hypothesis khi 0 kết quả | TC-NL-01, TC-NET-03 | `orchestrator/nodes.py`, `llm.py` | [x] |
| BUG-12 | MEDIUM | Cắt slice 15 process / 48 findings làm mất bằng chứng | TC-LIVE-S1, TC-NET-01 | `orchestrator/llm.py`, `nodes.py` | [x] |
| BUG-13 | LOW/MED | Chạy lặp skill; `threat_level` trôi CRITICAL↔HIGH | TC-TS-01, TC-REP-01/02 | `orchestrator/nodes.py`, `llm.py` | [x] |

---

## 2. Phase 0 — Baseline & guardrails (làm trước khi sửa)

- [ ] **BASE-01 — Chốt baseline test**
  - Chạy `python -m pytest -m "not live" -q`, ghi lại số pass/fail/skip.
  - Lưu output vào PR/issue để so sánh sau mỗi fix.
  - **Acceptance:** baseline được ghi lại, không có test fail sẵn.

- [ ] **BASE-02 — Chốt phạm vi thay đổi (git chỉ khi được cho phép)**
  - **Tuyệt đối không chạy lệnh git** (kể cả `status`, `add`, `commit`, `checkout`) khi chưa được người dùng cho phép rõ ràng.
  - Khi được phép: mỗi BUG = một commit/PR nhỏ kèm test hồi quy; tên nhánh/commit map 1-1 với ID trong checklist.
  - **Acceptance:** không có thao tác git nào ngoài phạm vi được cho phép; thay đổi được liệt kê rõ trong báo cáo.

- [ ] **BASE-03 — Dựng test fixtures từ test-records**
  - Copy các JSON cần thiết từ `docs/live-investigation-testing/test-records/` vào `tests/fixtures/` (đã lọc dữ liệu nhạy cảm, không chứa secret).
  - Ưu tiên: `TC-TS-06`, `TC-TS-07`, `TC-LIVE-S2`, `TC-BND-02`, `TC-BND-06`, `TC-NET-01`, `TC-LIVE-S1`.
  - **Acceptance:** test mới chạy offline, không cần Wazuh/LLM.

- [ ] **BASE-04 — Tạo helper test cho Wazuh/LLM mock**
  - Có `FakeIndexer` trả dữ liệu theo fixture; có `FakeLLM` trả JSON cố định.
  - **Acceptance:** không test nào gọi mạng thật ngoài marker `live`.

- [x] **BASE-05 — Loại bản giải nén ZIP khỏi pytest collection**
  - **Hiện trạng:** `data/archive/_handover_extract_20261122/soc-agent/tests/` đang bị pytest quét khi chạy từ repo root, gây **26 collection errors** và làm sai baseline.
  - **Fix:** chọn một trong hai:
    1. Xóa thư mục giải nén sau khi đã đọc xong (khuyến nghị; `data/` đã gitignored nhưng pytest vẫn quét), hoặc
    2. Thêm `norecursedirs = data/archive .git __pycache__ .pytest_cache` vào `pytest.ini`.
  - **Kết quả:** đã chọn cách 1 — xóa `data/archive/_handover_extract_20261122` (364 file, 16.7 MB); file ZIP gốc vẫn còn.
  - **Acceptance:** `python -m pytest --collect-only -q` không còn test nào từ `data/archive/...`; không cần `--ignore=data/archive` khi chạy.
  - **Verify:** `python -m pytest --collect-only -q` → **161 test** (147 core + 14 web), sạch.

---

## 3. Phase 1 — P0 CRITICAL (an toàn triage & cô lập ca)

### BUG-01 — Bỏ hẳn `fast_path` (A2): mọi ca đi full IR

- **Trạng thái:** ✅ **DONE** — `tests/test_no_fast_path.py` + cập nhật `test_tiered_thresholding`, `test_report_modes`, `test_adaptive_graph`.
- **Quyết định:** **A2 — xóa node `fast_path` và mọi nhánh đóng sớm.** Mọi ca (kể cả `INFORMATIONAL_ONLY`) đi `triage → recon → host/network → correlation → reporting`. Chỉ còn `close_benign` (đóng false-positive dựa trên bằng chứng + guardrail) là early-exit hợp lệ.
- **Mức độ:** CRITICAL · **Size:** M · **Phụ thuộc:** BUG-03, BUG-04, BUG-06 (assessment phải đáng tin trước khi bỏ fast-path)
- **Ca tái hiện:** `TC-TS-07` (S1 thật 2026-10-30 bị đóng trong 2.62s), `TC-BND-02` (`ioc="   "`).
- **Root cause:** `orchestrator/nodes.py` đặt `INFORMATIONAL_ONLY` chỉ dựa trên `rule.level`; `orchestrator/graph.py:route_after_triage` đẩy trạng thái này sang `fast_path`; `fast_path_node` đóng ca và in cứng "T1595 — firewall blocked", bỏ qua Sysmon EID 3 trong `wazuh-archives-*` (không có `rule.level`).
- **Fix đề xuất (A2):**
  1. `orchestrator/graph.py`:
     - xóa import `fast_path_node`, `builder.add_node("fast_path", ...)`, `builder.add_edge("fast_path", END)` và nhánh `"fast_path"` trong conditional edges;
     - `route_after_triage`: `status == "INFORMATIONAL_ONLY"` → `"recon"` (không còn `"fast_path"`);
     - giữ nguyên `close_benign` và các nhánh còn lại.
  2. `orchestrator/nodes.py`:
     - xóa `fast_path_node`;
     - khối `INFORMATIONAL_ONLY` trong `triage_node`: bỏ hypothesis cứng `T1595`, bỏ `llm_provider="fast_path_heuristic"`, bỏ gán `investigation_tier="fast_path"`; để tier/target_domains được tính theo entity như các ca khác; hypothesis trung tính "dưới ngưỡng mở ca, cần kiểm chứng bằng chứng";
     - giữ `status="INFORMATIONAL_ONLY"` làm metadata/ưu tiên, **không** dùng để kết thúc.
  3. `orchestrator/state.py`: bỏ `"fast_path"` khỏi `InvestigationTier` (chỉ giữ để đọc checkpoint cũ nếu cần; không tạo mới).
  4. `orchestrator/html_report.py`: giữ nhánh render `closed_noise` để đọc báo cáo cũ; không tạo mới.
  5. `README.md`: xóa dòng `fast_path_summary.html` khỏi bảng Outputs; ghi rõ mọi ca đi full IR.
  6. Cập nhật test: `tests/test_tiered_thresholding.py` (kỳ vọng `recon`), `tests/test_report_modes.py` (bỏ param fast_path), `tests/test_adaptive_graph.py` (bỏ case tier fast_path); thêm `tests/test_no_fast_path.py`.
- **Acceptance:**
  - Không còn code path nào trả `closed_noise` cho run mới.
  - `status="INFORMATIONAL_ONLY"` → `route_after_triage` trả `"recon"`; graph chạy đủ `recon → host/network → correlation → reporting`.
  - S1 2026-10-30 fixture trả `REQUIRES_REVIEW` hoặc `INCONCLUSIVE`, **không** `closed_noise`.
  - `README.md` không còn `fast_path_summary.html`; docs không còn mô tả fast-path như nhánh hiện hành.
  - `python -m pytest -m "not live"` pass; `tests/test_doc_drift.py` pass.
- **Verify:**
  - `python -m pytest tests/test_no_fast_path.py tests/test_tiered_thresholding.py tests/test_report_modes.py tests/test_adaptive_graph.py -v`
  - `python -m pytest -m "not live" -q`
- **Files dự kiến:** `orchestrator/graph.py`, `orchestrator/nodes.py`, `orchestrator/state.py`, `orchestrator/html_report.py`, `README.md`, `tests/test_tiered_thresholding.py`, `tests/test_report_modes.py`, `tests/test_adaptive_graph.py`, `tests/test_no_fast_path.py` (mới).
- **Ghi chú chi phí:** mọi ca chạy OSINT + host/network + LLM báo cáo (~17–35s, 2–3 LLM calls theo test-records). Mini-SOAR hiện chỉ mở ca `rule.level >= 10`, nên chi phí tăng chủ yếu ở điều tra thủ công. True noise sẽ thành `INCONCLUSIVE`, không tự đóng.

### BUG-02 — `AnalystDebugger` singleton rò rỉ trace xuyên ca

- **Trạng thái:** ✅ **DONE** — `tests/test_debugger_isolation.py` (3 test) + graph scope/reset.
- **Mức độ:** CRITICAL · **Size:** M · **Phụ thuộc:** BASE-04
- **Ca tái hiện:** `TC-TS-05` trace 1.148 dòng chứa ca trước; `TC-TS-06` 1.288 dòng.
- **Root cause:** `orchestrator/analyst_debugger.py` dùng Singleton `_instance` + list toàn cục; đường chạy API (`langgraph dev`) không gọi `.reset()`.
- **Fix đề xuất:**
  1. Bỏ trạng thái toàn cục; dùng `contextvars.ContextVar` giữ `AnalystDebugger` theo run, hoặc truyền instance qua `CaseState`/`RunnableConfig`.
  2. Thêm `get_debugger()` / `new_debugger(run_id)`; mọi node lấy debugger từ context thay vì import singleton.
  3. Đảm bảo mỗi run có thư mục `output_dir` riêng và trace chỉ ghi trong phạm vi run đó.
  4. Giữ API tương thích cho CLI (`main.py`) và `scripts/wazuh_alert_listener.py`.
- **Acceptance:**
  - Chạy 2 run tuần tự với 2 `output_dir` khác nhau: file trace của run 2 **không** chứa query/prompt của run 1.
  - Chạy 2 run song song (thread) không lẫn sự kiện.
  - `ANALYST_EXECUTION_TRACE.md` của mỗi ca chỉ có sự kiện của ca đó.
  - Test mới: `tests/test_debugger_isolation.py`.
- **Verify:** `python -m pytest tests/test_debugger_isolation.py -v`.
- **Files dự kiến:** `orchestrator/analyst_debugger.py`, `orchestrator/nodes.py`, `orchestrator/code_tracer.py`, `main.py`, `scripts/wazuh_alert_listener.py`, `tests/test_debugger_isolation.py`.

---

## 4. Phase 2 — P1 HIGH

### BUG-03 — `normalize_event` ghi đè timestamp bằng `UtcTime`

- **Trạng thái:** ✅ **DONE** — `tests/test_clock_skew.py` (2 test); `assess_evidence` dùng `event_time`.
- **Mức độ:** HIGH · **Size:** M · **Phụ thuộc:** BASE-03
- **Ca tái hiện:** `TC-TS-06` (mất 17/20 bằng chứng), `TC-NET-01` (đảo timeline 14 ngày).
- **Root cause:** `orchestrator/evidence.py` đặt `source["timestamp"] = UtcTime`; `orchestrator/wazuh_api_client.py` hậu lọc `max_allowed_delta` lại dùng chính `timestamp` đã bị ghi đè.
- **Fix đề xuất:**
  1. Tách 3 trường rõ ràng: `timestamp` (thời gian ingest/`@timestamp` — dùng để lọc và sắp xếp), `event_time` (thời gian nguồn, ví dụ `UtcTime` — chỉ metadata), `clock_skew_seconds`.
  2. `normalize_event` **không** ghi đè `timestamp`; lưu `UtcTime` vào `event_time`.
  3. `wazuh_api_client` hậu lọc theo `_ingest_timestamp`/`timestamp`.
  4. Timeline/report sắp xếp theo ingest time; hiển thị cảnh báo clock skew nếu lệch > ngưỡng.
- **Acceptance:**
  - Fixture S2 có 20 ứng viên, `UtcTime` lệch 14 ngày → giữ đủ 20, `findings > 0`.
  - Bảng timeline `TC-NET-01` sắp đúng thứ tự 2026-11-13, không còn 2026-10-30 chen trước.
  - `clock_skew` được báo trong assessment/report.
  - Test mới: `tests/test_clock_skew.py`.
- **Verify:** `python -m pytest tests/test_clock_skew.py -v`.
- **Files dự kiến:** `orchestrator/evidence.py`, `orchestrator/wazuh_api_client.py`, `orchestrator/nodes.py`, `tests/test_clock_skew.py`.

### BUG-04 — Nhiễu `soc-replay/` chiếm 100% kết quả

- **Trạng thái:** ✅ **DONE** — `tests/test_replay_filter.py` (3 test); `include_replay`/`WAZUH_INCLUDE_REPLAY`.
- **Mức độ:** HIGH · **Size:** S · **Phụ thuộc:** BUG-05 (xử lý thiếu timestamp)
- **Ca tái hiện:** `TC-NL-03` (89/89), `TC-TS-09` (129/129), `TC-LIVE-S2` (150/150).
- **Root cause:** `WazuhLiveClient` không loại trừ `location: soc-replay/*`; khi thiếu `target_timestamp`, wave mới nhất (2026-11-19) luôn được chọn.
- **Fix đề xuất:**
  1. Thêm `exclude_replay: bool = True` vào config/client.
  2. Thêm `must_not` vào mọi DSL query: `{"prefix": {"location": "soc-replay/"}}` (và các biến thể `soc-replay`).
  3. Ghi rõ trong `wazuh_search`/audit rằng replay đã bị loại.
  4. Cho phép override `include_replay=True` cho mục đích test/evaluation.
- **Acceptance:**
  - Query mặc định không trả bản ghi `soc-replay/*`.
  - Khi thiếu `target_timestamp`, không trôi sang 2026-11-19.
  - Option `include_replay` hoạt động và được test.
  - Test mới: `tests/test_replay_filter.py`.
- **Verify:** `python -m pytest tests/test_replay_filter.py -v`.
- **Files dự kiến:** `orchestrator/wazuh_api_client.py`, `config.json`, `orchestrator/nodes.py`, `tests/test_replay_filter.py`.

### BUG-05 — Timestamp sai định dạng fallback `now()`; mất `start_time`/`end_time`

- **Trạng thái:** ✅ **DONE** — `tests/test_input_validation.py`; `start_time`/`end_time` được dùng cho live/offline.
- **Mức độ:** HIGH · **Size:** M · **Phụ thuộc:** BUG-08 (input schema)
- **Ca tái hiện:** `TC-TS-09` (`"13/11/2026 15:57"` → quét 168h, trộn wave).
- **Root cause:** `CaseState` không có `start_time`/`end_time`; parse lỗi trả `None` nhưng vẫn chạy `lookback_list=[1,168,336]` từ `now()`.
- **Fix đề xuất:**
  1. Thêm validator `target_timestamp` chấp nhận danh sách format ISO rõ ràng; format khác → HTTP 422 (khi qua API) hoặc lỗi rõ ràng (khi CLI).
  2. Thêm `start_time`/`end_time` vào input schema; nếu có thì dùng trực tiếp, không suy diễn từ `now()`.
  3. Nếu không có timestamp hợp lệ: ghi cảnh báo + trả `INCONCLUSIVE` có lý do, **không** âm thầm quét 14 ngày.
  4. Không để `triage_node` ghi đè timestamp người dùng.
- **Acceptance:**
  - `"13/11/2026 15:57"` bị từ chối với thông báo rõ.
  - `start_time`/`end_time` được tôn trọng và xuất hiện trong `wazuh_search`.
  - Không có nhánh nào tự dùng `datetime.now()` khi người dùng đã cung cấp mốc thời gian.
  - Test mới: `tests/test_input_timestamp_validation.py`.
- **Verify:** `python -m pytest tests/test_input_timestamp_validation.py -v`.
- **Files dự kiến:** `orchestrator/state.py` (hoặc `schemas.py`), `orchestrator/wazuh_api_client.py`, `orchestrator/nodes.py`, `main.py`.

### BUG-06 — Gán nhầm Ubuntu Sensor `10.10.40.12` thành victim/attacker

- **Trạng thái:** ✅ **DONE** — `tests/test_infer_entities_roles.py`; agent `soc/sensor`/002/003 bị loại khỏi role.
- **Mức độ:** HIGH · **Size:** S · **Phụ thuộc:** BASE-03
- **Ca tái hiện:** `TC-NL-03`, `TC-LIVE-S2`, `TC-TS-05`.
- **Root cause:** `infer_entities()` coi `agent.ip` của bất kỳ agent nào là endpoint chủ sở hữu; không loại trừ Sensor IDS (`agent.name == "soc"` / agent `003`).
- **Fix đề xuất:**
  1. Thêm cấu hình `infrastructure_agents` / `sensor_agent_names` (mặc định `["soc", "SENSOR"]`, id `["002", "003"]`).
  2. `infer_entities` loại các agent này khỏi ứng viên victim/attacker.
  3. Ưu tiên endpoint có bằng chứng tiến trình/auth thực sự; nếu chỉ có sensor → `victim_ip = "Unknown"` và cảnh báo.
  4. Ghi lý do gán vai trò vào `verification_chain`.
- **Acceptance:**
  - Scenario S2: victim đúng `10.10.20.11`/`10.10.40.11`, không phải `10.10.40.12`.
  - `TC-TS-05` không trả `attacker_ip = 10.10.40.12`.
  - Có cảnh báo khi không xác định được endpoint.
  - Test mới: `tests/test_infer_entities_roles.py`.
- **Verify:** `python -m pytest tests/test_infer_entities_roles.py -v`.
- **Files dự kiến:** `orchestrator/evidence.py`, `config.json`, `tests/test_infer_entities_roles.py`.

### BUG-07 — `OSError(36)` khi IOC dài; API trả 200 null

- **Trạng thái:** ✅ **DONE** — `tests/test_report_filename.py`; `safe_report_basename()` (≤64 ký tự + hash).
- **Mức độ:** HIGH · **Size:** S · **Phụ thuộc:** BUG-08 (giới hạn độ dài input)
- **Ca tái hiện:** `TC-BND-06` (ioc 1.000 ký tự).
- **Root cause:** `orchestrator/nodes.py` sanitize ký tự nhưng không giới hạn độ dài trước khi tạo `IR_REPORT_<ioc>.md`.
- **Fix đề xuất:**
  1. Tạo helper `safe_report_basename(ioc, max_len=64)`:
     - sanitize `[^\w.-]` → `_`;
     - cắt ≤ 64 ký tự;
     - thêm hash ngắn (8 ký tự) nếu bị cắt để tránh trùng.
  2. Áp dụng cho mọi nơi tạo tên file báo cáo (Markdown + HTML + trace).
  3. Bọc `open(...)` trong try/except, trả lỗi có cấu trúc thay vì HTTP 200 null.
- **Acceptance:**
  - `ioc="A"*1000` tạo file tên ngắn, `status="COMPLETED"` (hoặc lỗi rõ ràng), không `OSError`.
  - Tên file không vượt 255 byte.
  - Test mới: `tests/test_report_filename.py`.
- **Verify:** `python -m pytest tests/test_report_filename.py -v`.
- **Files dự kiến:** `orchestrator/nodes.py`, `orchestrator/html_report.py`, `tests/test_report_filename.py`.

### BUG-08 — Thiếu validation input; `"   "` khớp alert rác

- **Trạng thái:** ✅ **DONE** — `tests/test_input_validation.py`; `CaseInputState` Pydantic + graph `input_schema` + CLI/Web guard.
- **Mức độ:** HIGH · **Size:** M · **Phụ thuộc:** BUG-09 (tách InputState)
- **Ca tái hiện:** `TC-BND-01..04`, `TC-BND-06`.
- **Root cause:** `CaseState` là `TypedDict` thuần, không Pydantic validator; `clean_ioc` coi `"   "` là truthy; mode lạ rơi vào nhánh offline.
- **Fix đề xuất:**
  1. Tạo `orchestrator/schemas.py` với `CaseInputState(BaseModel)`:
     - `ioc: str | None` — strip, từ chối rỗng/whitespace, max 255 ký tự;
     - `mode: Literal["benchmark","botsv1_offline","wazuh_offline","wazuh_live"]`;
     - `target_timestamp` validator (xem BUG-05);
     - `time_window_minutes: int` (1..1440);
     - `trigger_min_level`/`correlation_min_level`: int 0..16.
  2. Dùng `CaseInputState` làm input schema cho graph/API; trả 422 khi sai.
  3. `clean_ioc` trả lỗi rõ ràng thay vì `""`/`unknown_ioc` khi input rỗng.
  4. CLI trả exit code != 0 khi input không hợp lệ.
- **Acceptance:**
  - `""`, `"   "`, `null`, `12345`, `time_window_minutes="abc"`, mode lạ → 422/exit lỗi.
  - JSON sai cú pháp vẫn 422 (giữ hành vi `TC-BND-05`).
  - Test mới: `tests/test_input_validation.py` phủ toàn bộ ma trận BND.
- **Verify:** `python -m pytest tests/test_input_validation.py -v`.
- **Files dự kiến:** `orchestrator/schemas.py` (mới), `orchestrator/state.py`, `orchestrator/nodes.py`, `main.py`, `tests/test_input_validation.py`.

### BUG-09 — 47 trường `Required`; Studio mặc định sai graph

- **Trạng thái:** ✅ **DONE** — `CaseState(total=False)`, input schema không còn required; guide ghi rõ chọn `investigation_orchestrator`. Studio default là lựa chọn client-side, đã tài liệu hóa.
- **Mức độ:** MEDIUM · **Size:** S · **Phụ thuộc:** BUG-08
- **Ca tái hiện:** `TC-UI-02`.
- **Root cause:** `state.py` thiếu `total=False`/`InputState`; `langgraph.json` khai báo 2 graph không tách config mặc định.
- **Fix đề xuất:**
  1. `CaseState(TypedDict, total=False)` để các field nội bộ không bắt buộc.
  2. Dùng `CaseInputState` (BUG-08) làm input schema cho `investigation_orchestrator`.
  3. Kiểm tra cách LangGraph Studio chọn graph mặc định; ưu tiên `investigation_orchestrator` (có thể đổi thứ tự/khai báo hoặc ghi hướng dẫn rõ).
  4. Cập nhật README/docs hướng dẫn chọn graph.
- **Acceptance:**
  - Studio/OpenAPI schema chỉ yêu cầu các trường input thật (ioc/timestamp/mode/window/output_dir...).
  - Form không còn 46 badge `Required`.
  - Tài liệu chỉ rõ graph mặc định và cách chuyển.
- **Verify:** `python -m pytest tests/test_studio_routing.py -v`; kiểm tra schema qua API nếu chạy local.
- **Files dự kiến:** `orchestrator/state.py`, `orchestrator/schemas.py`, `langgraph.json`, `docs/guides/02_studio_interactive_ui.md`.

### BUG-10 — `time_window_minutes` bị bỏ qua rồi ghi đè

- **Trạng thái:** ✅ **DONE** — `tests/test_time_window_semantics.py`; cửa sổ người dùng là lookback đầu tiên, state giữ nguyên + `recommended_window_minutes`.
- **Mức độ:** MEDIUM · **Size:** S · **Phụ thuộc:** BUG-05
- **Ca tái hiện:** `TC-TS-01..04`, `TC-LIVE-S1`.
- **Root cause:** `search_alerts_by_ioc` hardcode `lookback_list=[1,6,24]` giờ; `nodes.py` ghi đè state bằng `timeline.recommended_window_minutes`.
- **Fix đề xuất:**
  1. Truyền `time_window_minutes` vào `search_alerts_by_ioc` và dùng làm cửa sổ đầu tiên (`±window`), sau đó mới mở rộng có kiểm soát.
  2. Không ghi đè `state["time_window_minutes"]`; lưu gợi ý vào `recommended_window_minutes` riêng.
  3. Ghi rõ cửa sổ thực tế vào `wazuh_search`.
- **Acceptance:**
  - Gửi `15` → query đầu tiên `±15m`; state trả về vẫn `15`.
  - `recommended_window_minutes` tách biệt.
  - Test mới: `tests/test_time_window_semantics.py`.
- **Verify:** `python -m pytest tests/test_time_window_semantics.py -v`.
- **Files dự kiến:** `orchestrator/wazuh_api_client.py`, `orchestrator/nodes.py`, `tests/test_time_window_semantics.py`.

### BUG-11 — LLM bịa hypothesis khi 0 kết quả

- **Trạng thái:** ✅ **DONE** — `tests/test_hypothesis_gate.py`; 0 match → `no_evidence_gate`, không gọi LLM, không gán MITRE cụ thể.
- **Mức độ:** MEDIUM · **Size:** S · **Phụ thuộc:** BUG-08
- **Ca tái hiện:** `TC-NL-01` (`HIGH/T1218.005` dù 0 log), `TC-NET-03`.
- **Root cause:** `nodes.py` vẫn gọi `generate_initial_hypothesis_with_llm()` khi `matched_records_count == 0` và truyền nguyên chuỗi IOC.
- **Fix đề xuất:**
  1. Nếu `matched_records_count == 0`: không gọi LLM; dùng hypothesis rule-based "không đủ dữ liệu" (`threat_level="UNKNOWN"/"LOW"`, không gán MITRE).
  2. Nếu `ioc` không phải IOC hợp lệ (câu văn) → từ chối ở BUG-08 trước khi tới node.
  3. Ghi lý do bỏ qua LLM vào `llm_triage_trace.json`.
- **Acceptance:**
  - 0 match + câu văn "phishing HTA" → không có `HIGH/T1218.005`.
  - Có match → LLM vẫn được gọi.
  - Test mới: `tests/test_hypothesis_gate.py`.
- **Verify:** `python -m pytest tests/test_hypothesis_gate.py -v`.
- **Files dự kiến:** `orchestrator/nodes.py`, `orchestrator/llm.py`, `tests/test_hypothesis_gate.py`.

---

## 5. Phase 3 — P2 MEDIUM / LOW

### BUG-12 — Cắt xén bằng chứng trước khi lên Markdown/LLM

- **Trạng thái:** ✅ **DONE** — `tests/test_evidence_prioritization.py`; `prioritize_findings`/`prioritize_processes` giữ port/hành vi nguy hiểm.
- **Mức độ:** MEDIUM · **Size:** M · **Phụ thuộc:** BUG-03
- **Ca tái hiện:** `TC-LIVE-S1` (443 findings, mất `:9999`, `netsh portproxy`), `TC-NET-01`.
- **Root cause:** `llm.py` cắt `[:15]` process / `[:48]` findings; `nodes.py` cắt 200 dòng bảng theo thứ tự xuất hiện.
- **Fix đề xuất:**
  1. Viết hàm chọn bằng chứng ưu tiên:
     - sort theo `rule.level`/`status` (critical → suspicious → info);
     - đảm bảo đa dạng `kind` (process/network/auth/file/registry);
     - luôn giữ các network destination đặc biệt (`:4444`, `:9999`, `:1080`, `:11601`, `:2222`) và lệnh pivot (`netsh portproxy`);
     - tóm tắt phần còn lại bằng count + evidence_ref.
  2. Áp dụng cho cả prompt LLM và bảng Markdown/HTML.
  3. Ghi rõ "đã tóm tắt N/M findings; xem `evidence_assessment.json` để đầy đủ".
- **Acceptance:**
  - Với `TC-LIVE-S1`, `:9999`, `:4444`, `netsh portproxy`, `:2222` xuất hiện trong prompt (mock capture) và bảng Markdown.
  - Không tăng vô hạn token: tổng prompt vẫn trong giới hạn cấu hình.
  - Test mới: `tests/test_evidence_prioritization.py`.
- **Verify:** `python -m pytest tests/test_evidence_prioritization.py -v`.
- **Files dự kiến:** `orchestrator/llm.py`, `orchestrator/nodes.py`, `orchestrator/evidence.py`, `tests/test_evidence_prioritization.py`.

### BUG-13 — Chạy lặp skill; `threat_level` trôi CRITICAL↔HIGH

- **Trạng thái:** ✅ **DONE** — `tests/test_no_duplicate_skill_runs.py`; host/network reuse; hypothesis `temperature=0.0`. Live 3-run repeat vẫn nên chạy ở CP-3.
- **Mức độ:** LOW/MEDIUM · **Size:** S · **Phụ thuộc:** BUG-02
- **Ca tái hiện:** `TC-TS-01`, `TC-REP-01`, `TC-REP-02`.
- **Root cause:** `step_executor_node` chạy host/network rồi router lại đẩy sang `recon -> host/network`; `llm.py` dùng `temperature=0.2` cho phân loại.
- **Fix đề xuất:**
  1. Kiểm tra `host_evidence`/`network_evidence` đã có (và không `"SKIPPED"`) trước khi chạy lại; dùng cache trong state.
  2. `temperature=0.0` cho Touchpoint 1 (hypothesis) và mapping `threat_level` nếu cần tất định.
  3. Ghi log `REUSED_EVIDENCE` thay vì chạy lại skill.
- **Acceptance:**
  - `ANALYST_EXECUTION_TRACE.md` chỉ có 1 lần chạy `log-collector` và `network-analyzer` mỗi ca.
  - 3 lần chạy cùng input → cùng `threat_level`.
  - Test mới: `tests/test_no_duplicate_skill_runs.py`, mở rộng test repeatability.
- **Verify:** `python -m pytest tests/test_no_duplicate_skill_runs.py -v`.
- **Files dự kiến:** `orchestrator/nodes.py`, `orchestrator/llm.py`, `tests/test_no_duplicate_skill_runs.py`.

---

## 6. Phase 4 — Giới hạn thiết kế (`LIM-xx`)

### LIM-01 — Hỗ trợ `IP:Port`

- **Trạng thái:** ✅ **DONE** — `orchestrator/ioc_parser.py`; port clause trong `search_alerts_by_ioc`.
- **Hiện trạng:** `ioc="10.10.50.25:4444"` → 0 match.
- **Fix:** parser tách `ip` + `port`; query thêm `data.dstport`/`data.dest_port`; lưu `ioc_type="ip:port"`.
- **Acceptance:** `TC-NET-03` tìm được sự kiện `10.10.50.25:4444`; test mới `tests/test_ioc_parsing.py`.
- **Files:** `orchestrator/nodes.py` (`clean_ioc`), `orchestrator/wazuh_api_client.py`.

### LIM-02 — Hỗ trợ truy vấn theo `rule.id`

- **Trạng thái:** ✅ **DONE** — `search_alerts_by_rule_id()`, field `rule_id`, CLI `--rule-id`.
- **Hiện trạng:** `ioc="100100"` → 0 match.
- **Fix:** thêm `rule_id` vào input schema; DSL `term: {"rule.id": ...}`.
- **Acceptance:** `TC-NET-04` tìm được alert rule 100100; test `tests/test_ioc_parsing.py`.

### LIM-03 — Hỗ trợ truy vấn theo OpenSearch `_id`

- **Trạng thái:** ✅ **DONE** — `search_by_document_id()`, field `document_id`/`document_index`, CLI `--document-id`.
- **Hiện trạng:** `ioc="Q_M91KEBeQJcZ7Z3k9Fd"` → 0 match.
- **Fix:** thêm `document_id` vào input schema; DSL `ids: {"values": [...]}` hoặc `term: {"_id": ...}`.
- **Acceptance:** `TC-NL-04` trả đúng document; test `tests/test_ioc_parsing.py`.

### LIM-04 — Hỗ trợ `start_time`/`end_time`/`source_ip`/`dest_ip`/`port`

- **Trạng thái:** ✅ **DONE** — `search_alerts_by_entities()`, fields + CLI flags; offline filter.
- **Hiện trạng:** các key ngoài `CaseState` bị strip.
- **Fix:** thêm vào `CaseInputState` (BUG-08) và DSL builder; validate kiểu.
- **Acceptance:** `TC-NET-05` lọc đúng; test `tests/test_input_validation.py`.

### LIM-05 — Chính sách với câu ngôn ngữ tự nhiên

- **Trạng thái:** ✅ **DONE** — `extract_ioc_from_text()`; câu có IOC được trích xuất, câu không có IOC bị từ chối.
- **Hiện trạng:** câu tiếng Việt/Anh bị dùng nguyên chuỗi làm IOC.
- **Fix:** thử trích structured IOC (IP/hash/domain/IP:Port) từ text; nếu không đủ rõ → 422 kèm hướng dẫn; không gửi câu văn vào OpenSearch/LLM.
- **Acceptance:** `TC-NL-01/02` trả lỗi rõ hoặc trích đúng IP; không có LLM hallucination; test `tests/test_ioc_parsing.py`.

### LIM-06 — Tương quan xuyên máy cho S3 (portproxy pivot)

- **Trạng thái:** ✅ **DONE** — `extract_portproxy_links()`, `search_portproxy_events()`; link vào correlation/manifest/report.
- **Hiện trạng:** không nối `10.10.20.1` (NAT gateway) trên `app` với `netsh portproxy 2222->22` trên `windows01`.
- **Fix:** thêm rule tương quan:
  - tìm `netsh interface portproxy` trong archives toàn cụm trong cửa sổ thời gian;
  - match `listenport` với port đích và `connectaddress` với victim;
  - thêm evidence link vào `correlation_results`/`pivot_manifest`.
- **Acceptance:** `TC-LIVE-S3-T5` báo cáo có liên kết `windows01 -> portproxy -> app:22`; test `tests/test_cross_host_pivot.py`.

### LIM-07 — Hỗ trợ trường `soc_time`

- **Trạng thái:** ✅ **DONE** — `time_field` (`timestamp`/`soc_time`) áp dụng cho range/sort/parse; `WAZUH_TIME_FIELD`.
- **Hiện trạng:** client chỉ lọc `timestamp`.
- **Fix:** thêm lựa chọn `time_field` (`timestamp` | `soc_time`); tự phát hiện nếu index/alias `logs-*`; ghi vào config.
- **Acceptance:** query với alias `logs-*` dùng `soc_time` trả đúng; test `tests/test_time_field_selection.py`.

### LIM-08 — Studio Trace / direct thread URL

- **Trạng thái:** ✅ **DONE** — guide chỉ rõ Web Agent Execution là đường chính; giữ workaround `Open thread via ID` cho Studio.
- **Hiện trạng:** tab `Trace` và URL thread trực tiếp trên LangSmith Cloud vẫn bị chặn login (`403`).
- **Đã giảm nhẹ bởi pull web:** Web local có **Agent Execution** (8 checkpoint thật, task/status) và deep link `#investigation/{session|artifact}/{id}/execution`; không phụ thuộc Cloud.
- **Fix còn lại:** tài liệu hóa Web là cách xem trace chính thức; giữ workaround `Open thread via ID` cho Studio; không yêu cầu login Cloud cho vận hành lab.
- **Acceptance:** guide chỉ rõ 2 đường xem trace (Web ưu tiên, Studio workaround); không có link/claim yêu cầu Cloud bắt buộc; test tài liệu pass.

### LIM-09 — Thread metadata & persistence

- **Trạng thái:** ✅ **DONE** — bind mount `./.langgraph_api:/app/.langgraph_api`; Web đã hiển thị IOC/status/mode. Chưa phải Case Store production.
- **Đã cải thiện bởi pull web:** `/web/sessions` trả `ioc`, `mode`, `resultStatus`, `createdAt/updatedAt`; `/web/sessions/start` ghi metadata `origin`, `graph_id`, `ioc`; UI hiển thị được session/run/checkpoint.
- **Còn lại:** thread/checkpoint vẫn nằm trong RAM/writable layer (`.langgraph_api`), mất khi recreate container; chưa có named volume/Postgres checkpointer.
- **Fix:** thêm named volume cho `/app/.langgraph_api` hoặc Postgres checkpointer; ghi thêm `case_id` nếu có Case Store sau này.
- **Acceptance:** restart/recreate container vẫn còn thread; metadata web vẫn hiển thị đúng; compose cập nhật.

### LIM-10 — Tải/mở báo cáo HTML

- **Trạng thái:** ✅ **DONE** — `GET /web/artifacts/{id}/html` (safe_file, chỉ trong thư mục artifact).
- **Đã cải thiện bởi pull web:** artifact viewer đọc `html_report_context.json` và hiển thị report/evidence; `GET /web/artifacts/{id}/export?original=1` tải Markdown gốc; JSONL export toàn bộ raw.
- **Còn lại:** chưa có endpoint tải trực tiếp file `IR_REPORT_<IOC>.html` gốc (chỉ Markdown + Web-rendered view).
- **Fix:** thêm route tải `.html` (qua `safe_file` trong `reports/`) nếu cần lưu trữ/offline; hoặc tài liệu hóa Web viewer là đủ.
- **Acceptance:** mở/tải được báo cáo từ trình duyệt host bằng một đường dẫn ổn định; test endpoint/security path traversal.

---

## 7. Phase 5 — Sai lệch cấu hình / tài liệu (`M-xx`)

> **Trạng thái:** ✅ tất cả M-01..11 đã xong (2026-11-24). M-01..05 nằm trong `docs/guides/04_wazuh_live_cluster.md` + README; M-07 trong `docs/architecture/agent-workflow.md` + `SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md`; M-08 = SEC-02; M-09 = SEC-01; M-10 trong `docs/evaluation/lab_scenarios_truth.md`; M-11 = LIM-07.
>
> Mỗi mục: sửa **một trong hai** — cấu hình cho khớp tài liệu, hoặc tài liệu cho khớp thực tế.

### M-01 — Port Wazuh Manager API
- **Hiện trạng:** tài liệu ghi `:55000`; Docker host publish `15150->55000`.
- **Fix:** cập nhật README/guide dùng `15150` từ host; ghi rõ trong Docker network vẫn `55000`.
- **Verify:** `docker ps` khớp tài liệu.

### M-02 — Đường dẫn custom rules
- **Hiện trạng:** tài liệu trỏ `docker/wazuh_rules/local_rules.xml`; compose mount `docker/wazuh_local_rules.xml`.
- **Fix:** sửa tài liệu/README theo mount thực tế; xóa hoặc đánh dấu file cũ.
- **Verify:** `docker inspect` + tài liệu khớp.

### M-03 — Bind-mount drift trên `soc-agent-server`
- **Hiện trạng:** compose khai báo `./docs`, `./README.md`, `./.agents`; container đang chạy không có.
- **Fix:** recreate container (`docker compose up -d --force-recreate soc-agent`) và kiểm tra `docker inspect`.
- **Verify:** 3 mount xuất hiện.

### M-04 — Bind-mount drift decoder Dovecot trên Manager
- **Hiện trạng:** compose khai báo mount decoder; container không có.
- **Fix:** recreate Manager hoặc chuyển decoder vào volume đúng; xác nhận file trong container.
- **Verify:** `docker exec ... ls /var/ossec/etc/decoders/` thấy file mới.

### M-05 — Tên Docker network trong guide
- **Hiện trạng:** guide ghi `wazuh-docker_default`; thực tế `docker_default`.
- **Fix:** cập nhật `docs/guides/04_wazuh_live_cluster.md` và compose/comment.
- **Verify:** tên khớp `docker network ls`.

### M-06 — Thiếu `--mode wazuh_offline` ở `main.py` — **ĐÃ XONG**
- **Hiện trạng:** argparse chỉ có `benchmark`, `botsv1_offline`, `wazuh_live`.
- **Fix:** thêm `wazuh_offline` vào `choices`; giữ auto-detect để tương thích.
- **Kết quả:** `choices` đã có `wazuh_offline`; `python main.py --mode wazuh_offline --help` chấp nhận.
- **Verify:** `python main.py --mode wazuh_offline --help` chấp nhận; test CLI.

### M-07 — Guide kiến trúc v3 lệch code
- **Hiện trạng:** guide mô tả Sigma rule, `dsl_builder`, `check_case_first`, guardrail `\Temp\`; code không có.
- **Fix:** cập nhật `SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md` và `agent-workflow.md` theo code thật (10 node, guardrail LOLBins).
- **Verify:** `tests/test_doc_drift.py` pass; rà soát thủ công.

### M-08 — Fallback `OPENAI_API_KEY` gửi sang DeepSeek
- **Hiện trạng:** `llm.py` dùng `OPENAI_API_KEY` nhưng vẫn `base_url=api.deepseek.com`.
- **Fix:** chỉ fallback OpenAI khi có `OPENAI_BASE_URL`/`OPENAI_MODEL_NAME`; nếu không, coi là thiếu key và trả `None`.
- **Verify:** test `tests/test_llm_readiness.py` mở rộng.

### M-09 — Zero-secret vs credential mặc định trong repo
- **Hiện trạng:** `config.json`, `docker-compose.yml`, `wazuh_api_client.py` còn credential lab.
- **Fix:** chuyển toàn bộ sang env/Doppler; để placeholder trong repo; thêm test chặn chuỗi credential mặc định.
- **Verify:** `git grep` không còn mật khẩu; test `tests/test_no_default_secrets.py`.

### M-10 — Ground truth cũ lệch topology
- **Hiện trạng:** `lab_scenarios_truth.md` sai gateway `.11`/user.
- **Fix:** đồng bộ theo `PHAN-TICH-BA-KICH-BAN.md` và `01_SCENARIO_GROUND_TRUTH.md` (gateway `.10`, user `soc`, Windows user `Thanh`).
- **Verify:** rà soát + link chéo đúng.

### M-11 — `timestamp` vs `soc_time`
- **Hiện trạng:** client lọc `timestamp`; pipeline dashboard dùng `soc_time`.
- **Fix:** gộp với LIM-07 (cấu hình `time_field`), cập nhật tài liệu.
- **Verify:** test LIM-07.

---

## 8. Phase 6 — Vận hành, visibility & phụ thuộc (`OPS-xx`, `DEPS-xx`)

### OPS-01 — Bật lại 4 VM agent
- **Hiện trạng:** `002 SENSOR` never connected; `003 soc`, `004 app`, `005 windows01` disconnected.
- **Fix:** khởi động VM/agent, xác nhận `active` trên Manager; kiểm tra time sync (NTP).
- **Verify:** `GET /agents` tất cả `active`; log mới về Indexer.

### OPS-02 — Sửa nftables/Suricata trên Ubuntu Sensor
- **Hiện trạng:** rule FORWARD thiếu subnet `10.10.50.0/24`; `eve.json` chỉ có stats.
- **Fix:** thêm subnet vào rule; bật đầy đủ `eve.json` (alert/flow); kiểm tra `suricata.yaml`.
- **Verify:** có alert/flow từ Kali; `eve.json` có `event_type=alert/flow`.

### OPS-03 — Bật Sysmon EID 11
- **Hiện trạng:** chỉ có EID 1,3,22, 4104, 4624/4625.
- **Fix:** thêm EID 11 (FileCreate) vào Sysmon config/Wazuh agent; deploy và xác nhận.
- **Verify:** archive có `EventID=11` khi tạo file test.

### OPS-04 — OpenSearch ISM retention
- **Hiện trạng:** 0 policy; archives 443k docs.
- **Fix:** tạo ISM policy theo dung lượng/thời gian; cấu hình JVM heap phù hợp.
- **Verify:** `_plugins/_ism/policies` có policy; index cũ bị rollover/xóa theo policy.

### OPS-05 — Dữ liệu offline cho mode `botsv1_offline`/`benchmark`
- **Hiện trạng:** audit ghi `data/` trống.
- **Fix:** tài liệu hóa script tải dữ liệu (`scripts/download_telemetry_dataset.py`) và kiểm tra file trước khi chạy; trả lỗi rõ nếu thiếu.
- **Verify:** các mode offline báo lỗi hướng dẫn thay vì crash im lặng.

### OPS-06 — Ổn định `soc-agent-server` + Web
- **Hiện trạng:** `langgraph dev` hot-reload, thread state trong RAM, thiếu `depends_on`/retry. Pull web thêm service `web` (nginx) proxy tới `soc-agent:2024` nhưng **chưa có `depends_on`/healthcheck**, nên web có thể trả 502 khi backend chưa lên.
- **Fix:** thêm `depends_on` + healthcheck retry cho `soc-listener`/`web`; cân nhắc chạy production mode; mount volume (LIM-09).
- **Verify:** `docker compose up` không lỗi khi Indexer/backend khởi động chậm; `curl http://localhost:3000/api/ok` trả `{ok:true}`; restart không mất thread.

### OPS-07 — Timeout cho subprocess skill

- **Trạng thái:** ✅ **DONE** — `_run_subprocess(timeout=...)` mặc định 120s / `SKILL_TIMEOUT_SECONDS`; kill + lỗi có cấu trúc.
- **Hiện trạng:** `adapters._run_subprocess()` gọi `communicate()` không timeout.
- **Fix:** thêm `timeout` cấu hình (mặc định 120s); kill process và trả lỗi có cấu trúc.
- **Acceptance:** skill giả treo bị kill; graph trả lỗi thay vì treo; test mới `tests/test_subprocess_timeout.py`.
- **Verify:** `python -m pytest tests/test_subprocess_timeout.py -v`.

### DEPS-01 — Thiếu `starlette` (và khai báo `httpx`) trong requirements — **ĐÃ XONG**
- **Hiện trạng:** `orchestrator/web_api.py` import `starlette`/`httpx`; `tests/test_web_api.py` và `tests/test_web_pagination.py` import `starlette.testclient`. `requirements.txt` không khai báo cả hai. Local Python hiện có `httpx 0.28.1` nhưng **không có `starlette`** → 2 file test web fail collection.
- **Fix:** thêm `starlette>=0.37` và `httpx>=0.27` vào `requirements.txt` (pin theo phiên bản langgraph/fastapi đang dùng); kiểm tra trên venv sạch và Docker build.
- **Kết quả:** đã thêm `httpx>=0.27.0` + `starlette>=0.37.2`; local đã cài `starlette 0.49.3`. Toàn bộ suite: **157 passed, 2 skipped, 2 deselected**.
- **Acceptance:** venv sạch cài `requirements.txt` chạy được `pytest tests/test_web_api.py tests/test_web_pagination.py`; image build vẫn pass.
- **Verify:** `python -m pytest tests/test_web_api.py tests/test_web_pagination.py -q`; `docker compose build soc-agent`.
- **Files:** `requirements.txt`, có thể `Dockerfile` nếu cần pin.

---

## 9. Phase 7 — Dead code & bảo mật (`DEAD-xx`, `SEC-xx`)

### DEAD-01 — `check_case_first`/`calculate_time_window` chưa dùng trong production

- **Trạng thái:** ✅ **DONE (decision)** — giữ làm public utility của skill, có test; `build_wazuh_query`/`SCHEMA_DICT` là phần production dùng bởi Web.
- **Đã xử lý một phần bởi pull web:** `build_wazuh_query` + `SCHEMA_DICT` hiện được `web_api.py`, `web_query.py`, `web_query_agent.py` dùng; `wazuh_query_generator` không còn là module chết.
- **Còn lại:** `check_case_first` chỉ được dùng trong test; `calculate_time_window`/`parse_iso_or_custom_timestamp` chưa thấy caller production.
- **Quyết định:** tích hợp `check_case_first` vào `step_executor` (cache Case-First) hoặc xóa khỏi export; tương tự `calculate_time_window` nếu không dùng.
- **Acceptance:** mọi symbol export có caller production hoặc bị xóa; `tests/test_adaptive_graph.py` vẫn pass.
- **Files:** `orchestrator/wazuh_query_generator.py`, `orchestrator/nodes.py` (nếu tích hợp), tests.

### DEAD-02 — Router `route_investigation_mode` chết

- **Trạng thái:** ✅ **DONE** — đã xóa hàm khỏi `orchestrator/graph.py`; `tests/test_dead_code_cleanup.py`.
- **Quyết định:** xóa hoặc nối vào graph; cập nhật test `tests/test_adaptive_graph.py`.
- **Acceptance:** không còn hàm không được tham chiếu.

### DEAD-03 — JWT Wazuh Manager không được dùng — **ĐÃ XỬ LÝ**
- **Trạng thái: đã xử lý bởi pull web.** `orchestrator/web_api.py:probe_sources()` gọi `GET /agents` bằng `client._jwt_token` và trả danh sách agent cho capability `agents`.
- **Còn lại (tùy chọn):** dùng JWT cho `/rules`, `/syscheck` nếu cần enrich; không bắt buộc.
- **Acceptance:** đã có caller production; `tests/test_web_api.py` phủ capability.

### DEAD-04 — `soc-cli`/`soc-listener` profile không chạy

- **Trạng thái:** ✅ **DONE** — README có lệnh `docker compose run --rm soc-cli` và `--profile listener up -d soc-listener`.
- **Quyết định:** tài liệu hóa cách bật (`--profile cli/listener`) hoặc đưa vào runbook.
- **Acceptance:** README/guide có lệnh chạy và kiểm tra.

### DEAD-05 — `telemetry_normalizer` chưa tích hợp

- **Trạng thái:** ✅ **DONE (decision)** — skill độc lập, có `tests/test_telemetry_normalizer.py`; graph dùng `evidence.py`/`telemetry_engine.py`; `SKILL.md` ghi rõ.
- **Quyết định:** tích hợp vào pipeline chuẩn hóa hoặc xóa/đánh dấu deprecated.
- **Acceptance:** có test sử dụng hoặc xóa khỏi repo.

### SEC-01 — Credential mặc định trong repo

- **Trạng thái:** ✅ **DONE** — đã xóa khỏi `config.json`, `docker-compose.yml`, `wazuh_api_client.py`; `tests/test_no_default_secrets.py`.
- **Fix:** gộp với M-09; thêm kiểm tra CI chặn mật khẩu mặc định.
- **Acceptance:** `git grep` sạch; test `tests/test_no_default_secrets.py`.

### SEC-02 — OpenAI key fallback sai endpoint

- **Trạng thái:** ✅ **DONE** — fallback dùng `OPENAI_MODEL_NAME`/`OPENAI_BASE_URL`; `tests/test_llm_provider_selection.py`.
- **Fix:** gộp với M-08; chỉ dùng OpenAI khi cấu hình đầy đủ.
- **Acceptance:** không gửi key sai endpoint; test LLM readiness.

### SEC-03 — API `:2024` + `/web/*` không authentication; CORS `*`

- **Trạng thái:** ✅ **DONE** — CORS chỉ Studio/Web origin; README cảnh báo lab-only; `tests/test_cors_policy.py`.
- **Hiện trạng:** `langgraph dev` mở `127.0.0.1:2024`; custom app `/web/*` (gồm `/web/sessions/start`, `/web/query/natural`) không auth; `langgraph.json` đặt `allow_origins: ["*"]`; web nginx proxy same-origin `127.0.0.1:3000`.
- **Fix:** giữ bind localhost; thu hẹp CORS về origin thực dùng (`https://smith.langchain.com`, `https://eu.smith.langchain.com`, `http://localhost:3000`, `http://127.0.0.1:3000`) thay vì `*`; nếu cần truy cập ngoài, thêm reverse proxy + auth; ghi rõ lab-only.
- **Acceptance:** CORS không còn `*`; tài liệu cảnh báo; `public()` redaction vẫn được test (`tests/test_web_api.py`); nếu mở rộng mạng phải có auth.

---

## 10. Thứ tự thực thi đề xuất (dependency order)

```text
BASE-01 -> BASE-02 -> BASE-03 -> BASE-04 -> BASE-05
  |
  +-> DEPS-01 (starlette/httpx) -> chạy được web tests
  +-> BUG-02 (debugger isolation)
  +-> BUG-03 (timestamp) -> BUG-04 (replay filter) -> BUG-01 (A2: xóa fast_path)
  +-> BUG-08 (input validation) -> BUG-05 (timestamp validation) -> BUG-09 (input schema/Studio)
  |        +-> BUG-06 (entity roles)
  |        +-> BUG-07 (report filename)
  |        +-> BUG-10 (time window)
  |        +-> BUG-11 (hypothesis gate)
  +-> BUG-12 (evidence prioritization)
  +-> BUG-13 (dedupe + temperature)
  +-> LIM-08..10 (Web đã hỗ trợ một phần; chỉ làm phần còn lại)
  +-> LIM-01..07 (IOC/input/pivot/time)
  +-> M-01..11 (docs/config)
  +-> OPS-01..07 (infra)
  +-> DEAD-01..05 (DEAD-03 đã xong), SEC-01..03
```

**Checkpoint sau mỗi phase:**

- [x] **CP-1** sau Phase 1: `pytest -m "not live"` → 167 passed; BUG-01 (A2) không còn `closed_noise`; BUG-02 fixture sạch trace.
- [x] **CP-2** sau Phase 2: ma trận `TC-TS-*`, `TC-BND-*` liên quan pass offline (189 passed).
- [ ] **CP-3** sau Phase 3: chạy lại 3 ca repeat `TC-REP-*` cho kết quả ổn định.
- [ ] **CP-4** sau Phase 4: kiểm thử API end-to-end với Wazuh live (nếu có).
- [ ] **CP-5** trước khi merge: `pytest -m "not live"`, `test_doc_drift`, rà soát secret, cập nhật `docs/PROGRESS.md`.

---

## 11. Bảng ánh xạ Test Case → hạng mục sửa

| Test case | Hạng mục liên quan |
|---|---|
| TC-NL-01, TC-NL-02 | LIM-05, BUG-11 |
| TC-NL-03 | BUG-04, BUG-06 |
| TC-NL-04 | LIM-03 |
| TC-NL-05 | (giữ hành vi an toàn; regression) |
| TC-NL-06 | BUG-06, BUG-08 |
| TC-TS-01..04 | BUG-10 |
| TC-TS-05 | BUG-06, BUG-11 |
| TC-TS-06 | BUG-03 |
| TC-TS-07 | BUG-01 |
| TC-TS-08 | (giữ hành vi INCONCLUSIVE; regression) |
| TC-TS-09 | BUG-04, BUG-05 |
| TC-NET-01 | BUG-03, BUG-12 |
| TC-NET-02 | (regression) |
| TC-NET-03 | LIM-01 |
| TC-NET-04 | LIM-02 |
| TC-NET-05 | LIM-04 |
| TC-BND-01..04, TC-BND-06 | BUG-07, BUG-08 |
| TC-BND-05 | (giữ 422; regression) |
| TC-LIVE-S1 | BUG-12 |
| TC-LIVE-S2 | BUG-04, BUG-06, BUG-03 |
| TC-LIVE-S3-T5 | LIM-06 |
| TC-REP-01/02 | BUG-13 |
| TC-UI-01 | (regression) |
| TC-UI-02 | BUG-09 |
| TC-UI-03 | LIM-09 |
| TC-UI-04 | LIM-08, LIM-10 |
| TC-UI-05 | LIM-08 |

---

## 12. Ghi chú vận hành

- **Không chạy git** (kể cả `status`) khi chưa được người dùng cho phép rõ ràng.
- Checklist này **không** thay thế test; nó là nguồn theo dõi duy nhất cho đợt sửa.
- Khi sửa xong một mục, cập nhật cả bảng tổng hợp ở mục 0.4.
- Chạy `python -m pytest tests/test_doc_drift.py -v` sau mỗi thay đổi tài liệu.
- **BASE-05 đã xong:** bản giải nén ZIP đã xóa; `python -m pytest` không cần `--ignore=data/archive` nữa.
- **Web tests:** `DEPS-01` đã xong; chạy `python -m pytest tests/test_web_api.py tests/test_web_pagination.py -q`. Frontend: `cd web; npm test` (Node 22; host có thể bị hạn chế registry).
- **Quyết định A2 (2026-11-24):** bỏ hẳn `fast_path`; `INFORMATIONAL_ONLY` đi `recon` (full IR); không tạo `closed_noise` mới. Chỉ `close_benign` được đóng sớm khi có bằng chứng.
- **Nhóm 1 đã xong (2026-11-24):** BUG-01/02/03/04; full suite **167 passed, 2 skipped, 2 deselected**; doc drift 6/6.
- **Nhóm P1 đã xong (2026-11-24):** BUG-05/06/07/08 + M-06; full suite **189 passed, 2 skipped, 2 deselected**; doc drift 6/6.
- **Nhóm P2 đã xong (2026-11-24):** BUG-09/10/11/12/13; full suite **200 passed, 2 skipped, 2 deselected**; doc drift 6/6.
- **LIM-01..05 đã xong (2026-11-24):** IP:Port, rule.id, document `_id`, structured selectors, NL extraction; full suite **211 passed**; doc drift 6/6.
- **LIM-06..10 đã xong (2026-11-24):** portproxy pivot, `soc_time`, Web trace docs, `.langgraph_api` volume, `/artifacts/{id}/html`; full suite **219 passed**; doc drift 6/6.
- **OPS-07 + DEAD + SEC đã xong (2026-11-24):** timeout, xóa dead router, bỏ default credentials, tách provider, CORS tường minh; full suite **225 passed**; doc drift 6/6.
- **M-01..11 đã xong (2026-11-24):** docs/config khớp lab, network `docker_default`, port `15150`, kiến trúc hiện tại, ground truth, provider/CORS/credentials; full suite **230 passed**; doc drift 6/6.
- **Pull web 2026-11-24:** `backend lõi không đổi`; `wazuh_query_generator`/JWT đã có caller production qua web; `web` là service riêng (nginx) trên `127.0.0.1:3000`.
- Các test cần Wazuh thật phải gắn marker `@pytest.mark.live` và có thể bỏ qua bằng `-m "not live"`.
- Nếu phát hiện lỗi mới ngoài danh sách, thêm mục `BUG-14+` hoặc `NEW-xx` vào cuối file, không sửa âm thầm.

---

## 13. Post-handover doubt review — log SIEM thật (2026-11-24)

> Nguồn: `wazuh-export-20261119-112714.zip` (2.631 verified native alerts, 18.778 rule matches) và `siem-agent-evaluation-handoff-20261119-121321.zip` (báo cáo SIEM vs Agent). Không giải nén toàn bộ; chỉ stream mẫu và đọc reports.

- [x] **NEW-01 — Timestamp `+0000`:** Wazuh export dùng `2026-11-19T03:51:35.743+0000`; `parse_timestamp` trước đó trả `None`, làm mất toàn bộ auth chain. Đã sửa; 2.631 alerts → **23 auth chains** (trước: 0).
- [x] **NEW-02 — Nmap detector:** alert 100130 trước chỉ có `siem_mitre_detection`; nay có `network_service_discovery` (T1046), 11/11 alert.
- [x] **NEW-03 — Portproxy detector:** alert 100140 nay có `portproxy_pivot` (T1090), 14/14 alert; bổ sung vào báo cáo.
- [x] **NEW-04 — Dual-use false positive:** rule mới level 8/12 flag backup, whoami, systeminfo. Guard hạ 34 `account_discovery`, 19 `system_discovery`, 4 `file_transfer_command` về `observed`; `requires_investigation=False`.
- [x] **NEW-05 — Sensor auth host:** chain lấy hostname `app` từ log thay vì `agent.ip` của sensor `10.10.40.12`; 252 SSH events → 6 chains.
- [x] **NEW-06 — Replay export warning:** export dùng `location: soc-replay/...`; mặc định bị loại. Thêm cảnh báo `wazuh_search.warning` và docs `WAZUH_INCLUDE_REPLAY=1` / `--mode wazuh_offline`.
- [x] **NEW-07 — Informational scoping:** `INFORMATIONAL_ONLY` vẫn chạy `assess_evidence`, `infer_entities`, ghi `live_case_evidence.json`, chọn host/network đúng.
- [x] **NEW-08 — A2 cost trade-off:** alert dưới ngưỡng đi full IR (không fast-path); với noise level 3 sẽ tốn hơn nhưng tránh false negative. Giữ nguyên theo quyết định A2.
- [x] **NEW-09 — Rule-only finding:** `siem_mitre_detection` không tự đặt `requires_investigation=True`; rule level đơn thuần không phải bằng chứng hành vi.
- [x] **NEW-10 — Detection Pack A:** `resources/detections/` có core/candidate/lab rule, suppressions, positive/negative fixtures, schema test. Baseline snapshot tại `docs/archive/rule-logic-baseline-20261124/`.
- [x] **NEW-11 — Detection Engine (feature flag):** `orchestrator/detection_engine.py` load YAML, validate, compile regex, index theo source; mặc định `DETECTION_ENGINE=0`. Bật bằng env/config.
- [x] **NEW-12 — Parity:** core pack chỉ rule tương đương legacy; `candidate` chứa rule mới. Parity test so cả `detail` và **thứ tự** finding, không chỉ `(kind,status,timestamp,refs)`.
- [x] **NEW-13 — Portproxy inventory:** `netsh ... portproxy show` là inventory/observed, không phải pivot; có test.
- [x] **NEW-14 — Real export run (Docker):** `wazuh_offline` trên `data/engine_compare/` → legacy vs core **688/688 finding khớp tuyệt đối** (kể cả detail + order), 189/189 dòng evidence trong `IR_REPORT` giống nhau; `core,candidate` chỉ thêm 1 `powershell_encoded`. Khác biệt báo cáo còn lại là narrative LLM. Reports: `reports/engine_cmp_legacy2`, `reports/engine_cmp_core5`, `reports/engine_cmp_candidate`.
- [x] **NEW-15 — Adversarial gaps:** probe phát hiện và fix 3 lệch ngữ nghĩa mà parity 1 dataset bỏ qua: injection chỉ trong `data.http`, `xnmap` khớp nhầm nmap, `portproxy show` bị coi là pivot. Có test riêng cho từng ca.
- [x] **NEW-16 — Engine hardening:** validate `KNOWN_FIELDS` (field sai → lỗi khi load), fail-open về legacy khi pack lỗi (warning + fallback, có test), CLI `scripts/detection_parity.py` so exact findings + thứ tự trên file event (JSON array hoặc JSONL). Đã chạy full export: 1.656 alert / 139.863 archive event, **0 lệch** cả detail + thứ tự.
- [x] **NEW-17 — Suppression engine:** `orchestrator/suppressions.py` load/validate policy, downgrade theo `when_rule_ids` + `downgrade_findings`, bỏ qua khi có `unless_any_kind` mạnh; finding có `siem_rule_id`, `suppression_id`, assessment có `suppressions_applied`; fail-open. Chỉ chạy khi engine bật.
- [ ] **NEW-18 — Còn lại trước khi bật default/xóa legacy:** parity trên dataset thứ 2 (bộ lab có rule id 10010x sẽ cố ý khác legacy do suppression — cần review riêng); chốt quyết định bật default (stateful detectors vẫn ở code, engine chỉ thay 14 nhánh stateless).
- [ ] **NEW-08 (trade-off):** A2 full IR cho alert dưới ngưỡng; giữ nguyên để tránh false negative.

**Đo trên log thật:** 2.631 alerts → 0 lỗi, 932 process, 387 connection, 685 auth, 23 auth chains, 2 scan pattern, 1.999 finding. `pytest` → **241 passed**.
