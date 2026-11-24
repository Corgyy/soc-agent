# Sổ Theo Dõi Tiến Độ & Đồng Bộ Tài Liệu (Project Progress Tracker)

Tài liệu này ghi nhận trạng thái phát triển, tiến độ tính năng và lịch sử cập nhật của dự án **SOC Incident Response Multi-Agent Orchestrator**. 

> [!IMPORTANT]
> **Quy tắc bắt buộc cho AI Agent & Developer**: Mọi thay đổi mã nguồn (thêm mode, chỉnh sửa graph, sửa bug) phải được cập nhật vào bảng dưới đây và kiểm tra bằng lệnh `python -m pytest tests/test_doc_drift.py -v`.

---

## 📋 Bảng Theo Dõi Tiến Độ Tính Năng

| STT | Phân hệ / Module | Tính năng / Công việc | Trạng thái | Ngày cập nhật | Bằng chứng / Test Suite | Tài liệu liên quan |
| :---: | :--- | :--- | :---: | :---: | :--- | :--- |
| **01** | **Orchestrator** | Xây dựng LangGraph StateGraph hỗ trợ rẽ nhánh song song và State Machine Re-Triage Loop | **Hoàn thành** | 2026-11-15 | `tests/test_adaptive_graph.py` | [docs/architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md](architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md) |
| **02** | **Mode Benchmark** | Chế độ chạy đánh giá độc lập 3 skill (Host, Network, OSINT) trên `data/logs_json/` | **Hoàn thành** | 2026-11-16 | `tests/test_benchmark_runner.py` | [docs/guides/02_studio_interactive_ui.md](guides/02_studio_interactive_ui.md) |
| **03** | **Mode BOTSv1** | Chế độ điều tra offline kịch bản tấn công Splunk BOTSv1 (IOC `40.80.148.42`) | **Hoàn thành** | 2026-11-17 | `tests/test_evidence_investigation.py` | [docs/guides/02_studio_interactive_ui.md](guides/02_studio_interactive_ui.md) |
| **04** | **Mode Wazuh Live** | Điều tra trực tiếp trên cụm Wazuh OpenSearch Indexer (9200) và Manager API (55000) | **Hoàn thành** | 2026-11-18 | `tests/test_wazuh_api_client.py` | [docs/guides/04_wazuh_live_cluster.md](guides/04_wazuh_live_cluster.md) |
| **05** | **Mode Wazuh Offline** | Điều tra ngoại tuyến từ file export Wazuh SIEM (`ossec-alerts-13.json`, `ossec-archive-13.json`) | **Hoàn thành** | 2026-11-19 | `tests/test_wazuh_offline_mode.py` | [docs/guides/03_wazuh_offline_mode.md](guides/03_wazuh_offline_mode.md) |
| **06** | **Zero-IOC Hunting** | Săn lùng cảnh báo tự động theo mốc thời gian `target_timestamp` (+/- 15 phút) | **Hoàn thành** | 2026-11-19 | `tests/test_time_based_investigation.py` | [docs/guides/03_wazuh_offline_mode.md](guides/03_wazuh_offline_mode.md) |
| **07** | **Interactive UI** | Máy chủ LangGraph Studio API cổng 2024 kết hợp Smith UI trực quan | **Hoàn thành** | 2026-11-19 | `tests/test_studio_routing.py` | [docs/guides/02_studio_interactive_ui.md](guides/02_studio_interactive_ui.md) |
| **08** | **HTML Reporting** | Xuất báo cáo HTML tương tác đồ họa tự chứa (Self-contained) | **Hoàn thành** | 2026-11-19 | `tests/test_html_report.py` | [README.md](../README.md#4-đầu-ra--báo-cáo-sự-cố-outputs--reports) |
| **09** | **Doppler Security** | Quản lý toàn bộ API Key và Secrets tập trung qua Doppler Cloud, zero-env trong repo | **Hoàn thành** | 2026-11-20 | `doppler run -- docker compose ...` | [docs/guides/01_setup_doppler_docker.md](guides/01_setup_doppler_docker.md) |
| **10** | **Diátaxis Docs** | Tái cấu trúc tài liệu toàn diện theo mô hình Diátaxis, phân tách `baocao/` và `soc-agent/` | **Hoàn thành** | 2026-11-20 | Kiểm thử liên kết nội bộ & cấu trúc thư mục | [docs/README.md](README.md) |
| **11** | **Ground Truth SSOT** | Xây dựng bộ đáp án chuẩn 3 kịch bản Wazuh Lab tại `baocao/ground-truth.md` | **Hoàn thành** | 2026-11-20 | Đối soát file export log SIEM thực tế | baocao/ground-truth.md (workspace baocao bên ngoài; chưa có trong checkout này) |
| **12** | **Doc Drift CI Check** | Bộ kiểm thử tự động `tests/test_doc_drift.py` và quy tắc `.agents/rules/doc_sync.md` | **Hoàn thành** | 2026-11-20 | `tests/test_doc_drift.py` | [.agents/rules/doc_sync.md](../.agents/rules/doc_sync.md) |
| **13** | **Bugfix Handover — Nhóm 1** | Bỏ `fast_path` (A2); sửa timestamp `UtcTime`/ingest; lọc `soc-replay`; cách ly `AnalystDebugger` theo run | **Hoàn thành** | 2026-11-24 | `tests/test_no_fast_path.py`, `tests/test_clock_skew.py`, `tests/test_replay_filter.py`, `tests/test_debugger_isolation.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **14** | **Bugfix Handover — Nhóm P1** | Input contract Pydantic; timestamp/start-end; loại Sensor khỏi role; tên báo cáo an toàn | **Hoàn thành** | 2026-11-24 | `tests/test_input_validation.py`, `tests/test_infer_entities_roles.py`, `tests/test_report_filename.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **15** | **Bugfix Handover — Nhóm P2** | Studio schema optional; time window; LLM gate 0-match; ưu tiên bằng chứng; chống chạy lặp/temperature | **Hoàn thành** | 2026-11-24 | `tests/test_input_schema_optional.py`, `tests/test_time_window_semantics.py`, `tests/test_hypothesis_gate.py`, `tests/test_evidence_prioritization.py`, `tests/test_no_duplicate_skill_runs.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **16** | **Bugfix Handover — LIM-01..05** | IP:Port; rule.id; document `_id`; structured selectors; trích xuất IOC từ câu tự nhiên | **Hoàn thành** | 2026-11-24 | `tests/test_ioc_parsing.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **17** | **Bugfix Handover — LIM-06..10** | Portproxy pivot; `soc_time`; Web trace docs; `.langgraph_api` volume; tải HTML artifact | **Hoàn thành** | 2026-11-24 | `tests/test_cross_host_pivot.py`, `tests/test_time_field_selection.py`, `tests/test_compose_persistence.py`, `tests/test_web_artifact_html.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **18** | **Bugfix Handover — OPS/DEAD/SEC** | Subprocess timeout; xóa router chết; bỏ credential mặc định; tách provider OpenAI/DeepSeek; CORS tường minh | **Hoàn thành** | 2026-11-24 | `tests/test_subprocess_timeout.py`, `tests/test_dead_code_cleanup.py`, `tests/test_no_default_secrets.py`, `tests/test_llm_provider_selection.py`, `tests/test_cors_policy.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **19** | **Bugfix Handover — M-01..11** | Đồng bộ docs/config với lab: port, rules, network, bind mounts, kiến trúc hiện tại, ground truth | **Hoàn thành** | 2026-11-24 | `tests/test_docs_config_consistency.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **20** | **Doubt review — real SIEM export** | Kiểm chứng 2.631 native alerts thật; fix timestamp `+0000`, nmap/portproxy, dual-use FP, auth host, replay warning, informational scoping | **Hoàn thành** | 2026-11-24 | `tests/test_wazuh_timestamp_formats.py`, `tests/test_behavior_false_positive.py`, `tests/test_auth_host_attribution.py`, `tests/test_informational_scoping.py` | [BUGFIX_CHECKLIST.md](BUGFIX_CHECKLIST.md) |
| **21** | **Detection Pack A (data only)** | Core/candidate/lab rules + suppressions + positive/negative fixtures + schema validation | **Hoàn thành** | 2026-11-24 | `tests/test_detection_pack_schema.py` | [SCHEMA.md](../resources/detections/SCHEMA.md) |
| **22** | **Detection Engine (feature flag)** | Loader/engine YAML sau feature flag; parity legacy vs engine; default OFF | **Hoàn thành** | 2026-11-24 | `tests/test_detection_engine_parity.py` | [SCHEMA.md](../resources/detections/SCHEMA.md) |
| **23** | **Detection Engine — real export run** | Chạy Docker `wazuh_offline` trên export thật; legacy vs core khớp 688/688 finding (kể cả detail + thứ tự), báo cáo giống nhau; `core,candidate` thêm 1 finding | **Hoàn thành** | 2026-11-24 | `tests/test_detection_engine_parity.py`, `tests/test_detection_pack_schema.py` | [PROGRESS.md](#detection-engine-realrun--2026-11-24) |
| **24** | **Detection Engine hardening** | Validate `KNOWN_FIELDS`, fail-open về legacy khi pack lỗi, CLI parity tự động | **Hoàn thành** | 2026-11-24 | `tests/test_detection_engine_parity.py`, `tests/test_detection_parity_script.py` | [SCHEMA.md](../resources/detections/SCHEMA.md) |
| **25** | **Suppression engine (data-driven)** | Policy YAML giảm nhẹ finding dual-use theo SIEM rule id; `siem_rule_id` trên finding; fail-open | **Hoàn thành** | 2026-11-24 | `tests/test_suppressions.py` | [SCHEMA.md](../resources/detections/SCHEMA.md) |
| **26** | **Case Store MVP + Q&A read-only** | Run isolation; case catalog từ `reports/`; `case.json` notes/status; Q&A grounded + citation validation; Generate query không tự chạy | **Hoàn thành** | 2026-11-24 | `tests/test_run_isolation.py`, `test_case_store.py`, `test_case_qa.py`, `test_web_cases_api.py`, `web/tests/cases.test.mjs` | [Design](superpowers/specs/2026-11-24-case-store-mvp-design.md) · [Plan](superpowers/plans/2026-11-24-case-store-mvp.md) |

---

## 🔄 Lịch Sử Cập Nhật (Changelog)

### [2026-11-20] - Chuẩn hóa Tài liệu & Cơ chế Đồng bộ Tự động (Phase 1 & Phase 2)
* **Tách biệt Không gian làm việc**: Toàn bộ file Word học thuật (`Nhom3.docx`, `thesis_office/`) được chuyển sang `baocao/`. Repository `soc-agent/` thuần túy chứa code kỹ thuật.
* **Cấu trúc Diátaxis**: Thiết lập 4 thư mục chính trong `docs/`: `guides/`, `evaluation/`, `architecture/`, `references/`, kèm kho lưu trữ `archive/`.
* **Cập nhật README**: Bổ sung đầy đủ 4 chế độ điều tra (`benchmark`, `botsv1_offline`, `wazuh_offline`, `wazuh_live`) kèm JSON payload mẫu.
* **Tự động hóa Đồng bộ**: Thêm kiểm thử `tests/test_doc_drift.py` và quy tắc `.agents/rules/doc_sync.md` để đảm bảo tài liệu không bị lệch pha với mã nguồn trong tương lai.

## WEB-LOCAL-01 — SOC Investigation Studio (2026-11-24)

[x] Hoàn thành Web local: React/TypeScript Web, Docker service web trong project soc-agent; V3 demo SSH/Recon/Web, React Flow Attack Path, grouped Timeline, evidence inspector, local review và export. Xem [Web README](../web/README.md) và [test results](../web/TEST_RESULTS.md). Không thay đổi backend/Case Store/Wazuh.

Bằng chứng WEB-LOCAL-01: production Docker build + localhost HTTP 200; adapter tests 4/4; doc drift 6/6; Edge smoke test graph/timeline/query/case/review/export và responsive; Web container restart thành công. Chi tiết và giới hạn tại web/TEST_RESULTS.md.

## WEB-LIVE-02 — Dynamic SOC integration (2026-11-24)

[x] Hoàn thành wrapper mỏng tái sử dụng Wazuh, evidence assessment, saved artifacts và LangGraph sessions; không xây Case Store.

Bằng chứng WEB-LIVE-02: Docker Web build/up; frontend 9/9; Python integration/evidence/time-range/query-trace/doc-drift 53 pass + 19 subtests; Wazuh thật, hai run LangGraph hoàn tất (một run từ Web), source document lookup, trace, report export. Xem [Web integration](../WEB_INTEGRATION.md) và [live test results](../web/LIVE_TEST_RESULTS.md).


### WEB-03 — Full data access and query workspace (2026-11-24)
- [x] Hoàn thành và kiểm thử LIVE: Indexer scroll continuation, exact retained-scope aggregations, schema-constrained NL query using existing provider, complete session/run/checkpoint discovery, artifact raw pagination/export, dedicated routes and visualizations.
- Validation in progress; live source currently reports >450,000 retained source documents. No source retention or backend protection was changed.

- WEB-03 evidence: 8,106 alerts fully traversed/exported in 21 batches with zero duplicate identities; retained-source aggregation 452,189 at verification; 34 sessions / 44 saved artifacts; NL SSH query 1,026 documents / 17 exact IP groups; actual >1,000-event artifact, four graph modes and three Timeline modes browser-tested.
- Regression: 62 Python tests + 19 subtests, 12 frontend tests, Docker production build and Compose configuration passed. Final clean-start browser console: zero errors. See [LIVE verification](../web/LIVE_TEST_RESULTS.md) and [screenshot gallery](../web/screenshots/full-integration/README.md). Case Store/persistent review remain pending, with documented source/cursor/browser-session limits.

### WEB-GRAPH-04 — Attack Path redesign (2026-11-24)
- [x] Hoàn thành: bỏ kind-wide collapse; giữ từng activity/technique, bảo toàn projected relationship provenance, circular semantic nodes, bounded hierarchy/radial/grid, global entity search/index, conservative leaf grouping, focus/expand và local inspector. Scope chỉ graph renderer/projection/layout/tests/docs; Compose/API/adapters và các module khác giữ nguyên.
- Bằng chứng: actual LIVE 13 activities → 13 displayed (870 refs); toàn bộ 279 source edge IDs được kiểm tra bảo toàn; browser kiểm tra bốn modes, 668-entity search/index, mở nhóm 86 process và focus 1→2 hops; console không lỗi/cảnh báo. Frontend 21 tests pass và Docker production build/deploy thành công. Xem [audit và ảnh kiểm thử](../web/ATTACK_PATH_REDESIGN.md).
- Final validation: `tests/test_doc_drift.py` 6/6 pass; localhost HTTP 200, Web container running và backend hiện tại healthy, không restart backend.

### BUGFIX-2026-11-24 — Nhóm 1 (A2, timestamp, replay, debugger)
- [x] **BUG-01 (A2):** xóa node/nhánh `fast_path`; `INFORMATIONAL_ONLY` đi `recon` và full IR; bỏ hypothesis T1595; không tạo `closed_noise` mới.
- [x] **BUG-02:** `AnalystDebugger` tách instance theo `output_dir`, proxy tương thích, graph scope + reset đầu mỗi run.
- [x] **BUG-03:** `normalize_event` giữ `timestamp` theo ingest; `event_time`/`clock_skew_seconds` là metadata; hậu lọc dùng ingest time.
- [x] **BUG-04:** `WazuhLiveClient` loại `location: soc-replay/*` mặc định; override `include_replay=True` / `WAZUH_INCLUDE_REPLAY=1`.
- Bằng chứng: `python -m pytest -m "not live" -q` → **167 passed, 2 skipped, 2 deselected**; `tests/test_doc_drift.py` 6/6.

### BUGFIX-2026-11-24 — Nhóm P1 (input, timestamp, sensor, filename)
- [x] **BUG-08 + BUG-05:** `CaseInputState` Pydantic; graph `input_schema`; `triage_node` guard; CLI validation; `start_time`/`end_time` được tôn trọng; timestamp sai bị từ chối thay vì fallback `now()`.
- [x] **BUG-06:** Sensor/IDS agents (`soc`, `sensor`, id 002/003) không còn bị gán làm victim/attacker.
- [x] **BUG-07:** `safe_report_basename()` giới hạn 64 ký tự + hash; `report_node`/`_report_live_case` dùng helper.
- [x] **M-06:** `main.py --mode wazuh_offline` được argparse chấp nhận.
- Bằng chứng: `python -m pytest -m "not live" -q` → **189 passed, 2 skipped, 2 deselected** (193 test collect); `tests/test_doc_drift.py` 6/6.

### BUGFIX-2026-11-24 — Nhóm P2 (Studio, time window, LLM gate, evidence, dedupe)
- [x] **BUG-09:** `CaseState(total=False)`; input schema không còn field `Required`; guide ghi rõ chọn `investigation_orchestrator`.
- [x] **BUG-10:** `window_minutes` là cửa sổ tìm kiếm đầu tiên; state giữ cửa sổ người dùng và tách `recommended_window_minutes`.
- [x] **BUG-11:** 0 match → `no_evidence_gate`, không gọi LLM, không gán MITRE cụ thể.
- [x] **BUG-12:** `prioritize_findings()` / `prioritize_processes()` giữ `:4444`, `:9999`, `portproxy`, `:11601` trong bảng/prompt.
- [x] **BUG-13:** `host_node`/`network_node` tái sử dụng bằng chứng; hypothesis dùng `temperature=0.0`.
- Bằng chứng: `python -m pytest -m "not live" -q` → **200 passed, 2 skipped, 2 deselected** (204 test collect); `tests/test_doc_drift.py` 6/6.

### BUGFIX-2026-11-24 — LIM-01..05 (IOC selectors)
- [x] **LIM-01:** `parse_ioc()` tách `IP:Port`; search thêm port clause; state giữ `ioc` gốc + `ioc_port`.
- [x] **LIM-02:** `search_alerts_by_rule_id()` + field `rule_id`; `--rule-id`.
- [x] **LIM-03:** `search_by_document_id()` + `document_id`/`document_index`; `--document-id`.
- [x] **LIM-04:** `search_alerts_by_entities()` cho `source_ip`/`dest_ip`/`port` + `start_time`/`end_time`; CLI flags.
- [x] **LIM-05:** câu tự nhiên được trích xuất IOC đầu tiên; không có IOC hợp lệ → từ chối.
- Bằng chứng: `python -m pytest -m "not live" -q` → **211 passed, 2 skipped, 2 deselected** (215 test collect); `tests/test_doc_drift.py` 6/6.

### BUGFIX-2026-11-24 — LIM-06..10
- [x] **LIM-06:** `extract_portproxy_links()` + `search_portproxy_events()`; link `listenport → connectaddress:connectport` vào correlation/manifest/report.
- [x] **LIM-07:** `time_field` cấu hình `timestamp`/`soc_time` cho range, sort và parse.
- [x] **LIM-08:** guide dùng Web Agent Execution; workaround `Open thread via ID` cho Studio.
- [x] **LIM-09:** bind mount `./.langgraph_api:/app/.langgraph_api`; state sống qua container recreation.
- [x] **LIM-10:** `GET /web/artifacts/{id}/html` tải báo cáo HTML đã lưu (chặn path traversal).
- Bằng chứng: `python -m pytest -m "not live" -q` → **219 passed, 2 skipped, 2 deselected** (223 test collect); `tests/test_doc_drift.py` 6/6.

### BUGFIX-2026-11-24 — OPS-07, DEAD-01/02/04/05, SEC-01/02/03
- [x] **OPS-07:** `_run_subprocess(timeout=...)`; mặc định 120s hoặc `SKILL_TIMEOUT_SECONDS`; kill và trả lỗi có cấu trúc.
- [x] **DEAD-01:** `check_case_first`/`calculate_time_window` giữ làm public utility có test; `build_wazuh_query`/`SCHEMA_DICT` là phần production dùng bởi Web.
- [x] **DEAD-02:** xóa `route_investigation_mode` không dùng.
- [x] **DEAD-04:** README bổ sung lệnh `--profile listener`/`soc-cli`.
- [x] **DEAD-05:** `telemetry_normalizer` ghi rõ là skill độc lập có test, không nằm trong graph.
- [x] **SEC-01:** xóa credential mặc định khỏi `config.json`, `docker-compose.yml`, `wazuh_api_client.py`.
- [x] **SEC-02:** OpenAI fallback dùng `OPENAI_MODEL_NAME`/`OPENAI_BASE_URL`, không gửi key sang DeepSeek.
- [x] **SEC-03:** CORS chỉ cho Studio/Web origin; tài liệu hóa API lab-only.
- Bằng chứng: `python -m pytest -m "not live" -q` → **225 passed, 2 skipped, 2 deselected** (229 test collect); `tests/test_doc_drift.py` 6/6.

### BUGFIX-2026-11-24 — M-01..11 (docs/config)
- [x] **M-01..05:** guide live cluster dùng `docker_default`, `15150`, `wazuh_local_rules.xml`, `--force-recreate`, ghi chú bind-mount drift.
- [x] **M-07:** `agent-workflow.md` + architecture guide có mục "Trạng thái triển khai" đúng 10-node graph; Sigma/dsl_builder được đánh dấu là thiết kế đề xuất.
- [x] **M-08/M-09/M-11:** đã xử lý bởi SEC-02/SEC-01/LIM-07.
- [x] **M-10:** ground truth bổ sung user `Thanh`, gateway/NAT `10.10.20.1`.
- Bằng chứng: `python -m pytest -m "not live" -q` → **230 passed, 2 skipped, 2 deselected** (234 test collect); `tests/test_doc_drift.py` 6/6.

### DOUBT-2026-11-24 — Real SIEM export review
- Nguồn: `wazuh-export-20261119-112714.zip` (2.631 verified native alerts) và `siem-agent-evaluation-handoff-20261119-121321.zip` (report SIEM vs Agent).
- [x] **NEW-01:** parse timestamp Wazuh `+0000` (không dấu hai chấm); trước fix auth chains = 0, sau fix 23 chains trên 2.631 alerts.
- [x] **NEW-02:** thêm detector `nmap` (T1046); 11/11 alert 100130 có `network_service_discovery`.
- [x] **NEW-03:** thêm detector `netsh portproxy` (T1090); 14/14 alert 100140 có `portproxy_pivot`.
- [x] **NEW-04:** dual-use guard: 34 whoami, 19 systeminfo, 4 backup alerts bị hạ `observed`, `requires_investigation=False`.
- [x] **NEW-05:** auth chain lấy hostname từ log (`app`) thay vì sensor IP `10.10.40.12`; 252 SSH events → 6 chains.
- [x] **NEW-06:** cảnh báo khi `soc-replay` bị loại; docs `WAZUH_INCLUDE_REPLAY=1` cho export replay.
- [x] **NEW-07:** nhánh `INFORMATIONAL_ONLY` vẫn chạy `assess_evidence` + infer entity + host/network scope.
- Trade-off **NEW-08:** A2 full IR cho alert dưới ngưỡng làm tăng chi phí với noise level 3; không đóng sớm để tránh false negative.
- Bằng chứng: `python -m pytest -m "not live" -q` → **241 passed, 2 skipped, 2 deselected** (245 test collect); 2.631 alerts xử lý **0 lỗi**.

### DETECTION-PACK-A — 2026-11-24
- **Baseline snapshot:** `docs/archive/rule-logic-baseline-20261124/` (58 file, SHA256 manifest) — read-only reference trước khi tách rule.
- **Pack data:** `resources/detections/` gồm `packs.yaml`, `SCHEMA.md`, `core/` (24 rule), `lab/` (5 rule), `suppressions.yaml`, `fixtures/` positive/negative.
- **Chưa có loader/engine**, chưa nối vào `assess_evidence()`; đây là dữ liệu draft.
- Fixtures dùng TEST-NET, không chứa evidence ID/IP thật; schema test chặn giá trị lab thật.
- Bằng chứng: `pytest` → **246 passed, 2 skipped, 2 deselected** (250 test collect); `tests/test_detection_pack_schema.py` 4/4.

### DETECTION-ENGINE — 2026-11-24
- **Loader/engine:** `orchestrator/detection_engine.py` đọc `packs.yaml`, validate rule, compile regex, index theo source; không `eval`, regex ≤512, `yaml.safe_load`.
- **Feature flag:** mặc định `DETECTION_ENGINE=0` (legacy if/else). Bật bằng `DETECTION_ENGINE=1`; chọn pack bằng `DETECTION_PACKS=core`.
- **Core parity:** `core` chỉ chứa rule tương đương legacy; `candidate` chứa rule mới (encoded PS, credential dump, auth/file observations). Parity test so legacy vs engine cho từng kind.
- **Real-log parity:** 2.631 native alerts, **0 mismatch** trên các kind legacy (legacy 0.67s vs engine 0.83s cho toàn bộ 1 lượt).
- Bằng chứng: `pytest` → **249 passed, 2 skipped, 2 deselected** (253 test collect); `test_detection_pack_schema` + `test_detection_engine_parity` pass.

### DETECTION-ENGINE-REALRUN — 2026-11-24
- **Bối cảnh:** chạy Docker `soc-cli` mode `wazuh_offline` trên `data/engine_compare/` (IOC `10.10.50.25`, `2026-11-13T08:25:00Z`, ±60m). Legacy → `reports/engine_cmp_legacy2` (51.65s); core → `reports/engine_cmp_core4` (49.39s).
- **Kết quả:** 688/688 findings khớp tuyệt đối cả `kind, status, timestamp, evidence_refs, detail` **và thứ tự**; processes 688, connections 117, 189/189 dòng bảng evidence trong `IR_REPORT` giống nhau. Engine thực sự sinh 180 finding từ 9 rule (DET-POWERSHELL-EXECUTION 41, DET-MSHTA-HTA 52, ...).
- **Fix phát sinh trong lượt chạy thật:**
  1. `_effective_status` trả status của rule khi event thiếu `rule_level` (trước đó hạ nhầm sang `observed`).
  2. Thêm `detail_template` cho rule pack: báo cáo giữ command line cụ thể thay vì câu mô tả chung (180 finding bị mất chi tiết trước fix).
  3. Engine đánh giá **theo từng event** trong `assess_evidence()` để giữ nguyên thứ tự finding; report ưu tiên bằng insertion order nên trước đó bảng evidence bị xáo.
  4. Web injection chỉ nằm trong `data.http` (không có `url`) bị engine bỏ sót → thêm field `http_text` và rule `source: any`.
  5. `contains: nmap` khớp cả `xnmap.exe` → đổi sang regex có biên.
  6. `portproxy show` bị engine gắn nhầm `portproxy_pivot` → rule pivot yêu cầu `add|set` hoặc `listenport`.
- **Candidate pack:** `core,candidate` chỉ thêm 1 finding `powershell_encoded` (suspicious) trên cùng cửa sổ; không phát sinh nhiễu mới.
- **Sau 6 fix:** rerun core → `reports/engine_cmp_core5`, vẫn **688/688 khớp tuyệt đối** với legacy; 189/189 dòng evidence giống nhau.
- **Hiệu năng:** `assess_evidence` trên 1.021 event: legacy 0.427s, engine 0.591s (+38%, +0.16s); tổng ca ~50s nên không đáng kể.

### DETECTION-ENGINE-HARDENING — 2026-11-24
- **Field validation:** `KNOWN_FIELDS` trong `detection_engine.py`; rule dùng field lạ → `DetectionPackError` ngay khi load (trước đây gõ sai field thì rule im lặng không bao giờ match).
- **Fail-open:** `assess_evidence()` gọi `get_engine()` trong try/except; pack thiếu/hỏng → warning kèm traceback và **rơi về legacy** cho ca đó, không sập điều tra.
- **Parity CLI:** `scripts/detection_parity.py --events <json> [--packs core,candidate]` chạy cả 2 chế độ, so exact `(kind,status,timestamp,refs,detail)` + thứ tự; exit 0 khớp, 1 lệch, 2 engine không chạy.
- **Bằng chứng:** CLI trên `data/engine_compare/ossec-alerts-13.json` → 1.656 event, 1.471 finding, **ordered equal, 0 lệch**; trên `ossec-archive-13.json` → **139.863 event**, 1.232 finding, **0 lệch** (hỗ trợ cả JSON array và JSONL). CLI với pack sai → exit 2. `pytest -m "not live"` → **262 passed, 2 skipped, 2 deselected** (266 collect).

### DETECTION-SUPPRESSIONS — 2026-11-24
- **Module:** `orchestrator/suppressions.py` load/validate `resources/detections/suppressions.yaml`; `action: downgrade_status`; bỏ policy bằng `enabled: false`.
- **Matching:** finding phải có kind trong `downgrade_findings` và `siem_rule_id` thuộc `when_rule_ids`; bỏ qua nếu bất kỳ kind trong `unless_any_kind` ở `suspicious`/`critical` trong cùng ca.
- **Traceability:** finding gắn `suppression_id` + `suppression_reason`; assessment có `suppressions_applied` và gap note; chạy **trước** dual-use guard để policy để lại dấu vết.
- **An toàn:** chỉ áp dụng khi `DETECTION_ENGINE=1`; policy lỗi → warning + fail-open; legacy path không đổi.
- **Bằng chứng:** `tests/test_suppressions.py` 8/8; parity lại trên 2 export thật vẫn **0 lệch** (1.656 event/1.471 finding và 139.863 event/1.232 finding) vì log không chứa rule id lab 100102/100103/100105; full suite **270 passed, 2 skipped, 2 deselected** (274 collect).
- **Khác biệt còn lại giữa 2 báo cáo:** phần diễn giải LLM (hypothesis/narrative) do LLM không tất định, không phải evidence/finding.
- Bằng chứng: `pytest -m "not live"` → **252 passed, 2 skipped, 2 deselected** (256 test collect); fixture mới kiểm tra detail parity và thứ tự finding.
### CASE-STORE-MVP — 2026-11-24
- **Run isolation (prerequisite §3.7):** `orchestrator/run_paths.py`; `triage_node` resolve output_dir và ghi vào state; web start dùng `web_<thread>_<uuid8>`; folder có `case.json` không bị ghi đè. Smoke 2 lần chạy CLI không `--output-dir` tạo `reports/20261124T163007Z_...` và `reports/20261124T163116Z_...`, không đè nhau; debug trace nằm trong folder run.
- **Case Store:** `orchestrator/case_store.py` discovery/precedence/metadata; `case.json` atomic cho analyst status + notes; fingerprint evidence+triage phát hiện thay đổi; query history fallback `query_trace.json`; case id base64 chặn path traversal.
- **Q&A read-only:** `orchestrator/case_qa.py`; retrieval deterministic theo entity/kind/IP; LLM tùy chọn trả JSON; code validate citation (ref lạ bị loại, không citation → answerable=false); report không phải nguồn; fallback search khi không có LLM/JSON hỏng; không tạo Wazuh client.
- **Query plan:** deterministic, bắt buộc `time_range`, thiếu slot → warnings, không DSL; không tự chạy.
- **Web:** 5 routes `/web/cases...`; `asyncio.to_thread` tránh BlockingError; capability case-store Connected; React `CasesWorkspace` list/detail/chat/notes/plan; citation chip mở raw event qua route artifacts.
- **Bằng chứng:** `pytest -m "not live"` → **305 passed, 2 skipped, 2 deselected**; `node --test tests/*.test.mjs` → 25 passed; `npm run build` PASS; live smoke: 12 cases, PATCH integrity ok, ask 200 (`mode=llm`, answerable=false với câu không có SSH success), query-plan 200 có DSL; detection parity alerts 0 lệch.
