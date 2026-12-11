# Sổ Theo Dõi Tiến Độ & Đồng Bộ Tài Liệu (Project Progress Tracker)

Tài liệu này ghi nhận trạng thái phát triển, tiến độ tính năng và lịch sử cập nhật của dự án **SOC Incident Response Multi-Agent Orchestrator**. 

> [!IMPORTANT]
> **Quy tắc bắt buộc cho AI Agent & Developer**: Mọi thay đổi mã nguồn (thêm mode, chỉnh sửa graph, sửa bug) phải được cập nhật vào bảng dưới đây và kiểm tra bằng lệnh `python -m pytest tests/test_doc_drift.py -v`.

---

## 📋 Bảng Theo Dõi Tiến Độ Tính Năng

### WEB-LOAD-05 — 2026-12-11 — [x] Hoàn thành

- Tối ưu riêng tải History/Cases/Reports: danh mục nhỏ lưu trên đĩa, cache 30 giây (sessions 15 giây), hết hạn trả danh sách hiện có và refresh nền, coalesce request đồng thời; danh mục quá 5 phút phải đọc lại. Refresh tường minh đọc nguồn mới; analyst update vô hiệu hóa danh mục Case.
- History mở card chỉ tải turns. Case mở overview nhỏ, tải queries/findings/leads/report theo tab; API chi tiết cũ vẫn đầy đủ. Không sửa cap query, timeout Wazuh hay logic điều tra.
- Runtime inventory chỉ lấy select/extract thay vì graph state đầy đủ; Reports lọc filename trước stat, dùng chung lifecycle theo folder. Cross-links findings/query tải theo yêu cầu; không báo zero khi chưa tải.
- Kiểm thử: 34 backend tests hiệu năng/catalog/Case API/store đạt, 35 frontend tests đạt, TypeScript/Vite và Docker web build đạt. Browser kiểm tra History/card,15 query/28 findings, report, chuyển tab và thư viện Reports. Đối chiếu JSON từng module giống API đầy đủ.
- Đo cuối: Case overview0,100s/27,6KB (trước5,77MB), History card0,017s/1,3KB, sessions đọc mới0,043s, Reports đọc mới0,546s; danh sách Cases đọc mới1,20–1,42s và cached0,008s. Xem [Biên bản hiệu năng](WEB_LOAD_PERFORMANCE_20261211.md) cho điều kiện và giới hạn.
- Doc drift sau cập nhật: 6 tests đạt; git diff --check không có lỗi whitespace. Browser bundle cuối kiểm chứng mở Findings trước rồi tải Source queries vẫn nhận đúng2 query liên quan, không lỗi console.

### LIVE-VERIFY-04 / UI-BRAND-01 — 2026-12-11 — [x] Hoàn thành

- Kiểm chứng bằng điều tra mới cho IOC 10.10.50.25, 30/10/2026 00:00 Asia/Saigon đến 11/12/2026 09:13:15; hồ sơ kiểm tra nằm trong `logs/live-validation-20261211/`.
- Lần đầu phát hiện giới hạn 14 ngày tại triage; giữ hồ sơ lỗi, sửa bằng opt-in partitioned scope cho investigation clients. Truy vấn bản ghi chia cửa sổ không chồng lấn <=14 ngày, mới nhất trước, giữ cap tổng và partial/unvisited coverage. Audit giữ logical query cùng từng DSL request thực thi; aggregation giữ đo lường toàn phạm vi, không cộng sai cardinality/composite buckets. Client mặc định vẫn giữ giới hạn 14 ngày.
- Thay logo khiên chung bằng vector mạng chứng cứ + kính quan sát; thương hiệu SOC Trace. Bỏ LIVE WORKSPACE/Existing agents, LIVE REAL SOURCES, footer kỹ thuật, nhãn nguồn tên trên danh sách, tên trợ lý/biểu tượng lấp lánh và hướng dẫn phím trong chat. Thông tin tiêu đề vẫn trong details.
- Kiểm thử: `tests/test_investigation_long_scope.py`, `tests/test_wazuh_time_ranges.py`, `tests/test_time_field_selection.py`, `tests/test_remediation_reliability.py`, `tests/test_remediation_query_evidence.py`, `tests/test_doc_drift.py`; Node/build và browser smoke.
- Điều tra mới kết thúc; tên cuối do model đọc nội dung tạo, không chứa seed IP/ID. Đóng/mở tab và restart backend vẫn giữ 3 trao đổi, hỏi tiếp hiểu chủ đề. Sửa Q&A bắt buộc đọc nguồn event/query đã viện dẫn trước khi chốt; lượt cuối đọc 5 event + 5 query đầy đủ. 67 tests Q&A/presentation/conversation/API đạt, 56 tests + 19 subtests thời gian/client/store đạt, 35 frontend tests/build đạt. Xem [Biên bản kiểm chứng](LIVE_VERIFICATION_20261211.md) cho ID, audit và giới hạn partial.
- Doc drift sau cập nhật: 6 tests đạt; browser đã hiển thị đủ 3 câu trả lời sau reload/restart và kiểm chứng lượt cuối dùng primary citations.


### CHAT-UX-03 / AUTO-TITLE-02 — 2026-12-11 — [x] Hoàn thành

- Chat-first: nhập ngay trên màn hình mới, chỉ tạo hội thoại khi gửi câu đầu; sidebar tên ngắn + tìm toàn bộ câu hỏi/câu trả lời; ô nhập cố định dưới transcript; Enter gửi, Shift+Enter xuống dòng; đổi tên qua menu phụ. Ẩn các conversation rỗng khỏi Recents, không xóa dữ liệu.
- Có thể lấy conversation_title ngắn từ cùng response Q&A, không gọi model thêm; tên do analyst đặt không bị ghi đè.
- Mọi terminal route của investigation graph (report/benign closure và failure có dữ liệu) kiểm tra presentation theo run: dùng metadata report hợp lệ, thiếu thì đọc saved report/Findings/leads/query metadata và gọi model đặt tên một lần. Không có allowlist Run/IP/kịch bản. Thiếu dữ liệu/model lỗi ghi trạng thái rõ, không tạo tên giả; không tự retry cùng source signature.
- Script chung `scripts/refresh_investigation_titles.py` áp dụng cùng hook cho các hồ sơ đã kết thúc, bỏ qua snapshot còn running/không có lifecycle terminal, không tạo investigation/query SIEM mới. Đã refresh thành công 23 hồ sơ terminal: giữ 4 presentation đã hiệu đính hợp lệ, model tạo mới 19 tên theo nội dung; 9 hồ sơ không đủ trạng thái terminal được bỏ qua. Kết quả runtime lưu tại `logs/title-refresh/result.json`.
- Kiểm thử: `tests/test_case_presentation.py`, `tests/test_conversation_store.py`, `tests/test_web_cases_api.py`, `tests/test_case_lifecycle_reports.py`, `tests/test_adaptive_graph.py`, `tests/test_doc_drift.py`; build/Node regression và browser smoke.
- Kết quả: 82 backend tests đạt (61 presentation/conversation/API/QA/lifecycle/graph + 21 doc drift/translation/case store); 35 frontend tests đạt; TypeScript/Vite và Docker web build đạt. Browser smoke: nhập ngay, tìm theo từ chỉ có trong answer, không có kết quả, mở transcript có 15 nguồn, New không tạo row trống, Shift+Enter xuống dòng, Enter gửi đúng một câu; câu trả lời mới hoàn tất và lưu server. Model tạo tên hội thoại ngắn từ cùng response.


### WEB-MEM-02 / TITLE-AUDIT-01 — 2026-12-11 — [x] Hoàn thành

- Hội thoại chung và từng Case có nhiều cuộc trò chuyện: danh sách ô chọn, tạo mới, tiếp tục, đổi tên; DB tự chuyển lịch sử cũ sang `default` theo scope, giữ nguyên message ID/câu trả lời/nguồn. Ngữ cảnh ưu tiên hội thoại đang mở và đánh dấu phân tích liên quan từ hội thoại khác trong cùng scope.
- Tên hội thoại lấy từ câu hỏi đầu (cắt 80 ký tự), hoặc do người dùng sửa; không tuyên bố đây là tên AI phân tích.
- History có ô riêng và nguồn đặt tên: metadata model/report, bản nháp đã hiệu đính, tên ghép loại Finding, tên có sẵn không rõ cách tạo, hoặc placeholder. Chi tiết có method/model/run/thời gian khi đã được lưu; không suy đoán provenance bị thiếu.
- Đối chiếu bốn bản nháp pilot với tên đã lưu: xem [Kiểm tra nguồn tên](TITLE_PROVENANCE_AUDIT_20261211.md). Không có lookup IP/kịch bản trong hàm đặt tên; bốn tiêu đề Việt đã được hiệu đính sau đầu ra model, không phải sinh lại khi GET.
- Kiểm thử: `tests/test_conversation_store.py`, `tests/test_web_cases_api.py`, `tests/test_case_presentation.py`, `tests/test_doc_drift.py`; TypeScript/Vite và kiểm tra giao diện Docker.
- Kết quả: 44 backend tests đạt (38 conversation/API/presentation/QA + 6 doc drift), 35 frontend tests đạt; Docker web build đạt. Smoke Docker: tạo ô mới, đổi tên lưu qua reload, chuyển ô giữ transcript cũ, History mở method/model/run/fingerprint. Hai ô trống tạo khi kiểm tra đã dọn riêng; có SQLite backup trước migration và trước dọn smoke.


### WEB-MEM-01 / WEB-LANG-02 — 2026-12-11 — [x] Hoàn thành

- Lưu hội thoại chung và từng Case vào `reports/.conversations.sqlite3` (SQLite, bind mount `./reports:/app/reports`), tải lại trên trình duyệt mới, phân trang lịch sử và giữ câu hỏi khi model lỗi.
- Context gồm 8 lượt hoàn tất gần nhất và tối đa 6 phân tích cũ khớp từ khóa; giữ nguồn/thời gian, giới hạn độ dài gửi model. Toàn bộ câu trả lời gốc vẫn ở DB. Context cũ không phải bằng chứng; mỗi lần hỏi đọc lại saved queries/results/artifacts, không tự tạo Investigation hay live query.
- Nút EN/VI cố định góc dưới phải, ghi nhớ lựa chọn và tự dịch phần giải thích mới tải; raw log/DSL không đổi.
- Kết quả: 42 backend tests đạt (conversation/case QA/global QA/Web API/doc drift/translation/compose persistence), 35 frontend tests đạt; TypeScript/Vite và Docker web build thành công. Smoke trên Docker: EN/VI nhớ sau reload, câu hỏi windows01 có câu trả lời 15 sources và được tải lại ở tab mới.
- Kiểm thử: `tests/test_conversation_store.py`, `tests/test_web_cases_api.py`, `tests/test_global_case_qa.py`, `tests/test_doc_drift.py`; Web build và Node regression suite.
- Phạm vi: một workspace SOC local dùng chung lịch sử; chưa có phân quyền theo người dùng. Legacy sessionStorage chỉ nhập một lần khi gửi câu hỏi tiếp theo và server chưa có lịch sử; dữ liệu tab đã mất không thể phục hồi.


Remediation 2026-11-28 đang thực hiện: RC01 chuẩn hóa refs tại saved reader;
RC02 giữ partial khi collector lỗi và giữ hits trong response timeout;
RC06 dừng parser lỗi/đọc lặp có giới hạn, bảo toàn evidence đã lưu.
RC04 gắn uncertainty cho query rỗng có mapping/keyword đáng ngờ;
RC03 ghi hash/ID context đã gửi (không coi reference presence là đã đọc full body);
RC09 công bố total/selected counts và chính sách chọn mẫu narrative/report.
RC08 đã kiểm thử hash body/provenance, không đổi dedup.
Kiểm thử mục tiêu: `tests/test_remediation_reliability.py`; regression reader,
planner, query audit và Web API. Trạng thái/gate và bằng chứng chính nằm trong
`D:/D/TLCN/TLCN_INVESTIGATION_REMEDIATION_PROMPT_PACK/02_INVESTIGATION_REMEDIATION_LEDGER.md`.
Chưa nghiệm thu hoặc đồng bộ runtime; không coi đoạn ghi chú này là hoàn thành.
P04 đang chờ duyệt contract completeness/input provenance theo ranh giới người dùng;
P05–P07 và Independent Verification cuối chưa được thực hiện.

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

## 2026-11-26 — Product completion (SOC_AGENT_CODEX_PROMPTS)
- [-] DATA-01–05: persist actual Wazuh query requests/results incrementally using existing atomic filesystem writer; preserve independent executions/retries in Case Store. Tests pending; see external prompt pack tracking. Reuse existing graph/provider/controls and artifacts.
- [-] INV-01 / WEB-06: explicit Web event time range integration next.
- [x] B2 local regression group: 36 tests PASS (execution snapshots, Case reader, Web time range, existing Case QA and doc drift); no live-verification claim.
- [-] Global Case QA and unified live-only AI workspace implemented; frontend 25 tests + production build PASS; global API/scope and browser checks pending.
- [-] C/D/E: global nested Case QA, lifecycle IDs, Case-centric Overview, live-only tabs, actual report file view/export, shared event details and query/finding traversal. Build + existing Web 25 tests PASS. INV source/lifecycle/time group 18 tests + 19 subtests PASS; full latest regression pending. Live Wazuh unavailable, LangSmith disabled. Existing graph budgets/provider/controls preserved.
- [-] D1 existing-thread continuation: canonical Case plus nested turn snapshots, current status/queries across turns, shared New/Continue form with objective. Clears stale per-turn caches; retains existing thread history. Adjacent suite 43 PASS; Web build/25 tests PASS; continuation-specific tests pending.
- [-] INV-05/06: model-selected followup queries and persisted lead queue inside existing correlation node; no new agent/graph node/query ceiling; existing controls untouched. 23 targeted tests PASS, live continuation running. LangSmith remote upload currently HTTP429 monthly trace quota (B03); local IDs/checkpoints retained.
- [-] Existing Docker runtime verified after owner clarification: Wazuh Manager/Indexer connected in docker_default; Manager host mapping15150. Existing web service rebuilt/recreated; no Compose/env/model changes. First historical run succeeded (4 persisted queries/838 events); actual live continuation same thread running. LangSmith upload blocked by remote monthly quota, not configuration.

- Integration follow-up: saved artifacts expose recorded runtime identity; Q&A uses exact computed turn/query counts and authoritative completed status. Case findings pagination and source-first event drawer verified on existing Docker Web. Historical seven-run evidence and quota blocker tracked in prompt-pack tracking/SCENARIO_EVALUATION.md and LIVE_QA_STATUS_RECHECK.json.

- [-] MQ1 Multi-source investigation quality (2026-11-26): audit confirmed single-victim pruning and incomplete planner result/source context. Refining existing retrieval/correlation/report owners; previous tests retained, new source/host/quality acceptance pending.

- [-] NW1 (2026-11-26): continue architecture/Case QA/context/UI work without live LLM per owner. DeepSeek402 and remote trace quota are explicit blockers; tests inject model responses only.

- [-] NW1 integration: saved-reader pagination and conversation context replace QA keyword gates; Case result pagination/citations span turns; step/report refresh saved branch evidence. Case section UI, grouped observations, nested event details and metric labels implemented. Focused tests passed; production/browser verification pending. No live LLM called in NW1.

## CV1 — 2026-11-26
[-] Checkpoint recovery and controlled live validation.353Python tests passed,4skipped,19subtests;27frontend tests passed from web; build passed. Case Store streamed execution readers now support BOM/format/order/empty/multi-turn without30MBfallbackloss. Planner compaction retains arbitraryJSON and Windows provider/system fields. Browser exposed hidden finding citation; shared drawer and shared scoped conversation implemented, postdeploy browser pending. No model calls before offline verification.

[-] CV1 context replay and saved evidence reads implemented; existing reader reused.357Python/27frontendPASS; model usage logged in existing debugger, runtime status projection preserves saved status. Browser citation/report/graph validation passed; controlled live experiment next.

[-] CV1-P1 live quality partial; actual keyword replay26vs0, clock skew/persistence/report issues documented. Generic diagnostics/time provenance/report entity compaction and QA multi-read continuity fixes implemented;23targeted investigation/report and22QA tests passed. No second live call yet; fullregression pending.

[-] CV1 reader/runtime consistency: full execution reads now stream beyond generic JSON ceiling; running mode uses lifecycle; QA status projections reuse actual recorded runtime IDs while preserving saved status.23store/QA and31QA/API tests passed after fixing injected-root regression. P2 andQ0liveevidence documented; fullregression beforeSSH next.

[-] CV1-S1 actualmulti-host/sessionexpansionvalidated; reportroletypo remains historicalqualityevidence. Per-turnnewstateclear/created-atordering/structuredreport+QArelationships implemented,18focusedtests passed. Report correlation semantics now use evidence appropriate to telemetry; no cross-host process-parent prerequisite. Fullregression before SQL next.


## CV1 aggregation contract checkpoint — 2026-11-26
DATA-02/03, CASE-03, WEB-05: saved query results API exposes original aggregation buckets and total_candidates on demand; SavedQuery displays aggregation response instead of implying no data from zero hit rows. Reuses execution scanner and existing result endpoint. Backend targeted tests: 18 passed. Frontend tests: 27 passed; initial TypeScript build failed on unknown query.size, corrected with object/property narrowing. Production build and runtime UI verification pending; no new model call. Next: verify build, deploy existing web service, inspect real aggregation, then purpose-logged SQL experiment.


## CV1 SQL artifact fidelity and performance repair — 2026-11-26
[-] DATA-02/04, INV-04/07, WEB-02/07: after SQL1 terminal, removed silent30MB business artifact omission; reused atomic read/write with per-file reentrant lock so unrelated Case files proceed. Existing scan semantics retained, timestamps parsed once and impossible groups skipped; empty/aggregate followup keeps unchanged deterministic assessment and still persists model findings. Existing graph/provider/controls unchanged. Regression and real saved replay/API/browser timing pending; no further model call until technical checks pass. SQL report originally7819 vs saved14458 events is preserved as evidence, not regenerated.

CV1 catalog profile: warm list_cases in container3.777s, 1954stat calls3.223s. Reused os.walk/scandir directory metadata instead of repeated Path.is_dir/is_file/stat over every file. Artifact names and nested legacy/turn discovery semantics retained; no TTL or source/Case limit. Regression and post-restart timing pending. HTTP client construction hypothesis rejected by measurement (26constructors0.182s), no client/security changes made.


CV1 INV-01/WEB-06/DATA-05 scope precision: InvestigationStart.local previously truncated existing scope to minutes; same-minute raw-only continuation became equal start/end and could not preserve recorded milliseconds. Existing datetime-local inputs now expose step0.001 and retain local ISO milliseconds. Same API/timezone conversion/validation reused; no new range limit. Frontend tests/build and exact browser input/UTC verification pending before raw-only experiment.


CV1 INV-07/CASE-03 actual TI provenance repair after RAW1 terminal: llm.generate_ai_analysis no longer fabricates zero scores for absent/skipped/failed VirusTotal/AbuseIPDB lookups; existing source note/private-IP/status/actual zero retained. Triage signature descriptions no longer mislabeled as Suricata; absent process/URI preview described as missing sample. nodes report label now IOC/seed under investigation because no-IOC hunting can infer a working seed. Existing enrichment selection/provider and original reports unchanged. New offline formatter regression pending; no raw rerun needed.

CV1 QA-02/03, WEB-05: after actual Q1 duplicate-link defect, _validate_citations preserves the exact validated requested document ref rather than group refs[0]. Scope/citation acceptance behavior retained; offline group multi-ref/duplicate/unknown regression pending, then distinct follow-up report. Original Q1 answer/report artifacts preserved.


## Final validation boundary — owner instruction
No further Investigation launches or architecture/features. Q1/Q2 Case QA complete; Q3 Global actualWeb failed client45s timeout, not a pass. Existing backend model wait60s starts after catalog retrieval, nginx120s; frontend QA path incorrectly used ordinary45s. Reuse existing natural/model110s request wait for Global/Case ask only, preserving ordinary reads45s; no model/provider/budget/investigation-limit changes. Regression pending. Do not interrupt the current backend process or start overlapping QA; investigate/drain existing request before at most one justified aggregate Global regression. No new telemetry/chart/features in final phase.


[-] 2026-11-26 — Network source attribution audit: actual saved Zeek/Suricata confirmed; SQL catalog contains1096 undecoded firewall filterlog records under null dataset/decoder. Assessment-only Web provenance and firewall source naming remain incomplete. Evidence/next action: SOC_AGENT_CODEX_PROMPTS/tracking/NETWORK_SOURCE_AUDIT.md (external tracking pack); no production code or historical report changed, no new model call.


## Source attribution repair completed — 2026-11-26
REUSED saved event references, assessment, streaming raw reader, existing graph/table/filters and provider. Added source_provenance in evidence.py; assess_evidence preserves source descriptors. web_api.artifact_sync returns compact evidenceSources for all saved refs even beyond500 raw preview; session reads only exact matching run cache (identity verified), never a different turn. normalizeSnapshot labels sensor dataset/Windows provider/firewall filterlog and explicitly marks unknown legacy source; source coverage badges on all result tabs, per-source evidence filter buttons and network-edge provenance. Counts explicitly document refs, not unique flows or findings. No historical artifacts rewritten. Web read_json removed leftover30MB cap that prevented opening actual36.95MB SQL context.
Tests: frontend31PASS + production/Docker build; backend377PASS before last large-context regression; web API8PASS after that regression, full backend final rerun needs log reconciliation after turn interruption. Actual deployed APIs SQL/SSH/RAW HTTP200 in NETWORK_SOURCE_FIX_RUNTIME.json. Actual browser RAW Zeekconn6/dns6; DNS filter6matching; SSH source panel simultaneouslyWindows98/Suricataflow2/Zeeksoftware2/Linux/auth/mail; consoleerrors[]. No Investigation/model launched. Final UI acceptance does not imply Investigation quality fully verified.
Files/functions: orchestrator/evidence.py(source_provenance,assess_evidence); orchestrator/web_api.py(read_json,artifact_sync,session); web/src/data/normalize.ts(sourceName,normalizeSnapshot); web/src/live/LiveWorkspace.tsx(EvidenceTable,LiveWorkspace); web/src/features/AttackPath.tsx; tests/test_web_api.py; web/tests/live.test.mjs.
Next: owner-requested content VI/EN mode with headings unchanged, and reopened Query Agent retrieval/multi-turn correctness. No new Investigation. Query QA validation authorization renewed by latest request; avoid repeated tiny model checks, use combined scenario.


## QA retrieval + content language repair — 2026-11-26, IN_PROGRESS
Owner real conversation reopened QA-01/02/03/04, WEB-03/05/07, CASE-02/04, REP-02 acceptance; keep PARTIAL until actual output reviewed. Existing Case Query Agent/model/store/reader reused. Global answer_global now performs explicit saved-data selection/read phase before answering; if selection is malformed, balanced saved-content previews replace metadata-only fallback. read_saved_rows supports literal alternatives, global per-case pages prevent one large case monopolizing a multi-case read; all data remains accessible. Existing build_bundle now accepts requested kinds and reuses streaming query metadata, avoiding loading every raw query result for report/DSL-only questions. Reports/findings/leads/turns/relationships retained; no newAgent/database/SIEMqueries. Actual read operations/totals/case IDs returned for diagnosis and conversational context. Catalog exposes createdAt/latestTurnAt from investigation lifecycle, latest selection never uses filemtime. Prompt explains behavior/Agent findings/assessment/evidence/queries and distinguishes report claims. GlobalCaseQuery keeps scope-separated sessionStorage conversation and sends retrieval context with history; citations show owning case title and existing case links.
ContentLanguageProvider/ContentText add Original/TiengViet display modes, headings and technical/raw/DSL remain unchanged. Batched translation only on explicit button through existing provider, no polling model calls; cached in browser memory, original artifacts/downloads unchanged. New web/content-language route uses existing backend/provider, not new service/agent. content_language.translate_content protects markdown headings/code/IDs/numbers and reports format errors without replacing original. Applied to explanatory prose in Overview, Cases/findings/leads/queries, Investigation summary/findings/report/gaps, Query answers, History/Workflow and reports Markdown; HTML report iframe remains original. Current build/test passed31frontend/build; focused backend39PASS before kind-loader refinement and31PASS after; final full suite in progress. Actual QA/translation validation still pending; no new Investigation allowed.
Next: verify deployed source/bundle, one combined live Global question + contextual follow-up, one UItranslation roundtrip (not repeated per sentence), compare citations/answers and original report hashes; then final docs/regression/handoff.


QA repair live Q5: actual aggregate request returned503 TimeoutError after109.56s;48 originalreport hashesunchanged. Two modelHTTP200 observed, second at12:41:58UTC after response deadline12:41:50UTC; returned businessreadplan unavailable, no claim of answerquality. No process interrupted; waited for finalmodel response/idleCPU before subsequentPython edits. Coldcatalog ~47s inferred from total107.47s minus existing60s answer wait; exact requeststage timing unavailable. Reused same-file lock to single-flight concurrent summary construction, kind-aware bundle reader avoids unused raw results, firstread now uses honest paged previews ratherthan oversized full grouped observations; _prompt preview references first3 withfull referenceCount andallrefs accessible through savedreader. Exact query-only DSL pages remainfull. Offline42PASS. No timeoutincrease, no investigationlimit orscenario-specific logic added. Need one justified combined retry after source/runtime sync; preserve Q5failure.


QA repair checkpoint: Q5B also503/66.39s,48originalreporthashesunchanged. Preservefailure. FrontendOriginal/VI/Original actualWeboverview roundtrip successful; headings/counts unchanged,consoleerrors[]; APItranslation is onebatch explicitclick, notpolling. Found additional quadratic lookup mergingreadpages; replaced with(kind,refs) positionindex, 42focusedPASS before currentmerge and30QA-focusedPASS after. Added businessreadstart/completion elapsed logs (selectors/counts only, no private reasoning). Canonical plural read-kind aliases supported; initialkindnames explicit. Preview groupedobservations/refarrays now showcounts whileexactfullsaveddata remains accessible. Q&A API60s timeout was shorter than configuredprovider90s; existing Case/Global/translation wait alignedto90s, frontendexisting110s/nginx120s retained. No investigationlimits altered. Backendrestarted after finishedHTTPresponses/noactiveInvestigation; watcherhadearlierreportedCannotallocatememory, so sourcehashalone didnotprove loadedcode. Nextvalidate actualbusinessreadtimings/citations in response, sourcebundleparity and nohistoricalwrites. Do notrunnewInvestigations.


# FINAL CHECKPOINT — 2026-11-26T20:39:52+07:00

Status: READY_FOR_OWNER_REVIEW. Đóng đợt triển khai; không tuyên bố toàn bộ41REQ đã được nghiệm thu.

- Đã hoàn tất sửa source attribution, large readers, Case/Global retrieval phases, semantic scope/chronology, query actual source descriptors và Original/VI display mode trên kiến trúc cũ. Cùng Agent/framework/model/provider/Case Store/services được reuse. Mapping file/function/API: CHANGE_MAP.md và FINAL_SOURCE_CHANGE_MAP.json.
- Sáu CV1 giữ nguyên; không Investigation mới. Q5/Q5B timeout và Q6 wrong-latest được giữ lại. Q5C có narrative/findings/queries,31refs resolve; Q6B đúng latest trong IOC,8queries/9refs resolve. result_sources được thêm sau Q6B; offline/deployed read-only proof, không rerun model để sửa lời văn.
- Final backend388PASS/4skip/19subtests; frontend31PASS + production/Docker build; docs drift6PASS; gitdiffcheckPASS. Runtime Indexer/Managertrue;30orchestrator modules và7bundlefiles parity. RAW report download SHA256match. Browser source badges/filter, VI roundtrip và scope conversation error persistence qua navigation/reload đã kiểm tra.
-41/41REQ giữ đầy đủ: {'VERIFIED': 22, 'TESTED_PARTIAL': 18, 'BLOCKED': 1}. Những mục partial/blocked có lý do trong REMAINING_ISSUES.md; không đổi VERIFIED chỉ dựa vào testcount hoặc HTTPsuccess.
- Không đổiconfig/model/rules/history/dependencies;48originalMD/HTMLhashes giữ qua QA. Không commit/push/reset; report_old preserved.
- Final Handoff: FINAL_HANDOFF.md; scenario comparison: FINAL_SCENARIO_MATRIX.md; test/runtime/diff artifacts đã liên kết.

Next Action: OWNER REVIEW ONLY. Không có AI request, Investigation, retry, phase hoặc test expansion được lên lịch tự động. Chỉ tiếp tục khi có chỉ đạo mới.


## Targeted stabilization — 26/11/2026, IN_PROGRESS
Scope only FIX-01, FIX-02, FIX-08, FIX-05, FIX-06, in that order. No Investigation/new live Q&A/model calls; FIX-03/04/07/09 deferred. Thread search:54idle/6interrupted/1error, no busy runs. Read-only baseline R1 andRAW recorded-session endpoints both503 BlockingError; actual browser History→recordedrun reproduced same error. STAB_BASELINE_SESSION.json. Source suspects synchronous safe_file/read_json/raw_events inside async session after runtime state retrieval; exact blocking operation still being traced. Plan: correct boundary; exact identity saved/runtime resolution using existing CaseStore; measure payload/latency and remove duplicated raw transmission without losing access; then scoped/allturn QA and actualsource proof. Preserve41REQ and previoushandoff/report artifacts; no config/model/rules/architecture changes.


## STAB checkpoint — FIX-01/02/08 implementation; FIX-05/06 offline validation in progress
Confirmed root: web_api.session -> safe_file -> Path.resolve -> os.path.abspath on async event loop, intercepted by installed blockbuster. Trace STAB_BLOCKING_TRACE.txt. _session_response moved to asyncio.to_thread; same R1 API now HTTP200, 23 finding groups, exact run (baseline503). No blocker disabled.
Shared saved_snapshot uses exact recorded thread/run via case_store.recorded_run_directory; one common saved adapter serves artifacts and session, including runtime-unavailable exact identity. Corrupt context leaves standalone assessment/queries/raw/report modules readable with explicit availability. Saved lifecycle and actual runtime status remain separate. No report-to-completed inference. Frontend saved-backed sessions reuse artifact ID for pagination/export.
FIX-08 baseline STAB_BASELINE_PAYLOAD.json: SQL artifact70752432bytes/14.859s; small337659/2.141s; multi root16593750/6.984s. Intermediate after measurements are provisional (autoreload and one transient503 during edit); final clean benchmark required. Initial payload now metadata-only queries, single standalone assessment, no embedded triage/result duplicates. Full raw/query pages/export retained. Summary/get_case reuse assessment and avoid repeated triage/context reads where standalone execution/report owns data.
FIX-05 rows retain per-turn identity for processes/auth/connections/events, including same document in multiple turns. Exact turn_ids/turn_directories/run_ids selectors, assessment/timeline saved rows, qualified multi-turn refs, turn-aware context merge. Case answer starts with explanatory metadata/content, reads event detail on demand through same saved reader; no raw-all initial model prompt. Global per-case paging/semantic scope/chronology/conversation reused. Read original Q1/Q2/Q4/Q5/Q6 artifacts; Q4 omission was retrieval/context deficiency, Q6 wrong scope, Q6B purpose/source conflation, not absent store.
FIX-06 SavedQuery displays actual result_sources independently of purpose/DSL and qualifies partial/aggregation/unknown provenance. Existing source_provenance/execution_metadata reused. No live model validation; quality remains TESTED_PARTIAL.
Evidence: focused47backendPASS; frontend31PASS; TS/VitebuildPASS. Full regression running. No new Investigation/LLM calls; no commit/push/config/model/Wazuh changes. Next: actual saved multi-case/turn/source offline review, clean runtime benchmarks, browser matrix/parity, final tracker/handoff.


## FINAL STAB CHECKPOINT — STOP FOR OWNER REVIEW
Scope FIX-01/02/08/05/06 implemented and deployed; final technical validation completed. FIX-01 VERIFIED; FIX-02/08/05/06 TESTED_PARTIAL for the limits documented in STAB_FINAL_HANDOFF.md. Original41requirement IDs/statuses retained, reviewed individually in STAB_REQUIREMENT_REVIEW.json; no business-quality promotion from unit/offline tests.
Backend394PASS/4skip/19subtests; frontend31PASS; TS/Vite/DockerbuildPASS; docdrift6PASS; diffcheckPASS. Docker source parity30backendmodules/7bundles;50historicalreporthashes unchanged, no savedqueryfile missing. Same failing R1/RAW nowHTTP200 with exact identities and populated findings/evidence. Browser History/Case/directURL/refresh/reload/SwitchSession/all7tabs checked; actual query95f32121 source displayWindows3+4, RAWZeekconn6/DNS6.
Root cause session -> safe_file -> resolve/abspath on async loop. Shared exact saved snapshot adapter and worker boundaries; lazy checkpoint retrieval; metadata-only initialquerypayload, oneassessment, source descriptors; exactturn/runselectors, turn-qualifiedrefs andbalanced mixed-kind pagination. Reused existing graph/model/JSONstore/readers/cache/components; no newAgent/service/database/guardrails, no model/config/Wazuhrule changes. No Investigation or liveLLM/Q&A in thisround; no commit/push.
PayloadSQL70,752,432 ->20,745,266bytes; all14,458rawretained. Catalog36.728scold/12.102swarm in finalsample under concurrent read/testload; not a general performancePASS. Preserve intermediate measurements separately. Actual protocol replay2cases/3turns/24validcitations is injected modelcontract only, not reasoning acceptance.
Next Action: NONE AUTOMATIC. Owner reviews STAB_FINAL_HANDOFF.md, remaining issues and diff. Any live model validation requires owner's later decision; proposed inputs/criteria in handoff. Do not restart phases or run AI after this checkpoint.

[-] WEB-PERF RC16 2026-11-28: saved terminal Case detail avoids runtime calls; query refs collected in one metadata pass; unused triage copy skipped. Detail polling only for running Cases; stale requests aborted. Saved Case/artifact routes disable unrelated live loaders and artifact polling; stable snapshot identity across tabs. No historical evidence reduced. Backend 23 tests and frontend 31 tests passed; final browser acceptance evidence in D:/D/TLCN/THESIS_EVIDENCE_3_3_2_AND_3_4/performance. P04 contract remains paused.
WEB-PERF verification 2026-11-28: backend36passed, frontend31passed, builds deployed; four saved Cases preserve complete detail payloads and open successfully in registered trials. RC16 TESTED, not VERIFIED: initial intermittent timeout not reproduced and residual outlier documented. Thesis handoff10/11figures; 3.66 screenshot MISSING. Overall NOT COMPLETE; P04 remains paused.

[-] WEB-V2 2026-11-28: RC17 recorded terminal run bypasses unnecessary runtime list; RC18 incremental graph reference membership preserves ordering/data and reduces SQL snapshot normalization from ~4.2s to ~64ms in fixture benchmark; RC19 route-scoped global loaders remove automatic SIEM search and stop terminal snapshot polling while running sessions keep polling; RC20 neutral saved-Finding display title reuses existing title contract, identities/reports untouched. Summary/category optional API/persistence and real Query Agent inference require user approval and are not deployed. Evidence D:/D/TLCN/WEB_PERFORMANCE_V2. Full browser matrix/runtime acceptance in progress; prior thesis completion paused.
[-] V2.1 approved presentation checkpoint: run-scoped JSON metadata/API/Web implemented; four historical pilot provider responses preserved, evidence-reviewed corrections persisted. Existing Report synthesis emits presentation in same call; offline adapter→report hook→store/API verified. 96 backend +35 frontend PASS, Docker web build/nginx PASS, same backend restarted after checkpoint backup. 714 historical files unchanged,4case.json added. Final browser unavailable; Catalog1.752s and SQLi recorded median5.060s miss targets. Unexpected background POST /web/query observed (source unverified), no zero-live-traffic claim. NOT COMPLETE. Evidence D:/D/TLCN/WEB_PERFORMANCE_V2; central Ledger RC20–24 governs acceptance. No new inference budget remains; do not rerun pilot without further approval.
