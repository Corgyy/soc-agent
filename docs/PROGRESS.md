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
