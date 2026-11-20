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
| **11** | **Ground Truth SSOT** | Xây dựng bộ đáp án chuẩn 3 kịch bản Wazuh Lab tại `baocao/ground-truth.md` | **Hoàn thành** | 2026-11-20 | Đối soát file export log SIEM thực tế | [baocao/ground-truth.md](../../baocao/ground-truth.md) |
| **12** | **Doc Drift CI Check** | Bộ kiểm thử tự động `tests/test_doc_drift.py` và quy tắc `.agents/rules/doc_sync.md` | **Hoàn thành** | 2026-11-20 | `tests/test_doc_drift.py` | [.agents/rules/doc_sync.md](../.agents/rules/doc_sync.md) |

---

## 🔄 Lịch Sử Cập Nhật (Changelog)

### [2026-11-20] - Chuẩn hóa Tài liệu & Cơ chế Đồng bộ Tự động (Phase 1 & Phase 2)
* **Tách biệt Không gian làm việc**: Toàn bộ file Word học thuật (`Nhom3.docx`, `thesis_office/`) được chuyển sang `baocao/`. Repository `soc-agent/` thuần túy chứa code kỹ thuật.
* **Cấu trúc Diátaxis**: Thiết lập 4 thư mục chính trong `docs/`: `guides/`, `evaluation/`, `architecture/`, `references/`, kèm kho lưu trữ `archive/`.
* **Cập nhật README**: Bổ sung đầy đủ 4 chế độ điều tra (`benchmark`, `botsv1_offline`, `wazuh_offline`, `wazuh_live`) kèm JSON payload mẫu.
* **Tự động hóa Đồng bộ**: Thêm kiểm thử `tests/test_doc_drift.py` và quy tắc `.agents/rules/doc_sync.md` để đảm bảo tài liệu không bị lệch pha với mã nguồn trong tương lai.
