# Mục Lục & Cẩm Nang Điều Hướng Tài Liệu Kỹ Thuật SOC Agent
*(SOC Incident Response Multi-Agent Orchestrator — Technical Documentation)*

Tài liệu kỹ thuật của dự án **SOC Agent** được chuẩn hóa theo mô hình kiến trúc tài liệu quốc tế **Diátaxis Documentation Framework**, phân định rõ ràng giữa Hướng dẫn thực hành (Guides), Bản thiết kế (Architecture), Kiểm thử đánh giá (Evaluation) và Lưu trữ lịch sử (Archive).

> [!NOTE]
> Toàn bộ Hồ sơ Luận văn học thuật Word (`Nhom3.docx`, `thesis_office/`) và Bảng đáp án chuẩn ground-truth.md (workspace baocao bên ngoài; chưa có trong checkout này) được quản lý tập trung độc lập tại workspace **`baocao/`** nhằm đảm bảo nguyên tắc Single Source of Truth.

---

## 🗺️ Sơ Đồ Cấu Trúc Tài Liệu Kỹ Thuật (`docs/`)

```text
docs/
├── PROGRESS.md          # [PROGRESS: Sổ theo dõi tiến độ & đồng bộ tính năng]
├── guides/              # [HOW-TO GUIDES: Hướng dẫn thực hành từng bước]
│   ├── 01_setup_doppler_docker.md   # Thiết lập Doppler, API Key và Docker Compose
│   ├── 02_studio_interactive_ui.md  # Thao tác 4 chế độ trên LangGraph Studio UI
│   ├── 03_wazuh_offline_mode.md     # Điều tra log xuất ngoại tuyến (Wazuh Offline)
│   └── 04_wazuh_live_cluster.md     # Kết nối live cụm Wazuh Docker SIEM
│
├── architecture/        # [ARCHITECTURE: Bản thiết kế kiến trúc hệ thống]
│   ├── SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md # Cẩm nang vận hành v3 (Re-Triage Loop)
│   ├── agent-workflow.md                        # Kiến trúc đồ thị StateGraph 6 bước
│   ├── DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH... # Đề xuất nâng cấp kiến trúc v2 -> v3
│   └── CODEBASE_SKILLS_ASSESSMENT_...           # Khảo sát schema và độ tương thích
│
├── evaluation/          # [EVALUATION: Đánh giá thực nghiệm & Tiêu chí nghiệm thu]
│   ├── evaluation_framework.md      # Khung 4 trụ cột đánh giá toán học (Latency, Acc, Verif, Cost)
│   ├── lab_scenarios_truth.md       # Tóm tắt 3 kịch bản thực nghiệm và mốc thời gian log
│   ├── INVESTIGATION_GUIDE.md       # Cẩm nang điều tra dựa trên bằng chứng viễn trắc
│   └── WAZUH_PHISHING_MANUAL.md     # Sổ tay câu truy vấn OpenSearch DQL/Lucene
│
├── references/          # [REFERENCES: Tài liệu tham chiếu dữ liệu]
│   └── TELEMETRY_DATASETS.md        # Danh mục 7 nguồn log chuẩn (Mordor, Zeek, EVTX...)
│
└── archive/             # [HISTORICAL ARCHIVE: Lưu trữ lịch sử phát triển]
    ├── legacy_pi/           # Cấu hình Pi framework cũ
    ├── old_design/          # Thiết kế sơ khai ngày 29/10 và workflow thô
    ├── completed_plans/     # Toàn bộ kế hoạch kỹ thuật đã nghiệm thu xong
    └── historical_reviews/  # Các bài đánh giá lượt chạy thử nghiệm cũ
```

---

## 📌 0. Theo Dõi Tiến Độ & Quy Tắc Đồng Bộ

* 📋 [**`PROGRESS.md`**](PROGRESS.md): Sổ theo dõi tiến độ tổng thể của dự án, ghi nhận trạng thái từng tính năng, ngày cập nhật và bằng chứng kiểm thử.
* 🤖 [**`doc_sync.md`**](../.agents/rules/doc_sync.md): Quy tắc bắt buộc đối với AI Agent và Developer khi thay đổi code phải cập nhật tài liệu tương ứng.

---

## 📚 1. Hướng Dẫn Thực Hành Nhanh (`docs/guides/`)

Dành cho người vận hành, kỹ sư và chuyên viên SOC muốn triển khai hệ thống:

| Tài liệu | Tóm tắt nội dung |
| :--- | :--- |
| [**`01_setup_doppler_docker.md`**](guides/01_setup_doppler_docker.md) | Cài đặt Doppler CLI, đồng bộ API Key an toàn và chạy Docker Compose. |
| [**`02_studio_interactive_ui.md`**](guides/02_studio_interactive_ui.md) | Hướng dẫn thao tác giao diện Studio cổng 2024, cách nhập input cho cả 4 chế độ. |
| [**`03_wazuh_offline_mode.md`**](guides/03_wazuh_offline_mode.md) | Cách nạp và điều tra log export SIEM (`ossec-alerts-13.json`) không cần mạng. |
| [**`04_wazuh_live_cluster.md`**](guides/04_wazuh_live_cluster.md) | Cấu hình mạng Docker bridge kết nối live với cụm Wazuh Indexer và Manager. |

---

## 🏛️ 2. Thiết Kế Kiến Trúc Hệ Thống (`docs/architecture/`)

Dành cho các nhà nghiên cứu và phát triển muốn hiểu sâu về thuật toán:

| Tài liệu | Tóm tắt nội dung |
| :--- | :--- |
| [**`SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md`**](architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md) | **Cẩm nang kiến trúc v3.0**: Cơ chế State Machine Re-Triage Loop, Adaptive Tiering (3 Tier), 4 điểm chạm LLM và quy trình khớp SOP Playbook. |
| [**`agent-workflow.md`**](architecture/agent-workflow.md) | Sơ đồ luồng dữ liệu 5 tầng và cơ chế Fan-out phân tích Host/Network song song. |
| [**`DE_XUAT_KIEN_TRUC_...`**](architecture/DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH_VA_WAZUH_QUERY_SKILL.md) | Cơ sở lý luận khoa học đối chiếu với luận văn tốt nghiệp. |

---

## 📊 3. Khung Đánh Giá Thực Nghiệm (`docs/evaluation/`)

Dành cho người chấm điểm, kiểm thử và đối soát kết quả:

| Tài liệu | Tóm tắt nội dung |
| :--- | :--- |
| [**`evaluation_framework.md`**](evaluation/evaluation_framework.md) | Công thức toán học và tiêu chuẩn nghiệm thu cho 4 Trụ cột đánh giá Agent. |
| [**`lab_scenarios_truth.md`**](evaluation/lab_scenarios_truth.md) | Tóm tắt diễn biến 3 kịch bản tấn công và 2 làn sóng thời gian trong log ngày 13/11. |
| [**`INVESTIGATION_GUIDE.md`**](evaluation/INVESTIGATION_GUIDE.md) | Quy chuẩn 10 bước điều tra, giới hạn bằng chứng và bảng loại trừ báo động giả. |
| [**`WAZUH_PHISHING_MANUAL.md`**](evaluation/WAZUH_PHISHING_MANUAL.md) | Sổ tay câu lệnh DQL/Lucene phục vụ kiểm tra đối chứng trên Wazuh Discover. |
| **`ground-truth.md`** (workspace baocao bên ngoài; chưa có trong checkout này) | **Bảng Đáp Án Chuẩn Tuyệt Đối** (Nguồn sự thật duy nhất tại `baocao/`). |

---

## 📦 4. Kho Lưu Trữ Lịch Sử (`docs/archive/`)

Dành cho việc tra cứu nguồn gốc và lịch sử tiến hóa của dự án:
- `archive/completed_plans/`: Lưu trữ các kế hoạch chuyển đổi LangGraph và tích hợp Studio đã hoàn thành 100%.
- `archive/historical_reviews/`: Các bài đánh giá lượt chạy thử nghiệm cũ trước đây.
- `archive/legacy_pi/`: Cấu hình Pi framework từ giai đoạn đầu đề tài.
- `archive/old_design/`: Bản phác thảo thiết kế sơ khai ngày 29/10/2026.
