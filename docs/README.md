# Mục Lục & Hướng Dẫn Điều Hướng Tài Liệu SOC Agent
*(SOC Incident Response Multi-Agent Orchestrator Documentation)*

Tài liệu dự án **SOC Agent** được tổ chức thành các phân vùng chuyên biệt tương ứng với từng giai đoạn nghiên cứu, thiết kế kiến trúc, kế hoạch kỹ thuật, báo cáo tiến độ và tài liệu học thuật.

---

## 🗺️ Sơ Đồ Cấu Trúc Thư Mục `docs/`

```text
docs/
├── folder_design_29_10.md # Bản thiết kế cấu trúc thư mục & bản đồ codebase (29/10/2026)
├── architecture/       # Kiến trúc hệ thống, đặc tả StateGraph & cẩm nang vận hành
├── plans/              # Kế hoạch kỹ thuật chi tiết & Lộ trình nâng cấp
├── reports/            # Báo cáo tiến độ ngày & nghiệm thu các giai đoạn
├── references/         # Nguồn dữ liệu Telemetry chuẩn & Dataset mẫu
├── thesis_office/      # Văn bản học thuật Word (.docx) của đề tài / luận văn
└── archive/            # Lưu trữ thiết kế & mã nguồn mô hình cũ (Pi framework)
```

---

## 🏛️ 1. Kiến Trúc & Thiết Kế Kỹ Thuật (`docs/architecture/`)

Khu vực lưu trữ các tài liệu kiến trúc sống (Living Architecture Specifications) của hệ thống:

| Tài liệu | Tóm tắt nội dung cốt lõi |
| :--- | :--- |
| [**`SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md`**](architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md) | **Cẩm nang vận hành toàn diện v2**: Chi tiết luồng điều phối Adaptive Tiered StateGraph (3 Tier), 4 điểm chạm LLM có kiểm soát (Neuro-symbolic), và bộ công cụ OpenSearch DSL an toàn. |
| [**`DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH_VA_WAZUH_QUERY_SKILL.md`**](architecture/DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH_VA_WAZUH_QUERY_SKILL.md) | **Bản đề xuất nâng cấp kiến trúc**: Cơ sở khoa học đối chiếu với luận văn, giải pháp phân nhánh điều tra động và thiết kế skill sinh truy vấn OpenSearch DSL. |
| [**`agent-workflow.md`**](architecture/agent-workflow.md) | **Kiến trúc & Quy trình hoạt động**: Báo cáo tổng thể phân tích 5 tầng chức năng của hệ thống (Input, State, Execution, Forensics/LLM) và đồ thị StateGraph 6 bước. |
| [**`CODEBASE_SKILLS_ASSESSMENT_AND_WAZUH_COMPATIBILITY.md`**](architecture/CODEBASE_SKILLS_ASSESSMENT_AND_WAZUH_COMPATIBILITY.md) | **Khảo sát Codebase & Wazuh Schema**: Đánh giá năng lực đọc log JSON chuẩn Wazuh, phân định ranh giới kiến trúc (SOC Agent 100% thuần JSON) và chỉ ra 3 điểm nghẽn kỹ thuật. |

---

## 📋 2. Kế Hoạch Kỹ Thuật & Lộ Trình Triển Khai (`docs/plans/`)

Kế hoạch chi tiết phân rã nhiệm vụ (Task Breakdown) cho các kỹ sư phát triển:

| Tài liệu | Tóm tắt nội dung cốt lõi |
| :--- | :--- |
| [**`KE_HOACH_CHI_TIET.md`**](plans/KE_HOACH_CHI_TIET.md) | **Kế hoạch kỹ thuật chi tiết v2.0.0**: 6 Task dọc (Vertical Slices) nâng cấp codebase xử lý Wazuh Standard JSON, tuân thủ nguyên tắc Anti-Rewrite và kiểm thử sandbox. |
| [**`KE_HOACH_LANGSMITH_VA_STUDIO_3MODE.md`**](plans/KE_HOACH_LANGSMITH_VA_STUDIO_3MODE.md) | **Kế hoạch quan sát & Tương tác Studio**: Tích hợp LangSmith Observability Fail-Safe và Dropdown 3 Mode (`botsv1_offline`, `wazuh_live`, `benchmark`) trên LangGraph Studio. |
| [**`PLAN_LANGGRAPH_MIGRATION.md`**](plans/PLAN_LANGGRAPH_MIGRATION.md) | **Kế hoạch chuyển đổi Orchestrator**: Lộ trình thay thế tầng điều phối từ Pi Framework sang LangGraph StateGraph, bảo toàn 100% mã nguồn nghiệp vụ `skills/`. |
| [**`PLAN_TELEMETRY_STANDARDIZATION_AND_INGESTION.md`**](plans/PLAN_TELEMETRY_STANDARDIZATION_AND_INGESTION.md) | **Kế hoạch chuẩn hóa Telemetry**: Quy trình chuẩn hóa log thô đa nguồn sang Wazuh Document JSON và lộ trình kết nối live cụm Wazuh SIEM. |

---

## 📊 3. Báo Cáo Tiến Độ & Nghiệm Thu Giai Đoạn (`docs/reports/`)

Nhật ký thực thi và các biên bản nghiệm thu giai đoạn của đề tài:

| Tài liệu | Tóm tắt nội dung cốt lõi |
| :--- | :--- |
| [**`BAO_CAO_TIEN_DO_27_10.md`**](reports/BAO_CAO_TIEN_DO_27_10.md) | **Báo cáo ngày 27/10/2026**: Tóm tắt bước ngoặt phân định kiến trúc thuần JSON, nâng cấp skill không rewrite, và kiểm toán đối chiếu mã nguồn. |
| [**`GIAIDOAN1_REPORT.md`**](reports/GIAIDOAN1_REPORT.md) | **Báo cáo nghiệm thu Giai đoạn 1**: Nghiệm thu chuyển đổi thành công sang LangGraph StateGraph, xác minh pipeline và giao diện LangGraph Studio. |
| [**`GIAIDOAN2_REPORT.md`**](reports/GIAIDOAN2_REPORT.md) | **Báo cáo nghiệm thu Giai đoạn 2**: Nghiệm thu đóng gói container Docker (`soc-agent` server và `soc-cli` headless runner) với thời gian phân tích tối ưu. |

---

## 🔍 4. Dữ Liệu Tham Chiếu & Dataset Telemetry (`docs/references/`)

Kho tài liệu phục vụ đối chiếu dữ liệu mẫu và kiểm thử:

| Tài liệu | Tóm tắt nội dung cốt lõi |
| :--- | :--- |
| [**`TELEMETRY_DATASETS.md`**](references/TELEMETRY_DATASETS.md) | **Danh mục Telemetry Datasets**: 7 nguồn log chuẩn (OTRF Mordor, EVTX-ATTACK-SAMPLES, Zeek CTU-13, BOTSv1/v2, pfSense, Wazuh Ruleset) đã kiểm tra liên kết HTTP 200 OK. |

---

## 🎓 5. Hồ Sơ Luận Văn & Báo Cáo Office (`docs/thesis_office/`)

Tài liệu văn bản Word gốc phục vụ đồ án / luận văn tốt nghiệp:

| Tài liệu | Tóm tắt nội dung cốt lõi |
| :--- | :--- |
| [**`Baocaotiendo1.docx`**](thesis_office/Baocaotiendo1.docx) | **Báo cáo tiến độ 1**: Luận văn nghiên cứu gốc (Mục 1.4 & 1.5 làm căn cứ khoa học thiết kế StateGraph và vai trò LLM). |
| [**`tai_lieu_chi_tiet.docx`**](thesis_office/tai_lieu_chi_tiet.docx) | **Tài liệu chi tiết**: Bản thuyết minh kỹ thuật chi tiết của đề tài. |

---

## 📦 6. Tài Liệu Di Sản Lưu Trữ (`docs/archive/`)

Kho lưu trữ phục vụ việc tra cứu lịch sử phát triển:

- [**`archive/legacy_pi/`**](archive/legacy_pi/AGENT.md): Cấu hình agent, prompt và chain theo chuẩn Pi framework cũ.
- [**`archive/old_design/`**](archive/old_design/README.md): Hồ sơ thiết kế kỹ thuật và mã giả toán học của 6 skill ban đầu trước khi nâng cấp.
