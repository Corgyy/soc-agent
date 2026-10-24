# KẾ HOẠCH CHI TIẾT: CHUYỂN ĐỔI SOC-AGENT SANG LANGGRAPH
**Dự án:** Network Incident Response Orchestrator (Đề tài: Hỗ trợ truy vấn trên SIEM có sử dụng AI Agent)  
**Mục tiêu trọng tâm:** Chuyển đổi tầng điều phối từ Pi Framework sang **LangGraph StateGraph**.  
**Nguyên tắc cốt lõi:**
1. **BẢO TỒN NGUYÊN VẸN 100% CÁC SKILL TRONG `skills/`:** Tuyệt đối KHÔNG viết lại, KHÔNG rút gọn hay cắt bớt tính năng của các script nghiệp vụ hiện có (`triage_alerts.py`, `analyze_recon.py`, `collect_logs.py`, `analyze_network.py`, `correlation_analyzer.py`). LangGraph chỉ đóng vai trò là tầng điều phối (Orchestrator Adapter) thay cho Pi.
2. **TUYỆT ĐỐI KHÔNG SỬ DỤNG LỆNH GIT** trong toàn bộ quá trình.

---

## 1. PHÂN KỲ DỰ ÁN (PROJECT PHASING)

* **GIAI ĐOẠN 1 (ĐÃ HOÀN THÀNH): Chuyển đổi Orchestrator sang LangGraph StateGraph**
  - Chuẩn hóa toàn bộ mã nguồn nghiệp vụ trong [skills/](file:///c:/Users/mcbao/Desktop/soc-agent/skills/).
  - Xây dựng đồ thị trạng thái LangGraph (`StateGraph`) điều phối đúng 6 giai đoạn điều tra theo SOP của dự án (Triage $\rightarrow$ Initial Recon $\rightarrow$ Parallel Collection $\rightarrow$ Correlation $\rightarrow$ Pivot Recon $\rightarrow$ Reporting).
  - Từng Node trong LangGraph chỉ làm nhiệm vụ: Lấy tham số từ `CaseState` $\rightarrow$ Kích hoạt script skill nguyên bản $\rightarrow$ Thu nạp kết quả JSON vào `CaseState` $\rightarrow$ Ghi vết `verification_chain`.
  - Cấu hình chạy trên **LangGraph Studio UI** và lưu vết qua **LangSmith Tracing**.
  - **Bàn giao Giai đoạn 1:** Tạo file `GIAIDOAN1_REPORT.md` báo cáo kết quả và hướng dẫn chi tiết cách mở giao diện LangGraph Studio.

* **GIAI ĐOẠN 2 (ĐÃ HOÀN THÀNH): Đóng gói Container với Docker**
  - Đã xây dựng `Dockerfile`, `docker-compose.yml`, và `.dockerignore`.
  - Hỗ trợ 2 service: `soc-agent` (LangGraph Studio API Server port 2024 kèm healthcheck) và `soc-cli` (thực thi điều tra từ dòng lệnh qua container).
  - Tích hợp volume mounts an toàn: `./reports:/app/reports` (đọc-ghi) và `./data:/app/data:ro` (chỉ đọc).
  - Đã kiểm thử thực nghiệm: Chạy thành công toàn bộ pipeline điều tra trong container Linux đạt thời gian ấn tượng **38.12 giây** (nhờ cơ chế `grep` hiệu năng cao).

* **GIAI ĐOẠN XEM XÉT TRIỂN KHAI (FUTURE EVALUATION): Xây dựng Query Agent**
  - Xem xét triển khai Agent hỗ trợ chuyên viên truy vấn tương tác qua chat (áp dụng cơ chế Case-First Retrieval) sau khi đã hoàn thành containerization.

---

## 2. NGUYÊN TẮC TÍCH HỢP SKILL: TẠI SAO KHÔNG VIẾT LẠI CODE SKILL?

Các tệp trong [skills/](file:///c:/Users/mcbao/Desktop/soc-agent/skills/) đã được xây dựng và kiểm thử hoàn chỉnh với đầy đủ các logic nghiệp vụ phức tạp:
- `alert-triage/triage_alerts.py`: Thuật toán tìm kiếm ngược (reverse seek) cho file log lớn, chuẩn hóa múi giờ, tính độ lệch thời gian (time drift).
- `recon-analyzer/analyze_recon.py` & `extract_iocs.py`: Regex phát hiện loại IOC, tích hợp đa nguồn (VirusTotal v3, AbuseIPDB v2, ThreatFox API).
- `log-collector/collect_logs.py`: Cơ chế Grep-first tối ưu hiệu năng, giải mã PowerShell Base64 EncodedCommand (UTF-16LE), bóc tách XML Sysmon (Event ID 1, 3, 11, 12, 13, 19, 20, 21), phát hiện Registry & WMI persistence.
- `network-analyzer/analyze_network.py`: Tính Shannon Entropy, phát hiện bất thường IQR cho exfiltration, phân tích phân bố cổng và tín hiệu beaconing.
- `correlation-analyzer/correlation_analyzer.py`: Regex trích xuất IOC động, lọc nhiễu tên miền môi trường (environmental noise), nhân điểm High-Fidelity khi có sự xác nhận chéo giữa host và network, sinh manifest các lệnh pivot.

👉 **Giải pháp LangGraph Adapter:**
LangGraph **KHÔNG CẦN VÀ KHÔNG ĐƯỢC VIẾT LẠI** các logic này. LangGraph chỉ đóng vai trò thay thế cho tệp [.pi/AGENT.md](file:///c:/Users/mcbao/Desktop/soc-agent/.pi/AGENT.md) và [.pi/chains/chain.yaml](file:///c:/Users/mcbao/Desktop/soc-agent/.pi/chains/chain.yaml):
- Mỗi Node trong LangGraph là một Python Adapter function: nhận `CaseState`, gọi script gốc thông qua `subprocess` (sử dụng chính `python` trong `.venv`), và đọc file JSON kết quả đưa vào State của đồ thị.
- Cách này đảm bảo **100% tính năng gốc được bảo toàn**, không phát sinh lỗi lệch chuẩn thuật toán và tương thích hoàn toàn với dữ liệu thực nghiệm Splunk BOTSv1.

---

## 3. THIẾT KẾ KIẾN TRÚC LANGGRAPH CHO GIAI ĐOẠN 1

### 3.1. Cấu trúc Trạng thái Đồ thị (`CaseState`)

```python
import operator
from typing import TypedDict, List, Dict, Any, Optional, Annotated

class CaseState(TypedDict):
    # 1. Đầu vào điều tra
    ioc: str                                  # Chỉ số xâm nhập mục tiêu (ví dụ 40.80.148.42)
    alert_file: str                           # Đường dẫn log Suricata alerts
    sysmon_file: str                          # Đường dẫn log Sysmon
    network_file: str                         # Đường dẫn log Network streams
    output_dir: str                           # Thư mục lưu kết quả (mặc định ./reports)

    # 2. Dữ liệu Triage (Phase 0)
    attacker_ip: Optional[str]
    victim_ip: Optional[str]
    target_timestamp: Optional[str]
    time_window_minutes: int
    triage_context: Optional[Dict[str, Any]]

    # 3. Tình báo mối đe dọa ban đầu (Phase 1)
    initial_recon: Optional[Dict[str, Any]]

    # 4. Bằng chứng thu thập song song (Phase 2 - chạy song song không đè key của nhau)
    host_evidence: Optional[Dict[str, Any]]
    network_evidence: Optional[Dict[str, Any]]

    # 5. Phân tích tương quan & Pivot (Phase 3 & 4)
    correlation_results: Optional[Dict[str, Any]]
    pivot_manifest: Optional[Dict[str, Any]]
    pivot_summary: Optional[Dict[str, Any]]

    # 6. Báo cáo cuối cùng (Phase 5)
    attack_timeline: Optional[List[Dict[str, Any]]]
    final_report_path: Optional[str]
    final_report_md: Optional[str]

    # 7. Trạng thái & Chuỗi kiểm chứng (Verification Chain)
    verification_chain: Annotated[List[Dict[str, Any]], operator.add]
    status: str
    errors: Annotated[List[str], operator.add]
```

### 3.2. Sơ đồ Tô-pô Đồ thị (Graph Topology)

```
                       [START]
                          │
                          ▼
                  ┌───────────────┐
                  │  triage_node  │  --> Gọi ./.pi/skills/alert-triage/triage_alerts.py
                  └───────┬───────┘
                          │
                          ▼
                  ┌───────────────┐
                  │  recon_node   │  --> Gọi ./.pi/skills/recon-analyzer/analyze_recon.py
                  └───────┬───────┘
                          │
            ┌─────────────┴─────────────┐  (Fan-out: Rẽ nhánh chạy song song)
            ▼                           ▼
  ┌───────────────────┐       ┌───────────────────┐
  │  host_logs_node   │       │   network_node    │
  │ (Gọi collect_logs)│       │(Gọi analyze_net)  │
  └─────────┬─────────┘       └─────────┬─────────┘
            └─────────────┬─────────────┘  (Fan-in: Tụ nhánh hợp nhất State)
                          │
                          ▼
                  ┌───────────────┐
                  │correlate_node │  --> Gọi ./.pi/skills/correlation-analyzer/correlation_analyzer.py
                  └───────┬───────┘
                          │
                          ▼
                  ┌───────────────┐
                  │  pivot_node   │  --> Chạy các lệnh pivot OSINT từ manifest
                  └───────┬───────┘
                          │
                          ▼
                  ┌───────────────┐
                  │  report_node  │  --> Tổng hợp báo cáo IR (MITRE ATT&CK & Cyber Kill Chain)
                  └───────┬───────┘
                          │
                          ▼
                        [END]
```

---

## 4. CẤU TRÚC THƯ MỤC TRIỂN KHAI

Không can thiệp vào `.pi/skills/`, chỉ thêm thư mục điều phối `orchestrator/` cho LangGraph:

```text
soc-agent/
├── .venv/                          # Môi trường ảo Python đã cài sẵn thư viện
├── .pi/                            # Giữ nguyên 100% toàn bộ code skills và dữ liệu cũ
│   └── skills/
│       ├── alert-triage/triage_alerts.py
│       ├── recon-analyzer/analyze_recon.py & extract_iocs.py
│       ├── log-collector/collect_logs.py
│       ├── network-analyzer/analyze_network.py
│       └── correlation-analyzer/correlation_analyzer.py
├── data/                           # Dữ liệu thực nghiệm Splunk BOTSv1 (giữ nguyên)
├── reports/                        # Thư mục lưu báo cáo & JSON trung gian (giữ nguyên)
├── orchestrator/                    # Tầng điều phối LangGraph mới (Adapter thuần túy)
│   ├── __init__.py
│   ├── state.py                    # Định nghĩa CaseState
│   ├── adapters.py                 # Hàm gọi các script skill nguyên bản trong .pi/skills/
│   ├── nodes.py                    # Định nghĩa các Node trong đồ thị
│   └── graph.py                    # Định nghĩa & biên dịch StateGraph
├── langgraph.json                  # Cấu hình kết nối LangGraph Studio
├── main.py                         # File chạy kiểm thử từ dòng lệnh (CLI)
├── requirements.txt                # Danh mục thư viện Python đã cài
├── .env                            # Biến môi trường
├── GIAIDOAN1_REPORT.md             # File báo cáo kết quả Giai đoạn 1 & Hướng dẫn Studio (tạo sau khi test xong)
└── PLAN_LANGGRAPH_MIGRATION.md     # Bản kế hoạch này
```

---

## 5. LỘ TRÌNH THỰC HIỆN CHI TIẾT (GIAI ĐOẠN 1)

- [x] **Bước 1: Môi trường ảo `.venv` & Thư viện** (Đã hoàn thành cài đặt `langgraph`, `langchain`, `langsmith`, `pydantic`...).
- [ ] **Bước 2: Xây dựng Adapter gọi Skills nguyên bản (`orchestrator/adapters.py`)**
  - Viết các hàm adapter gọi trực tiếp các script `.pi/skills/...` bằng `sys.executable`.
  - Giữ nguyên 100% tham số dòng lệnh và định dạng file JSON đầu ra (`triage_context.json`, `recon_result.json`, `log_collector_result.json`, `network_analyzer_result.json`, `pivot_manifest.json`, `pivot_summary.json`).
- [ ] **Bước 3: Định nghĩa `CaseState` & Các Node LangGraph (`orchestrator/state.py`, `orchestrator/nodes.py`)**
  - Mỗi node nhận State $\rightarrow$ gọi adapter $\rightarrow$ nạp JSON vào State $\rightarrow$ ghi log `verification_chain`.
  - Node `report_node` đọc đúng 6 file JSON trong `./reports/` để dựng Timeline, ánh xạ MITRE ATT&CK và xuất file Markdown báo cáo cuối cùng theo chuẩn SOP.
- [ ] **Bước 4: Xây dựng Đồ thị StateGraph (`orchestrator/graph.py`)**
  - Khởi tạo `StateGraph(CaseState)`.
  - Thêm các node, cấu hình rẽ nhánh song song cho Host và Network, hội tụ tại Correlation.
  - Biên dịch đồ thị `graph = builder.compile()`.
- [ ] **Bước 5: Cấu hình LangGraph Studio & File chạy CLI (`langgraph.json`, `main.py`)**
  - Tạo `langgraph.json` trỏ tới `orchestrator/graph.py:graph`.
  - Tạo `main.py` nhận tham số `--ioc` để có thể chạy kiểm thử đồ thị độc lập.
- [ ] **Bước 6: Chạy kiểm thử đối chứng với IOC `40.80.148.42`**
  - Chạy `main.py --ioc 40.80.148.42`.
  - Kiểm tra các file đầu ra trong `./reports/` để đảm bảo kết quả phát hiện sự cố chính xác 100% so với hệ thống cũ.
- [ ] **Bước 7: Soạn thảo file báo cáo `GIAIDOAN1_REPORT.md`**
  - Tóm tắt kết quả chuyển đổi sang LangGraph.
  - Hướng dẫn chi tiết các bước khởi chạy và truy cập giao diện LangGraph Studio để xem đồ thị trực quan.

---

## 6. TIÊU CHÍ NGHIỆM THU GIAI ĐOẠN 1

1. **Bảo tồn tính năng:** 100% logic trong `.pi/skills/` được giữ nguyên, không chỉnh sửa hay lược bớt.
2. **Khả năng chạy:** Chạy thành công toàn bộ pipeline điều tra từ IOC đầu vào đến báo cáo cuối cùng.
3. **Độ chính xác dữ liệu:** Phát hiện chính xác Attacker `40.80.148.42`, Victim `192.168.250.70`, mã độc `3791.exe`, backdoor port...
4. **Không dùng Git:** Không phát sinh bất kỳ commit hay lệnh git nào.
5. **Báo cáo Giai đoạn 1:** Tệp `GIAIDOAN1_REPORT.md` được tạo đầy đủ, rõ ràng và có hướng dẫn mở LangGraph Studio chi tiết.
