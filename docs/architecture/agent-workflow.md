# Báo cáo Kiến trúc & Quy trình Hoạt động Thực tế của SOC Agent
*(SOC Incident Response Multi-Agent Orchestrator)*

> **Cập nhật 2026-11-24 — Trạng thái triển khai hiện tại**
>
> Graph `investigation_orchestrator` gồm 10 node:
> `triage` → (`reject_input` nếu input không hợp lệ) → `step_executor` / `close_benign` → `recon` → `host_investigation` + `network_investigation` → `correlation` → `pivot_recon` → `reporting`.
>
> - Không còn `fast_path`; `INFORMATIONAL_ONLY` đi `recon` và full IR, chỉ `close_benign` được đóng sớm khi có bằng chứng.
> - Không sinh Sigma Rule; báo cáo đầu ra là Markdown + HTML.
> - `build_wazuh_query`/`SCHEMA_DICT` được dùng bởi Web query engine; `check_case_first` là utility có test.
> - Guardrail kiểm tra LOLBins/indicator (không kiểm tra path `\Temp\` như bản thiết kế cũ).
>
> Các sơ đồ 7 node và mô tả bên dưới là **phiên bản lịch sử**; dùng đoạn này làm chuẩn hiện tại.

---

## 🏛️ 1. Giới thiệu Kiến trúc Hiện tại của Agent

Hệ thống điều phối điều tra sự cố an ninh mạng (SOC Incident Response Orchestrator) được thiết kế theo mô hình **Hybrid Multi-Agent** trên nền tảng **LangGraph StateGraph** kết hợp mô hình ngôn ngữ lớn **DeepSeek-V3 LLM**.

Để dễ theo dõi, kiến trúc hệ thống được chia thành 3 góc nhìn trực quan:
1. **Kiến trúc Phân tầng Tổng thể** (High-Level Layered Architecture).
2. **Đồ thị Điều phối Đa tác vụ** (LangGraph StateGraph Pipeline).
3. **Mô hình Tác vụ Lai** (Deterministic Forensics vs. Cognitive LLM).

---

### 1.1. Kiến trúc Phân tầng Tổng thể (High-Level Layered Architecture)

Hệ thống được tổ chức thành 5 tầng độc lập với trách nhiệm rành mạch:

```mermaid
flowchart TD
    User["SOC Analyst / Kỹ sư An ninh mạng"] --> InputLayer

    subgraph L1["1. Tầng Giao tiếp (Input Layer)"]
        InputLayer["CLI Runner (main.py)\nhoặc Giao diện Trực quan LangGraph Studio (:2024)"]
    end

    InputLayer --> StateLayer

    subgraph L2["2. Tầng Quản lý Trạng thái (LangGraph State)"]
        StateLayer["CaseState (TypedDict)\nLưu trong RAM: Context, Evidence tóm lược, Timeline, Verification Chain"]
    end

    StateLayer --> GraphLayer

    subgraph L3["3. Tầng Điều phối Đồ thị (LangGraph StateGraph)"]
        GraphLayer["Workflow Engine 6 giai đoạn (SOP)\nĐiều phối luồng thực thi, rẽ nhánh song song và hội tụ"]
    end

    GraphLayer --> ExecLayer

    subgraph L4["4. Tầng Thực thi & Phân tích (Execution Layer)"]
        ExecLayer["Forensic Skills (Python xác định)\nkết hợp DeepSeek LLM (Suy luận chiến thuật)"]
    end

    ExecLayer --> ReportLayer

    subgraph L5["5. Tầng Kết quả & Báo cáo (Output Layer)"]
        ReportLayer["Báo cáo Sự cố Hoàn chỉnh\nIR_REPORT_<IOC>.md & BAO_CAO_IR.md"]
    end
```

---

### 1.2. Đồ thị Điều phối Đa tác vụ (LangGraph StateGraph: Fan-out & Fan-in)

Trực quan hóa luồng di chuyển của trạng thái vụ việc qua 7 node điều tra, làm nổi bật khả năng **rẽ nhánh song song (Fan-out)** và **hội tụ bằng chứng (Fan-in)**:

```mermaid
flowchart TD
    START([Bắt đầu: Target IOC]) --> Triage["Phase 0: Sàng lọc Cảnh báo\nNode ID: 'triage' (triage_node)"]
    Triage --> Recon["Phase 1: Trinh sát OSINT ban đầu\nNode ID: 'recon' (recon_node)"]
    
    Recon -->|"Fan-out (Nhánh 1)"| Host["Phase 2a: Pháp y Máy chủ Sysmon\nNode ID: 'host_investigation' (host_node)"]
    Recon -->|"Fan-out (Nhánh 2)"| Net["Phase 2b: Phân tích Luồng mạng Streams\nNode ID: 'network_investigation' (network_node)"]
    
    Host -->|"Fan-in (Hội tụ)"| Corr["Phase 3: So khớp Tương quan Chéo\nNode ID: 'correlation' (correlation_node)"]
    Net -->|"Fan-in (Hội tụ)"| Corr
    
    Corr --> Pivot["Phase 4: Trinh sát Mở rộng\nNode ID: 'pivot_recon' (pivot_node)"]
    Pivot --> Report["Phase 5: Tổng hợp & Báo cáo AI\nNode ID: 'reporting' (report_node)"]
    Report --> END([Kết thúc: Hoàn tất Báo cáo IR])
```

---

### 1.3. Mô hình Tác vụ Lai (Deterministic Skills vs Cognitive LLM)

Minh họa cách hệ thống phân tách giữa **tính chính xác tuyệt đối của công cụ pháp y** và **khả năng suy luận cấp cao của LLM**:

```mermaid
flowchart LR
    subgraph Deterministic["Tầng Pháp y Chính xác (100% Code Python - Không ảo giác)"]
        direction TB
        S0["skills/alert-triage\n(Bóc tách cảnh báo IDS)"]
        S1["skills/recon-analyzer\n(OSINT VirusTotal / AbuseIPDB)"]
        S2["skills/log-collector\n(Sysmon EID 1, 11 / Giải mã Base64)"]
        S3["skills/network-analyzer\n(Phân tích URI entropy / Beaconing)"]
        S4["skills/correlation-analyzer\n(So khớp chéo bằng chứng)"]
    end

    subgraph Adapters["Tầng Chuyển tiếp (Adapters)"]
        direction TB
        AdapterModule["orchestrator/adapters.py\n- Thực thi Subprocess an toàn\n- Chuẩn hóa dữ liệu đầu ra\n- Bắt lỗi & ghi vết audit"]
    end

    subgraph Cognitive["Tầng Suy luận Trí tuệ Nhân tạo (Cognitive LLM)"]
        direction TB
        DeepSeekLLM["DeepSeek-V3 (deepseek-chat)\n- Phân tích nguyên nhân gốc rễ (Root Cause)\n- Ánh xạ ma trận MITRE ATT&CK\n- Đề xuất ngăn chặn & khắc phục"]
    end

    Deterministic --> AdapterModule
    AdapterModule -->|"Bằng chứng tóm lược đã làm sạch"| Cognitive
```

### Các nguyên lý kiến trúc cốt lõi:

1. **Kiến trúc Lai (Hybrid Deterministic + Cognitive Reasoning)**:
   - **Tầng Pháp y Chính xác (Deterministic Forensics)**: Toàn bộ quá trình bóc tách log, phân tích cảnh báo, lọc luồng mạng và trích xuất IOC được thực thi 100% bằng mã nguồn Python xác định (`skills/`). **Tuyệt đối không để LLM đoán mò log hay tự bịa số liệu (Hallucination)**.
   - **Tầng Suy luận Chiến thuật (Cognitive LLM)**: DeepSeek LLM chỉ được kích hoạt ở pha cuối cùng (`report_node`) để đóng vai trò Chuyên gia phân tích cấp cao (Lead SOC Incident Responder): tổng hợp bằng chứng, phân tích nguyên nhân gốc rễ (Root Cause) và đề xuất phương án cô lập/ứng cứu (Containment/Remediation).

2. **Rẽ nhánh Thực thi Song song (Fan-out) và Hội tụ Bằng chứng (Fan-in)**:
   - Tận dụng cơ chế song song của LangGraph để phân tích đồng thời 2 mảng lớn: **Host Forensics** (log máy chủ Sysmon) và **Network Forensics** (luồng mạng Network Streams).
   - Hai nhánh độc lập này sau đó hội tụ về `correlation_node` để đối soát chéo và loại bỏ các tín hiệu cảnh báo giả.

3. **Quản lý Trạng thái Vụ việc (State Management via `CaseState`) & Chuỗi Kiểm chứng (Verification Chain)**:
   - Hệ thống **không dùng cơ sở dữ liệu riêng (như TheHive hay SQL)** mà sử dụng chính cơ chế quản trị trạng thái nội tại của LangGraph: **`CaseState`** (dưới dạng Python `TypedDict` lưu trong RAM). Bằng chứng chi tiết được lưu thành các file JSON trong thư mục `reports/`.
   - Cơ chế tối ưu hóa bộ nhớ: Dữ liệu log chi tiết được ghi trực tiếp vào các tệp JSON trong thư mục `reports/`, chỉ truyền các bản tóm lược (Summary Metadata) qua WebSocket của LangGraph Studio, ngăn ngừa tình trạng tràn RAM và đơ giao diện người dùng.

4. **Bộ Đệm Chuyển tiếp Độc lập (Adapter Pattern)**:
   - Module `orchestrator/adapters.py` đóng vai trò tách rời hoàn toàn giữa logic đồ thị LangGraph và mã nguồn kỹ năng trong `skills/`. Điều này cho phép nâng cấp hoặc thay thế công cụ thu thập log (như Wazuh SIEM) mà không làm vỡ kiến trúc đồ thị.

---

## 📁 2. Cấu trúc Thư mục Dự án & Mục đích Từng Folder

| Thư mục / Tệp tin | Mục đích & Trách nhiệm |
| :--- | :--- |
| `orchestrator/` | **Trái tim điều phối của LangGraph**: Quản lý StateGraph, các node, adapter kết nối và gọi LLM. |
| ├── `graph.py` | Khởi tạo StateGraph, khai báo node và thiết lập luồng rẽ nhánh Fan-out / Fan-in. |
| ├── `state.py` | Định nghĩa cấu trúc dữ liệu `CaseState` và danh sách kiểm chứng `verification_chain`. |
| ├── `nodes.py` | Cài đặt logic cho 7 Node điều tra (Triage, Recon, Host, Network, Correlation, Pivot, Report). |
| ├── `adapters.py` | Bộ chuyển tiếp gọi các script trong `skills/` thông qua `subprocess` an toàn. |
| └── `llm.py` | Tích hợp DeepSeek LLM (`deepseek-chat`) để sinh phân tích chuyên sâu và khuyến nghị. |
| `skills/` | **Bộ công cụ pháp y chuyên sâu (Forensic Skills)** nguyên bản: |
| ├── `alert-triage/` | Bóc tách cảnh báo Suricata IDS, suy luận IP tấn công, IP nạn nhân và mốc thời gian. |
| ├── `recon-analyzer/` | Truy vấn đánh giá danh tiếng OSINT từ VirusTotal, AbuseIPDB, ThreatFox. |
| ├── `log-collector/` | Quét log Sysmon EID 1 (tiến trình), EID 11 (tệp tin), tự động giải mã PowerShell base64. |
| ├── `network-analyzer/` | Phân tích luồng mạng, tính entropy URI, phát hiện beaconing và IP bất thường. |
| └── `correlation-analyzer/` | So khớp bằng chứng Host-Network, lọc nhiễu, sinh lệnh pivot manifest. |
| `data/` | **Dữ liệu thực nghiệm Splunk BOTSv1** (~1.1GB log thực tế của cuộc tấn công APT). |
| `reports/` | **Kho lưu trữ kết quả điều tra**: Chứa 6 tệp bằng chứng JSON trung gian và 2 tệp báo cáo Markdown cuối cùng. |
| `docs/` | Tài liệu kỹ thuật, kế hoạch di trú và các báo cáo nghiệm thu qua từng giai đoạn. |
| `logs/` | Nhật ký vận hành hệ thống. |
| `main.py` | Điểm khởi chạy CLI Runner cho phép thực thi đồ thị trực tiếp từ dòng lệnh. |
| `run_server.py` | Wrapper script khởi động LangGraph Server và chuẩn hóa link URL `127.0.0.1:2024`. |
| `docker-compose.yml` | Cấu hình Docker cho dịch vụ Web Studio, CLI Runner, Bind Mount và Placeholder Wazuh. |
| `Dockerfile` | Môi trường Docker đóng gói sẵn Python 3.11-slim và các tiện ích hệ thống. |
| `config.json` | Cấu hình đường dẫn dữ liệu mặc định và thông số kích hoạt Wazuh SIEM. |
| `langgraph.json` | Cấu hình định tuyến đồ thị LangGraph Studio và các thiết lập CORS. |
| `requirements.txt` | Danh sách các thư viện Python phụ thuộc phục vụ runtime. |
| `.env` | Lưu trữ các API key bí mật (DeepSeek, VirusTotal, thông tin Wazuh). |

---

## 🔄 3. Tóm tắt Luồng Hoạt động Thực tế theo Code của Agent

Quy trình điều tra thực tế diễn ra qua 6 giai đoạn tuần tự và song song được định nghĩa chặt chẽ trong mã nguồn:

```mermaid
sequenceDiagram
    autonumber
    actor User as SOC Analyst
    participant Graph as LangGraph Engine
    participant Triage as Phase 0: triage
    participant Recon as Phase 1: recon
    participant Host as Phase 2a: host_investigation
    participant Net as Phase 2b: network_investigation
    participant Corr as Phase 3: correlation
    participant Pivot as Phase 4: pivot_recon
    participant Report as Phase 5: reporting
    participant DeepSeek as DeepSeek-V3 LLM

    User->>Graph: Khởi động với Target IOC (vd: 40.80.148.42)
    Graph->>Triage: Kích hoạt Triage cảnh báo
    Triage->>Triage: Bóc tách alerts_trigger_botsv1.json
    Triage-->>Graph: Cập nhật attacker_ip, victim_ip, target_timestamp, window

    Graph->>Recon: Kích hoạt Trinh sát OSINT ban đầu
    Recon->>Recon: Truy vấn VirusTotal / AbuseIPDB cho attacker_ip
    Recon-->>Graph: Cập nhật initial_recon

    par Thực thi Song song (Fan-out)
        Graph->>Host: Quét log Sysmon quanh victim_ip
        Host->>Host: Lọc Sysmon EID 1, 11, giải mã Base64 PowerShell
        Host-->>Graph: Cập nhật host_evidence (lưu log_collector_result.json)
    and
        Graph->>Net: Quét luồng mạng quanh attacker_ip
        Net->>Net: Phân tích URI entropy, port, app flow
        Net-->>Graph: Cập nhật network_evidence (lưu network_analyzer_result.json)
    end

    Graph->>Corr: Hội tụ bằng chứng (Fan-in)
    Corr->>Corr: So khớp chéo Host & Network, lọc nhiễu
    Corr-->>Graph: Cập nhật correlation_results & pivot_manifest.json

    Graph->>Pivot: Quét mở rộng các IOC mới phát hiện
    Pivot->>Pivot: Chạy recon cho mã băm, IP phụ trong manifest
    Pivot-->>Graph: Cập nhật pivot_summary.json

    Graph->>Report: Tổng hợp Dòng thời gian & Soạn thảo Báo cáo
    Report->>Report: Đọc 6 tệp JSON bằng chứng, dựng Attack Timeline
    opt Có DEEPSEEK_API_KEY
        Report->>DeepSeek: Gửi hồ sơ bằng chứng tóm lược
        DeepSeek-->>Report: Trả về phân tích Root Cause, MITRE & Remediation
    end
    Report->>Report: Xuất IR_REPORT_<IOC>.md & BAO_CAO_IR.md
    Report-->>Graph: Trạng thái COMPLETED
    Graph-->>User: Hoàn tất vụ việc & Trả kết quả
```

### Chi tiết diễn giải từng Node theo Code thực tế:

#### 1. Khởi tạo & Làm sạch dữ liệu (`clean_ioc`)
* Dù người dùng nhập `40.80.148.42` hay nhập chuỗi JSON `{"ioc": "40.80.148.42"}` từ giao diện LangGraph Studio, hàm `clean_ioc()` trong `orchestrator/nodes.py` sẽ chuẩn hóa tự động để lấy đúng chuỗi IP/Hash chuẩn xác.

#### 2. Phase 0: Sàng lọc cảnh báo (Node ID: `triage` | `triage_node`)
* **Mã thực thi**: Gọi `run_alert_triage()` (`orchestrator/adapters.py`) chạy script `skills/alert-triage/triage_alerts.py`.
* **Nhiệm vụ**: Quét tệp cảnh báo IDS ban đầu (`data/alerts_trigger_botsv1.json`) liên quan đến IOC.
* **Kết quả**: Xác định được địa chỉ kẻ tấn công (`attacker_ip: 40.80.148.42`), máy chủ nội bộ bị nhắm tới (`victim_ip: 192.168.250.70`), mốc thời gian sự cố (`target_timestamp: 2016-08-24 22:49:58`) và bán kính thời gian khuyến nghị (`time_window_minutes: 10`). Xuất ra tệp `reports/triage_context.json`.

#### 3. Phase 1: Trinh sát ban đầu (Node ID: `recon` | `recon_node`)
* **Mã thực thi**: Gọi `run_initial_recon()` (`orchestrator/adapters.py`) chạy script `skills/recon-analyzer/analyze_recon.py`.
* **Nhiệm vụ**: Truy vấn trực tiếp các nguồn cấp OSINT (VirusTotal API, AbuseIPDB) để kiểm tra mức độ độc hại của `attacker_ip`.
* **Kết quả**: Xuất ra tệp `reports/recon_result.json`, ghi nhận điểm danh tiếng xấu và số lượng engine bảo mật cảnh báo.

#### 4. Phase 2: Thu thập Bằng chứng Song song (Fan-out)
LangGraph chia nhánh thực thi độc lập cùng lúc 2 node:
* **Phase 2a: Máy chủ (Node ID: `host_investigation` | `host_node`)**:
  - Chạy `skills/log-collector/collect_logs.py` bóc tách tệp `data/sysmon_logs_botsv1.json` trong cửa sổ $\pm 10$ phút quanh `victim_ip`.
  - Phát hiện các lệnh độc hại (như lệnh PowerShell mã hóa Base64 tải mã độc `3791.exe`, chạy `cmd.exe`).
  - Xuất ra tệp `reports/log_collector_result.json`.
* **Phase 2b: Mạng (Node ID: `network_investigation` | `network_node`)**:
  - Chạy `skills/network-analyzer/analyze_network.py` quét tệp `data/network_streams_botsv1.json`.
  - Tính toán độ hỗn loạn (Entropy) của các URI, phát hiện các kết nối C2 và hành vi deface web (`imnotbatman.jpg`).
  - Xuất ra tệp `reports/network_analyzer_result.json`.

#### 5. Phase 3: So khớp Tương quan Chéo (Node ID: `correlation` | `correlation_node`)
* **Mã thực thi**: Gọi `run_correlation_analyzer()` (`orchestrator/adapters.py`) chạy `skills/correlation-analyzer/correlation_analyzer.py`.
* **Nhiệm vụ**: Nhận bằng chứng từ cả 2 nhánh Host và Network, thực hiện phép giao thời gian và địa chỉ IP để loại trừ các tiến trình nền bình thường của hệ thống.
* **Kết quả**: Xuất ra tệp `reports/pivot_manifest.json` gồm danh sách các lệnh cần trinh sát tiếp cho những IOC mới xuất hiện trong quá trình tấn công.

#### 6. Phase 4: Trinh sát Mở rộng (Node ID: `pivot_recon` | `pivot_node`)
* **Mã thực thi**: Gọi `run_pivot_recon()` (`orchestrator/adapters.py`).
* **Nhiệm vụ**: Thực thi các lệnh trong `pivot_manifest.json`, quét VirusTotal cho các mã băm tệp và domain phụ phát sinh.
* **Kết quả**: Xuất ra tệp `reports/pivot_summary.json` tổng hợp danh sách các chỉ số xâm nhập mở rộng độc hại.

#### 7. Phase 5: Tổng hợp & Báo cáo AI (Node ID: `reporting` | `report_node`)
* **Xây dựng Dòng thời gian (Attack Timeline)**: Bóc tách và xâu chuỗi sự kiện theo thứ tự thời gian từ cảnh báo ban đầu $\rightarrow$ xâm nhập web $\rightarrow$ thực thi lệnh cmd/powershell $\rightarrow$ tạo file thực thi $\rightarrow$ kết nối C2.
* **Ánh xạ MITRE ATT&CK**: Tự động liên kết các kỹ thuật quan sát được vào ma trận MITRE ATT&CK (T1190, T1059.001, T1059.003, T1505.003, T1071.001).
* **Kích hoạt DeepSeek AI Synthesis**: Hàm `generate_ai_analysis()` (`orchestrator/llm.py`) nạp toàn bộ bản tóm lược bằng chứng vào model `deepseek-chat` để sinh phân tích chuyên môn (Root Cause) và giải pháp khắc phục (Containment, Eradication, Recovery).
* **Lưu trữ Báo cáo**: Xuất đồng thời 2 file báo cáo hoàn chỉnh ra đĩa:
  - `reports/IR_REPORT_40.80.148.42.md`
  - `reports/BAO_CAO_IR.md`
* **Kết thúc đồ thị**: Chuyển trạng thái sang `COMPLETED`, ghi nhận toàn bộ chuỗi kiểm chứng vào `verification_chain` và bàn giao kết quả cho người dùng.
