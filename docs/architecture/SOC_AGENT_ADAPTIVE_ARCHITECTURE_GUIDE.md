# TÀI LIỆU HƯỚNG DẪN KIẾN TRÚC HOẠT ĐỘNG TOÀN DIỆN CỦA SOC-AGENT (STATE MACHINE RE-TRIAGE LOOP & DYNAMIC PLAYBOOK ENGINE)

> **Mã tài liệu:** `ARCH-GUIDE-SOC-AGENT-V3`  
> **Căn cứ khoa học:** Luận văn tốt nghiệp `docs/thesis_office/Baocaotiendo1.docx` (Trọng tâm: Mục 1.4 & Mục 1.5).  
> **Trạng thái:** Tài liệu vận hành chính thức (Living Architecture Specification).

> **Trạng thái triển khai (2026-11-24):** Runtime hiện tại dùng 10-node graph — `triage`, `reject_input`, `step_executor`, `close_benign`, `recon`, `host_investigation`, `network_investigation`, `correlation`, `pivot_recon`, `reporting`. Không còn `fast_path`; `INFORMATIONAL_ONLY` đi full IR. Báo cáo không sinh Sigma Rule; `dsl_builder`/`build_wazuh_query` hiện được dùng bởi Web query engine, còn `check_case_first` là utility có test. Guardrail kiểm tra LOLBins/indicator, không kiểm tra path `\Temp\`. Các mô tả Sigma/dsl_builder bên dưới là thiết kế đề xuất, không phải hành vi runtime hiện tại.

---

## 1. TỔNG QUAN HỆ THỐNG VÀ TRIẾT LÝ THIẾT KẾ MỚI

Trước đây, hệ thống vận hành theo đồ thị tĩnh một chiều (**Single-Shot Triage DAG**): Cảnh báo được sàng lọc duy nhất một lần tại Node Triage bằng các chuỗi regex/từ khóa đoán mò. Sau đó, nó áp đặt toàn bộ quy trình hoặc drop case ngay lập tức. Đây là một lỗi kiến trúc nghiêm trọng: **coi cảnh báo ban đầu là sự thật hiển nhiên (Fact) thay vì chỉ là một giả thuyết (Hypothesis)**.

Hệ thống v3.0 được tái cấu trúc toàn diện theo mô hình **State Machine Re-Triage Loop** kết hợp **Neuro-Symbolic Architecture**:
1. **Bốn vai trò cốt lõi của SOC-Agent:**
   - **Định danh (Identification):** Phân tích cảnh báo từ Wazuh SIEM, bóc tách `rule.id`, `rule.mitre.id`, mô tả luật và thực thể để xác định Use Case.
   - **Triage ban đầu (Initial Triage):** Đánh giá sơ bộ độ khả nghi, xác định dữ liệu hiện có và bằng chứng còn thiếu, thiết lập giả thuyết điều tra (`initial_hypothesis`).
   - **Điều phối điều tra (Orchestration):** Khớp Playbook SOP phù hợp (`resources/playbooks/`) và thực thi từng bước truy vấn viễn trắc (`query_slot`).
   - **Đánh giá lại (Re-Triage):** Thẩm định lại bằng chứng sau mỗi bước để quyết định: Đóng case vô hại (Benign), đi tiếp bước sau, hay nâng cấp điều tra khẩn cấp (Escalate to Full-IR).
2. **Kỹ thuật MITRE là Giả thuyết, Không Phải Sự thật:**
   - Mã `T1003.001` trên cảnh báo chỉ là điều kiện tìm Playbook SOP phù hợp, không phải bằng chứng khẳng định việc trích xuất bộ nhớ LSASS đã thành công.
   - Xóa bỏ việc gán cứng `default_tier: full_ir` trong các file Playbook YAML. Mức độ điều tra được quyết định động dựa trên bằng chứng thu thập được.
3. **LLM làm Trọng tài Thẩm định Bằng chứng (Re-Triage Arbiter):**
   - LLM không bị cô lập ở cuối luồng, mà tham gia đánh giá ngữ cảnh sau từng bước điều tra, kết hợp cơ chế **Code Sanity Check** của Python để triệt tiêu 100% ảo giác (Hallucination).
4. **Bộ Công cụ Truy vấn OpenSearch DSL An toàn (`wazuh-query-generator`):**
   - Duy trì cơ chế **Schema-Constrained Slot-Filling** và **Case-First Retrieval** để đảm bảo an toàn truy vấn SIEM và tối ưu hóa tài nguyên.

---

## 2. CÁC ĐỒ THỊ KIẾN TRÚC VÀ LUỒNG DỮ LIỆU

### Đồ thị 1: Kiến trúc Cỗ Máy Trạng Thái Vòng Lặp Re-Triage (State Machine Re-Triage Loop)

```mermaid
flowchart TD
    START_NODE(["START: Tiếp nhận Alert"]) --> ParseNode["1. Parse &amp; Identify Use Case<br/>(Bóc tách IP, Rule, Metadata)"]
    
    ParseNode --> InitTriage["2. Initial Triage &amp; Hypothesis<br/>(LLM Touchpoint 1: Xác định ý đồ &amp; giải mã lệnh)"]
    
    InitTriage --> Dispatcher["3. Playbook Matcher &amp; Dispatcher<br/>(Khớp SOP: T1003, T1190, T1059 hoặc Tactic Fallback)"]
    
    Dispatcher --> StepExec["4. Execute Investigation Step<br/>(Query SIEM Tool thuần Python 0 Token)"]
    
    StepExec --> ReTriageRouter{"5. RE-TRIAGE ROUTER<br/>(LLM Touchpoint 2 + Code Sanity Guardrails)"}
    
    %% Nhánh 1: Báo động giả
    ReTriageRouter -->|BENIGN: Đủ căn cứ chứng minh vô hại / Antivirus| CloseBenign["Đóng Case: False Positive<br/>(Ghi nhận Policy Whitelist, 0 Token tiếp theo)"]
    CloseBenign --> END_CASE(["END: Kết thúc Hồ sơ"])
    
    %% Nhánh 2: Tiếp tục vòng lặp
    ReTriageRouter -->|INCONCLUSIVE: Chưa đủ căn cứ &amp; còn step| LoopBack["Tăng step_index += 1<br/>Cập nhật evidence vào CaseState"]
    LoopBack --> StepExec
    
    %% Nhánh 3: Khẳng định sự cố nguy hiểm
    ReTriageRouter -->|CONFIRMED: Phát hiện mã độc / RCE / Dump file| Escalate["Nâng cấp: Tier 3 Full-IR<br/>(Mở rộng điều tra đa nguồn &amp; Bounded Pivot)"]
    
    Escalate --> Reporting["6. DeepSeek LLM Root Cause &amp; Defense<br/>(LLM Touchpoint 3: Viết Báo cáo IR &amp; Sigma Rule)"]
    
    ReTriageRouter -->|Đã thực thi hết tất cả Step trong Playbook| Reporting
    
    Reporting --> END_CASE

    %% Benchmark Graph độc lập
    subgraph Sandbox [Đồ thị Benchmark Độc Lập]
        B_START([Start Benchmark]) --> BenchNode["Benchmark Runner Node<br/>(Đánh giá từng skill trên data/logs_json/)"]
        BenchNode --> B_END([Xuất BENCHMARK_SCORECARD.md])
    end
```

---

### Đồ thị 2: Sơ Đồ Tuần Tự Tương Tác Giữa SIEM, Python và LLM

```mermaid
sequenceDiagram
    autonumber
    actor SIEM as Wazuh Indexer
    participant State as CaseState
    participant Python as Python Deterministic Tool (0 Token)
    participant LLM as DeepSeek LLM Reasoning Engine

    SIEM->>State: Ingest Cảnh báo thô
    State->>LLM: [ĐIỂM CHẠM 1: INITIAL TRIAGE & HYPOTHESIS]<br/>Đọc chữ ký, mô tả, giải mã Base64/LOLBins
    LLM-->>State: Trả về Giả thuyết mục tiêu & Kỹ thuật MITRE nghi vấn

    State->>Python: Chạy Step 1 trong Playbook (Query Telemetry)
    Python-->>State: Thu được Evidence thực tế của Step 1

    rect rgb(240, 248, 255)
    Note over State,LLM: [ĐIỂM CHẠM 2: RE-TRIAGE EVIDENCE ARBITER]<br/>Thẩm định bằng chứng mới so với giả thuyết
    State->>LLM: Input: Hypothesis + Evidence Step 1 (Image, Cmd, Hash)
    LLM-->>State: Trả về Phán quyết có cấu trúc:<br/>verdict: BENIGN | INCONCLUSIVE | CONFIRMED_MALICIOUS<br/>action: CLOSE_FALSE_POSITIVE | CONTINUE_NEXT_STEP | ESCALATE_FULL_IR
    end

    alt Nếu INCONCLUSIVE và còn trong budget
        State->>Python: Chạy Step 2 -> Thu Evidence mới -> Quay lại Điểm chạm 2
    else Nếu CONFIRMED_MALICIOUS
        State->>LLM: [ĐIỂM CHẠM 3: ROOT CAUSE & SIGMA SYNTHESIS]<br/>Tổng hợp diễn biến & Sinh luật phòng thủ Sigma
        LLM-->>State: Xuất Báo cáo IR Markdown + Khối mã Sigma YAML
    end
```

---

### Đồ thị 3: Cơ Chế Schema-Constrained Slot-Filling & Case-First Retrieval

```mermaid
flowchart LR
    subgraph InputIntent ["Ý đồ Điều tra: Investigative Intent"]
        Slot["Tham số Slot Nghiệp vụ:<br/>entity_type: process<br/>image: powershell.exe<br/>command_line: -enc *<br/>time_anchor: ISO 8601 UTC"]
    end

    subgraph CaseStoreCheck ["Kiểm tra Case-First Retrieval"]
        HistCheck{"Kiểm tra queries_history trong CaseState"}
        HistCache[("Kết quả Cache sẵn có: Tiết kiệm tài nguyên SIEM")]
    end

    subgraph DSLBuilder ["DSL Builder Engine: Code thuần 0 Token"]
        Sanitize["Sanitize Values: Chống Query Injection"]
        TimeEngine["time_window.py: Tính gte, lte ISO 8601 UTC"]
        DictMap[("schema_dictionary.json: Ánh xạ trường Wazuh")]
    end

    subgraph OutputQuery ["Kết quả Truy vấn"]
        FinalDSL["OpenSearch DSL Chuẩn xác 100%: bool filter an toàn"]
        WazuhIndexer[("Wazuh Indexer :9200")]
    end

    Slot --> HistCheck
    HistCheck -->|Đã từng chạy trước đó| HistCache
    HistCheck -->|Chưa từng chạy| Sanitize
    Sanitize --> TimeEngine
    Sanitize --> DictMap
    TimeEngine --> FinalDSL
    DictMap --> FinalDSL
    FinalDSL --> WazuhIndexer
```

---

### Đồ thị 4: Cơ Chế Phân Giải Playbook 3 Cấp (3-Tier Playbook Resolution)

Giải quyết dứt điểm câu hỏi: *"Nếu kiểu tấn công trong Lab KHÔNG CÓ trong Playbook thì sao?"*:

```mermaid
flowchart TD
    Alert(["Alert Ingest từ Wazuh có rule.mitre.id"]) --> Check1{"CẤP 1: Có Playbook khớp chính xác Kỹ thuật con?"}
    
    Check1 -->|Khớp chính xác| RunPB1["Thực thi theo Playbook Kỹ thuật Cụ thể (Ví dụ: pb_t1059_powershell.yaml)"]
    
    Check1 -->|Không khớp| Check2{"CẤP 2: Có Playbook Chiến thuật cha (Execution, CredAccess)?"}
    
    Check2 -->|Khớp chiến thuật| RunPB2["Thực thi theo Playbook Tactic Khung (Kiểm tra tiến trình, user, network)"]
    
    Check2 -->|Hoàn toàn không có| RunPB3["CẤP 3: Dynamic Zero-Shot Fallback (STIX Data &amp; LLM Reasoning)"]
    
    RunPB3 --> MitreLookup["MitreAttckProvider trích xuất data_sources chuẩn: Process Creation, Flow"]
    MitreLookup --> LLMReason["LLM đọc data_sources chuẩn: suy luận loại log cần tìm"]
    LLMReason --> SafeSlot["Điền Slot an toàn vào dsl_builder.py: 100% cú pháp chuẩn"]
    
    RunPB1 --> ExecuteSIEM["Gửi Truy vấn tới Wazuh SIEM"]
    RunPB2 --> ExecuteSIEM
    SafeSlot --> ExecuteSIEM
```

---

## 3. GIẢI THÍCH CHI TIẾT TỪNG THÀNH PHẦN

### 3.1. Vòng lặp ra quyết định đóng (Re-Triage Decision Loop) trong `orchestrator/graph.py`
- Thay vì sử dụng router một lần tại Triage (`route_after_triage`), đồ thị sử dụng router điều khiển chu trình `re_triage_router`:
  - Đọc trường `re_triage_verdict` và `re_triage_action` trong `CaseState`.
  - Phân nhánh linh hoạt dựa trên bằng chứng thực nghiệm:
    - `CLOSE_FALSE_POSITIVE`: Chuyển sang `close_benign_node` $\rightarrow$ kết thúc an toàn.
    - `CONTINUE_NEXT_STEP`: Quay lại `step_executor_node` nếu `current_step_index < max_steps`.
    - `ESCALATE_FULL_IR`: Chuyển sang trục điều tra đa nguồn chuyên sâu (`recon` $\rightarrow$ `host` / `network` $\rightarrow$ `correlation` $\rightarrow$ `reporting`).
  - Thiết lập ngân sách `max_investigation_steps = 4` để triệt tiêu 100% nguy cơ lặp vô hạn.

---

### 3.2. Chuẩn hóa Kịch bản Điều tra Khai báo (Declarative Playbooks)
- Kho 37 tệp Playbook YAML trong `resources/playbooks/` được cấu trúc lại:
  - **Mã kỹ thuật MITRE (`technique`):** Đóng vai trò là tiêu chí tìm kiếm SOP phù hợp, không áp đặt kết luận.
  - **Xóa bỏ `default_tier: full_ir` gán cứng:** Mỗi bước (`step`) trong chuỗi điều tra khai báo rõ:
    - `hypothesis`: Giả thuyết cần kiểm chứng của bước đó.
    - `query_slot`: Tham số truy vấn SIEM chuẩn xác.
    - `evaluation_criteria`: Dấu hiệu nào là vô hại (`benign_indicators`), dấu hiệu nào là nguy cấp (`critical_indicators`).

---

### 3.3. Ba Điểm Chạm Chiến Lược Của LLM DeepSeek
Hệ thống kết hợp sức mạnh lập luận của LLM và khả năng kiểm soát xác định của Python:
1. **Điểm 1 (Initial Intent):** Nhận diện ý đồ đối thủ từ chữ ký cảnh báo thô và giải mã lệnh làm rối (Base64/LOLBins).
2. **Điểm 2 (Re-Triage Arbiter):** Thẩm định bằng chứng mới thu thập so với giả thuyết, đưa ra phán quyết (`BENIGN` | `INCONCLUSIVE` | `CONFIRMED_MALICIOUS`).
3. **Điểm 3 (Root Cause & Sigma):** Tổng hợp chuỗi diễn biến và tự động sinh mã quy tắc phòng thủ Sigma Rule.

**Cơ chế Code Sanity Check (Quyền phủ quyết):**
Nếu LLM phán quyết `BENIGN`, nhưng code Python phát hiện đường dẫn tệp nằm trong các thư mục rủi ro cao (`\Temp\`, `\AppData\`, `C:\Users\`) hoặc có tham số nghi vấn (`MiniDump`, `-enc`, `downloadstring`) $\rightarrow$ Code Python sẽ **phủ quyết (Veto)** phán quyết của LLM và ép buộc nâng cấp điều tra.

---

### 3.4. Bộ Cung Cấp Tri Thức MITRE Offline (`orchestrator/mitre_provider.py`)
- Cung cấp lớp đối tượng `MitreAttckProvider` (Singleton) nạp toàn bộ **867 kỹ thuật và kỹ thuật con** từ tệp STIX 2.1 cục bộ `resources/mitre/mitre_enterprise_full.json`.
- Hoạt động 100% Offline an toàn trong môi trường mạng cách ly (Air-gapped Lab).

---

### 3.5. Kỹ năng Sinh Truy vấn Wazuh An toàn (`skills/wazuh-query-generator/`)
- [scripts/time_window.py](../../skills/wazuh-query-generator/scripts/time_window.py): Tự động tính toán cửa sổ thời gian ISO 8601 UTC `gte` và `lte`.
- [scripts/dsl_builder.py](../../skills/wazuh-query-generator/scripts/dsl_builder.py): Khử khuẩn giá trị (Sanitization), ánh xạ trường chuẩn theo `resources/schema_dictionary.json` và tạo OpenSearch DSL an toàn.

---

## 4. PHÂN TÍCH HAI CA BỆNH ĐIỂN HÌNH

### Ca bệnh 1: `T1003.001` - Nghi vấn trích xuất bộ nhớ LSASS
1. **Wazuh Alert:** Cảnh báo mở handle vào `lsass.exe`.
2. **Initial Triage:** Gán giả thuyết nghi vấn `T1003.001`, nạp Playbook `pb_t1003_lsass_dump.yaml`.
3. **Step 1:** Truy vấn Sysmon Event ID 10 lấy `sourceImage` và `commandLine`.
4. **Phân nhánh tại Re-Triage Router:**
   - *Tình huống 1 (Báo động giả):* `sourceImage` là `MsMpEng.exe` (Windows Defender). LLM thẩm định đây là hành vi quét bộ nhớ hợp pháp $\rightarrow$ Phán quyết `BENIGN` $\rightarrow$ Đóng case ngay, không tốn thêm query nào.
   - *Tình huống 2 (Tấn công thật):* `commandLine` chứa `comsvcs.dll, MiniDump`. LLM thẩm định đây là LOLBins dump bộ nhớ $\rightarrow$ Phán quyết `CONFIRMED_MALICIOUS` $\rightarrow$ Nâng cấp lên Tier 3 Full-IR, kích hoạt cách ly mạng máy chủ.

---

### Ca bệnh 2: `BOTSv1` - Điều tra kẻ tấn công `40.80.148.42`
1. **Wazuh Alert:** 589 cảnh báo Suricata liên quan đến IP `40.80.148.42` và máy nạn nhân `192.168.250.70`.
2. **Initial Triage:** LLM đọc danh sách cảnh báo, thấy có cả quét Acunetix lẫn các payload SQLi, XSS, CVE Shellshock $\rightarrow$ Nhận diện ý đồ khai thác Web (`T1190`), nạp Playbook `pb_t1190_exploit_public_app.yaml`.
3. **Step 1:** Truy vấn Sysmon máy nạn nhân `192.168.250.70` tìm tiến trình do Web Server sinh ra.
4. **Re-Triage Router:**
   - Phát hiện Web Server sinh ra `cmd.exe` và thực thi `powershell.exe`.
   - LLM đánh giá: *"Khai thác Web đã thành công, đối thủ đang thực thi mã lệnh trên máy chủ nội bộ"* $\rightarrow$ Nâng cấp lên **Tier 3 Full-IR**.
5. **Tiếp tục điều tra:** Kích hoạt điều tra C2 qua luồng mạng Zeek, đối soát tương quan đa nguồn và xuất báo cáo hoàn chỉnh `IR_REPORT_40.80.148.42.md`.
- $\rightarrow$ **Triệt tiêu hoàn toàn lỗi drop nhầm vào Fast-Path của phiên bản cũ!**

---

## 5. GIÁM SÁT TOÀN DIỆN TRÊN LANGSMITH: XEM SUY NGHĨ, GIẢ THUYẾT & QUYẾT ĐỊNH CỦA AGENT (COGNITIVE TRACING)

Để đảm bảo tính minh bạch giải thích được (**Explainable AI - XAI**), toàn bộ chuỗi tư duy, giả thuyết ban đầu và quyết định phân nhánh của LLM trong vòng lặp Re-Triage được truyền trực tiếp lên **LangSmith Cloud** (`https://smith.langchain.com`):

### 5.1. Cấu Trúc Cây Thực Thi (Run Tree Spans) Trên LangSmith
Khi mở một phiên điều tra trên LangSmith, chuyên viên SOC sẽ quan sát được cây thực thi phân cấp trực quan:

```text
Run: SOC-IR-botsv1_offline-40.80.148.42 (Total Latency: 4.8s)
├── 1. identify_and_initial_triage (Latency: 0.8s)
│   ├── Metadata: { use_case: "web_exploit", target_ip: "192.168.250.70" }
│   └── Output: { 
│         initial_hypothesis: "Kẻ tấn công sử dụng Acunetix scan và SQLi/CVE payload nhắm vào web server",
│         mitre_technique_hypothesis: "T1190"
│       }
├── 2. playbook_dispatcher (Latency: 0.02s - 0 Token)
│   └── Output: { matched_playbook: "PB-MITRE-T1190-EXPLOIT", total_steps: 2 }
├── 3. step_executor (Step 1 - Latency: 0.15s - 0 Token)
│   └── Output: { query_ran: "data.win.eventdata.parentImage == httpd.exe", records_found: 3 }
├── 4. re_triage_router (LLM Arbiter - Latency: 1.1s)
│   ├── Input Prompt: [Hypothesis T1190 + Sysmon Evidence: cmd.exe spawned powershell.exe]
│   ├── LLM Reasoning: "Web Server đã sinh ra tiến trình dòng lệnh thực thi PowerShell. Đây là bằng chứng xác thực mã độc đã xâm nhập thành công."
│   └── Output Decision: { 
│         verdict: "CONFIRMED_MALICIOUS", 
│         action: "ESCALATE_FULL_IR", 
│         code_sanity_check: "PASSED" 
│       }
├── 5. recon (OSINT VirusTotal - Latency: 0.9s)
├── 6. host_investigation (Sysmon Full Telemetry - Latency: 0.4s)
├── 7. network_investigation (Zeek Streams C2 - Latency: 0.3s)
├── 8. correlation (Cross-Evidence Threat Scoring - Latency: 0.2s)
└── 9. reporting (DeepSeek Synthesis - Latency: 1.2s)
    └── Output: [IR_REPORT_40.80.148.42.md + Sigma Rule YAML Block]
```

### 5.2. Các Trường Dữ Liệu Chuyên Viên SOC Xem Được Tại Từng Bước
1. **Tại `initial_triage`:** 
   - `initial_hypothesis`: Giả thuyết kỹ thuật và ý đồ đối thủ.
   - `mitre_technique_hypothesis`: Mã kỹ thuật nghi vấn (VD: `T1003.001` hoặc `T1190`).
2. **Tại `re_triage_router`:**
   - `llm_reasoning`: Toàn bộ đoạn suy luận giải thích tại sao LLM đưa ra kết luận (Chain-of-Thought).
   - `cited_evidence`: Chỉ đích danh bằng chứng log làm cơ sở (tiến trình, mã băm, tham số lệnh).
   - `verdict`: `BENIGN` (Vô hại), `INCONCLUSIVE` (Chưa đủ), hoặc `CONFIRMED_MALICIOUS` (Xâm nhập).
   - `code_sanity_check`: Trạng thái kiểm tra an toàn của Python (`PASSED` hoặc `VETOED`).
3. **Tại `reporting`:**
   - Xem toàn bộ báo cáo phân tích nguyên nhân gốc và khối mã luật phòng thủ Sigma tương ứng.

---

## 6. HƯỚNG DẪN VẬN HÀNH & KIỂM THỬ (RUNBOOK)

```powershell
# 1. Chạy toàn bộ 34 Unit & Integration Tests:
python -m pytest

# 2. Chạy điều tra nhanh qua CLI kèm theo dõi vết LangSmith:
doppler run -- python main.py --ioc 40.80.148.42 --mode botsv1_offline

# 3. Khởi động Máy chủ Studio phục vụ tương tác trực quan:
doppler run -- python run_server.py
```
