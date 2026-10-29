# ĐỀ XUẤT NÂNG CẤP KIẾN TRÚC STATE MACHINE RE-TRIAGE LOOP, BỘ CÔNG CỤ TRUY VẤN WAZUH VÀ KHUNG PLAYBOOK DỰA TRÊN MITRE ATT&CK/D3FEND

> **Mã tài liệu:** `ARCH-PROPOSAL-SOC-AGENT-V3`  
> **Tài liệu tham chiếu:** Luận văn tốt nghiệp `docs/thesis_office/Baocaotiendo1.docx` (Trọng tâm: Mục 1.4: *Các thành phần trong hệ thống AI Agent hỗ trợ điều tra* và Mục 1.5: *Các vấn đề và thách thức khi sử dụng AI Agent*).  
> **Trạng thái:** Bản đề xuất kiến trúc chính thức (Approved Architecture Proposal).  
> **Mục tiêu:** 
> 1. Chuyển đổi toàn diện từ đồ thị tuyến tính cố định (Static DAG / Single-Shot Triage) sang **Cỗ máy trạng thái vòng lặp ra quyết định liên tục (State Machine Re-Triage Loop)**.
> 2. Định nghĩa lại 4 vai trò thực sự của SOC-Agent: **Định danh $\rightarrow$ Triage ban đầu $\rightarrow$ Điều phối điều tra $\rightarrow$ Đánh giá lại (Re-Triage)**.
> 3. Tái cấu trúc tư duy Playbook: Mã Kỹ thuật MITRE (`technique_id`) là **Điều kiện kích hoạt tìm SOP (Trigger / Hypothesis)**, tuyệt đối không phải bằng chứng xác nhận sự cố đã xảy ra; xóa bỏ gán cứng `default_tier: full_ir`.
> 4. Định vị chính xác vai trò của LLM: **Bộ não lập luận ngữ cảnh & Trọng tài thẩm định bằng chứng (Contextual Reasoning & Re-Triage Arbiter)** kèm cơ chế Code Sanity Check phủ quyết chống ảo giác.
> 5. Duy trì bộ công cụ sinh truy vấn OpenSearch DSL an toàn cho SIEM Wazuh (`wazuh-query-generator`) theo chuẩn **Schema-Constrained Slot-Filling** và **Case-First Retrieval**.

---

## 1. CƠ SỞ KHOA HỌC VÀ ĐỐI CHIẾU VỚI `Baocaotiendo1.docx`

Tài liệu nghiên cứu gốc `Baocaotiendo1.docx` quy định các nguyên tắc kiến trúc nền tảng cho AI Agent trong SOC. Đối chiếu với mã nguồn thực tế cho thấy các lỗ hổng cần xóa bỏ và hướng giải quyết triệt để:

| Mục trong `Baocaotiendo1.docx` | Nguyên tắc quy định trong Luận văn | Hiện trạng lỗi trong Codebase | Khoảng cách cần giải quyết (Gap) & Giải pháp Đột phá |
| :--- | :--- | :--- | :--- |
| **Mục 1.4.1 & 1.4.2** | **Reasoning & Planning Module**:<br>- *Entity Extraction*<br>- *Hypothesis-Driven Investigation*<br>- *Continuous Context Evaluation* | `nodes.py` triage 1 lần duy nhất bằng chuỗi thô (`res_str = json.dumps().lower()`), bắt chữ `"scan"` rồi drop case vào `fast_path`. | **Single-Shot Triage mù quáng**: Không có cơ hội sửa sai hoặc nâng cấp điều tra khi thu thập thêm bằng chứng. $\rightarrow$ **Giải pháp: State Machine Re-Triage Loop**. |
| **Mục 1.4.3 & Bảng 1.2** | **Investigation Toolset**:<br>- Host Telemetry Tools (Process, File, Auth)<br>- Network Telemetry Tools (Flow, DNS)<br>- Threat Intel Tools | Truy vấn phụ thuộc đường dẫn file cố định, chưa liên kết chặt chẽ từng bước với câu hỏi giả thuyết của Playbook. | Playbook gán cứng `default_tier: full_ir` cho mọi alert; query slot chưa có cơ chế đánh giá tính hữu hiệu. $\rightarrow$ **Giải pháp: Step-by-Step SOP Investigation Chain**. |
| **Mục 1.4.4** | **Case Store & Case-First Retrieval**:<br>- Ưu tiên tìm kiếm bằng chứng đã có trong hồ sơ trước khi gửi query mới lên SIEM. | Lịch sử truy vấn `queries_history` chưa được cập nhật liên tục vào trạng thái của từng vòng lặp điều tra. | Dễ gây trùng lặp truy vấn khi lặp lại bước điều tra. $\rightarrow$ **Giải pháp: Tích hợp Cache Store vào từng chu trình Re-Triage**. |
| **Mục 1.4.5 & 1.5.4** | **Phân tách Multi-Agent & Vai trò LLM**:<br>- Tránh lãng phí Token.<br>- Chống ảo giác (Hallucination).<br>- Lập luận ngữ cảnh an toàn. | LLM bị cô lập ở cuối luồng để viết báo cáo; hoặc bị đề xuất dùng các phép toán ternary đoán mò (`if is_victim_internal`). | LLM chưa tham gia thẩm định bằng chứng giữa các bước. $\rightarrow$ **Giải pháp: LLM làm Re-Triage Arbiter với Code Sanity Guardrails**. |

---

## 2. BỐN VAI TRÒ THỰC SỰ CỦA SOC-AGENT

Trong quy trình ứng phó sự cố an ninh mạng chuyên nghiệp, một AI Agent không phải là một tập hợp các quy tắc regex cố định, mà phải thực hiện đầy đủ **4 nhiệm vụ cốt lõi**:

```
Alert từ Wazuh Ingest
        │
        ▼
┌────────────────────────────────────────────────────────┐
│ 1. ĐỊNH DANH (Identification & Use Case Resolution)   │
│ - Phân tích alert, rule ID, description, severity      │
│ - Xác định Use Case (Web Exploit, Cred Dump, Bruteforce)│
└────────────────────────────────────────────────────────┘
        │
        ▼
┌────────────────────────────────────────────────────────┐
│ 2. TRIAGE BAN ĐẦU (Initial Triage & Context Enrichment)│
│ - Đánh giá alert có đáng ngờ? Dữ liệu nào đã có?       │
│ - Còn thiếu bằng chứng gì? Lập giả thuyết điều tra     │
└────────────────────────────────────────────────────────┘
        │
        ▼
┌────────────────────────────────────────────────────────┐
│ 3. ĐIỀU PHỐI ĐIỀU TRA (Playbook Orchestration)         │
│ - Match Playbook phù hợp (T1003, T1190, T1059...)      │
│ - Thực thi từng bước trong investigation_chain         │
└────────────────────────────────────────────────────────┘
        │
        ▼
┌────────────────────────────────────────────────────────┐
│ 4. ĐÁNH GIÁ LẠI (Re-Triage & Dynamic State Update)     │
│ - Thẩm định bằng chứng mới so với giả thuyết           │
│ - Rẽ nhánh: Đóng (Benign) | Đi tiếp | Chuyển cấp (Tier 3)│
└────────────────────────────────────────────────────────┘
```

1. **Định danh (Identification):** Phân tích cảnh báo đầu vào từ Wazuh, bóc tách `rule.id`, `rule.level`, `rule.mitre.id`, mô tả luật và các thực thể IP/User/Process để xác định đúng bài toán điều tra (Use Case).
2. **Triage ban đầu (Initial Triage):** Đánh giá sơ bộ xem cảnh báo có tính khả nghi không, thông tin nào đã có sẵn trong log, còn thiếu bằng chứng gì để chứng minh sự cố. Lập giả thuyết điều tra ban đầu (`initial_hypothesis`).
3. **Điều phối điều tra (Orchestration):** Lựa chọn Playbook SOP phù hợp dựa trên cảnh báo, ngữ cảnh và thực thi từng bước truy vấn viễn trắc (`query_slot`).
4. **Đánh giá lại (Re-Triage / Continuous Evaluation):** Sau mỗi bước điều tra, Agent cập nhật nhận định chuyên môn dựa trên bằng chứng mới:
   - *Có bằng chứng xâm nhập thực tế* $\rightarrow$ Nâng cấp điều tra / chuyển cấp (Escalate to Full-IR).
   - *Chưa đủ bằng chứng & còn trong ngân sách* $\rightarrow$ Chạy bước tiếp theo trong Playbook.
   - *Có đủ căn cứ chứng minh là hoạt động hợp lệ/báo động giả (Antivirus, Admin tool)* $\rightarrow$ Cân nhắc đóng case an toàn theo policy.

---

## 3. PHẢN BIỆN & TÁI CẤU TRÚC HỆ THỐNG PLAYBOOK

### 3.1. Phản biện tư duy Playbook cũ: "Mã MITRE là Giả Thuyết, Không Phải Sự Thật"
- **Sai lầm cũ:** Khi Wazuh sinh rule gắn nhãn `T1003.001`, hệ thống cũ coi như vụ tấn công chiếm đoạt mã băm LSASS đã thành công 100%, tự động gán `default_tier: full_ir` và chạy toàn bộ quy trình cô lập mạng nặng nề.
- **Bản chất an ninh thực tế:**
  - `technique_id: T1003.001` chỉ là **Điều kiện tìm Playbook SOP phù hợp (Trigger / Hypothesis)**.
  - Hơn 80% cảnh báo `T1003.001` trong thực tế là do **Microsoft Defender (`MsMpEng.exe`)**, phần mềm sao lưu hoặc công cụ quản trị nội bộ quét bộ nhớ.
  - Việc truy vấn `process.command_line` trong 10 phút trước chỉ là một bước thăm dò; nó **hoàn toàn không đủ** để kết luận có hay không có hành vi trích xuất mật khẩu.

### 3.2. Cấu trúc Playbook Khai báo Mới (Declarative SOP Without Hardcoded Tiers)
Các tệp Playbook trong `resources/playbooks/` được chuẩn hóa lại thành quy trình điều tra chuẩn (SOP), xóa bỏ `default_tier` áp đặt:

```yaml
# resources/playbooks/pb_t1003_lsass_dump.yaml
playbook_id: "PB-MITRE-T1003.001-LSASS"
name: "Quy trình điều tra nghi vấn trích xuất bộ nhớ LSASS"
mitre_attack:
  tactic: "TA0006 - Credential Access"
  technique: "T1003.001"
trigger_conditions:
  wazuh_rule_groups: ["sysmon_process_access", "credential_dumping"]
  target_processes: ["lsass.exe"]

investigation_chain:
  - step: 1
    hypothesis: "Xác minh danh tính tiến trình cha và dòng lệnh đã mở handle vào lsass.exe"
    d3fend_countermeasure: "D3-PLA (Process Lineage Analysis)"
    query_slot:
      entity_type: "process"
      target_field: "data.win.eventdata.sourceImage"
      time_window_before_mins: 5
    evaluation_criteria:
      benign_indicators: ["MsMpEng.exe", "svchost.exe", "taskmgr.exe"]
      critical_indicators: ["mimikatz.exe", "procdump.exe", "comsvcs.dll", "rundll32.exe"]

  - step: 2
    hypothesis: "Kiểm tra xem có tệp dump bộ nhớ (.dmp) nào được tạo ra trên đĩa không"
    d3fend_countermeasure: "D3-FEA (File Event Analysis)"
    query_slot:
      entity_type: "file"
      target_field: "data.win.eventdata.targetFilename"
      query_params: {"target_filename": "*.dmp"}
      time_window_before_mins: 10
    evaluation_criteria:
      benign_indicators: ["0 file events found"]
      critical_indicators: ["lsass.dmp", "dump.dmp"]
```

---

## 4. KIẾN TRÚC STATE MACHINE RE-TRIAGE LOOP TRÊN LANGGRAPH

Thay thế cấu trúc đường ống tĩnh bằng **Đồ thị Cỗ máy trạng thái khép kín (Cyclic StateGraph)**:

```mermaid
flowchart TD
    START_ALERT([Tiếp nhận Wazuh Alert]) --> ParseNode["1. Parse &amp; Identify Use Case<br/>(Trích xuất IP, Rule, Metadata)"]
    
    ParseNode --> InitTriage["2. Initial Triage &amp; Hypothesis<br/>(LLM Touchpoint 1: Xác định ý đồ &amp; giải mã lệnh)"]
    
    InitTriage --> Dispatcher["3. Playbook Matcher &amp; Dispatcher<br/>(Khớp SOP: T1003, T1190, T1059 hoặc Tactic Fallback)"]
    
    Dispatcher --> StepExec["4. Execute Investigation Step<br/>(Query SIEM Tool thuần Python 0 Token)"]
    
    StepExec --> ReTriageArbiter{"5. RE-TRIAGE ROUTER<br/>(LLM Touchpoint 2 + Code Sanity Guardrails)"}
    
    %% Nhánh 1: Báo động giả
    ReTriageArbiter -->|BENIGN: Đủ căn cứ chứng minh vô hại / Antivirus| CloseBenign["Đóng Case: False Positive<br/>(Ghi vết Policy Whitelist, 0 Token tiếp theo)"]
    CloseBenign --> END_NODE([END])
    
    %% Nhánh 2: Tiếp tục vòng lặp
    ReTriageArbiter -->|INCONCLUSIVE: Chưa đủ căn cứ &amp; còn step| LoopBack["Tăng step_index += 1<br/>Cập nhật evidence vào CaseState"]
    LoopBack --> StepExec
    
    %% Nhánh 3: Khẳng định sự cố nguy hiểm
    ReTriageArbiter -->|CONFIRMED: Phát hiện mã độc / RCE / Dump file| Escalate["Nâng cấp: Tier 3 Full-IR<br/>(Mở rộng điều tra đa nguồn &amp; Bounded Pivot)"]
    
    Escalate --> Reporting["6. DeepSeek LLM Root Cause &amp; Defense<br/>(LLM Touchpoint 3: Viết Báo cáo IR &amp; Sigma Rule)"]
    
    ReTriageArbiter -->|Đã thực thi hết tất cả Step trong Playbook| Reporting
    
    Reporting --> END_NODE
```

---

## 5. VAI TRÒ CỤ THỂ CỦA LLM TRONG STATE MACHINE RE-TRIAGE LOOP

Trong kiến trúc mới, LLM đóng vai trò là **Bộ não lập luận ngữ cảnh (Contextual Reasoning Engine)** tại 3 điểm chạm chiến lược:

```mermaid
sequenceDiagram
    autonumber
    actor SIEM as Wazuh Indexer
    participant State as CaseState (Bộ nhớ trạng thái)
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

### 5.1. Bảng Chi Tiết 3 Điểm Chạm Của LLM

| Điểm chạm | Node trong StateGraph | Dữ liệu đầu vào cho LLM | Nhiệm vụ suy luận của LLM | Dữ liệu đầu ra (Pydantic JSON) |
| :--- | :--- | :--- | :--- | :--- |
| **Điểm 1: Initial Triage & Intent** | `initial_triage` | Chữ ký alert, command line, IP các bên, hành động tường lửa | Hiểu bản chất hành vi, giải mã chuỗi làm rối, sinh giả thuyết điều tra | `{ "suspected_intent": "...", "suggested_technique": "T1003.001", "threat_level": "SUSPICIOUS" }` |
| **Điểm 2: Re-Triage Evidence Arbiter** | `re_triage_router` | Giả thuyết ban đầu + Bằng chứng vừa thu được ở Step hiện tại | Thẩm định bằng chứng: Là hoạt động hợp pháp của OS/Antivirus hay là mã độc? Có cần điều tra thêm? | `{ "verdict": "BENIGN", "action": "CLOSE_FALSE_POSITIVE", "cited_evidence": "MsMpEng.exe", "reasoning": "..." }` |
| **Điểm 3: Root Cause & Rule Synthesis** | `reporting` | Toàn bộ chuỗi sự kiện `verification_chain` và bằng chứng | Sâu chuỗi nguyên nhân gốc rễ và tự động sinh mã quy tắc Sigma phòng thủ | Báo cáo Markdown chi tiết + Khối mã Sigma Rule YAML |

### 5.2. Tấm Khiên Kiểm Soát An Toàn (Safety Guardrails)
1. **Ràng buộc đầu ra (Constrained Enum):** LLM tại điểm chạm Re-Triage chỉ được trả về các giá trị thuộc `Literal["CLOSE_FALSE_POSITIVE", "CONTINUE_NEXT_STEP", "ESCALATE_FULL_IR"]`.
2. **Code Sanity Check (Quyền phủ quyết của Python):** Nếu LLM đánh giá `CLOSE_FALSE_POSITIVE`, nhưng code Python phát hiện tiến trình thực thi nằm trong các thư mục độc hại (`\Temp\`, `\AppData\`, `C:\Users\`) hoặc có tham số nghi vấn (`-enc`, `MiniDump`, `downloadstring`) $\rightarrow$ Code Python lập tức **phủ quyết (Veto)** và ép buộc chuyển cấp điều tra tiếp.
3. **Ngân sách vòng lặp (Loop Budget):** Giới hạn tối đa `max_steps = 4` để triệt tiêu 100% nguy cơ lặp vô hạn.

---

## 6. KỸ NĂNG TRUY VẤN WAZUH: `skills/wazuh-query-generator/`

Duy trì nguyên vẹn thiết kế cốt lõi của kỹ năng sinh truy vấn OpenSearch DSL an toàn:
1. **Schema-Constrained Slot-Filling:** Điền các giá trị vào slot được kiểm soát bởi `resources/schema_dictionary.json`, triệt tiêu hoàn toàn ảo giác tên trường.
2. **Case-First Retrieval:** Kiểm tra `queries_history` trong `CaseState` trước khi gửi query mới lên SIEM, tiết kiệm tài nguyên hệ thống.
3. **Time Windowing:** Tự động tính toán mốc thời gian ISO 8601 UTC bằng `time_window.py`.

---

## 7. GIÁM SÁT TƯ DUY TRÊN LANGSMITH (LANGSMITH COGNITIVE OBSERVABILITY & XAI)

Để đáp ứng yêu cầu người dùng và chuyên viên SOC có thể **quan sát trực tiếp toàn bộ diễn biến suy nghĩ, giả thuyết và quyết định của Agent và LLM theo thời gian thực**, hệ thống tích hợp sâu với **LangSmith Cloud**:

```mermaid
flowchart LR
    subgraph StateGraphExec ["Thực thi State Machine Re-Triage"]
        Node1["Step Executor<br/>(Query SIEM)"] --> Node2["Re-Triage Router<br/>(LLM Arbiter)"]
    end

    subgraph LangSmithTrace ["LangSmith Cloud Tracing (smith.langchain.com)"]
        Span1["Span: Step-1 Telemetry Evidence"]
        Span2["Span: LLM Contextual Reasoning<br/>- Prompt + Model Tokens<br/>- Reasoning: MsMpEng.exe is Defender<br/>- Decision: CLOSE_FALSE_POSITIVE<br/>- Sanity Check: PASS"]
    end

    Node1 -.->|Tự động ghi vết Span| Span1
    Node2 -.->|Stream Thinking & Metadata| Span2
```

### 7.1. Các Thông Tin Bắt Buộc Hiển Thị Trên LangSmith Run Tree
Mỗi vòng lặp Re-Triage khi thực thi đều tự động phát sinh các Run Metadata & Span Attributes chuẩn hóa hiển thị trên giao diện LangSmith:
1. **Luồng giả thuyết (Hypothesis Trace):**
   - Chuyên viên bấm vào Node `initial_triage` sẽ thấy ngay: Ý đồ đối thủ (`suspected_intent`), mã kỹ thuật nghi vấn (`suggested_technique`), mức độ nghiêm trọng và lý do ban đầu.
2. **Luồng tư duy thẩm định bằng chứng (Re-Triage Thinking & Reasoning):**
   - Tại Node `re_triage_router`, LangSmith ghi lại:
     - Toàn bộ Prompt gửi tới LLM DeepSeek.
     - **Diễn giải lý luận của LLM (`re_triage_reasoning`):** Tại sao LLM lại coi tiến trình này là bình thường hay độc hại?
     - **Bằng chứng trích dẫn (`cited_evidence`):** Đường dẫn file, command line, mã băm cụ thể mà LLM đã dùng làm căn cứ.
     - **Phán quyết (`re_triage_verdict`):** `BENIGN`, `INCONCLUSIVE`, hoặc `CONFIRMED_MALICIOUS`.
     - **Quyết định điều hướng (`re_triage_action`):** Đóng case, chạy step kế, hay nâng cấp Full-IR.
3. **Vết kiểm toán an toàn của Python (`code_sanity_check`):**
   - Ghi rõ trạng thái kiểm tra của code Python: `PASSED` (đồng thuận với LLM) hoặc `VETOED` (phủ quyết LLM vì phát hiện đường dẫn/tham số nguy hiểm).
4. **Chi phí tài nguyên & Độ trễ (Latency & Token Economics):**
   - Đo đạc chính xác thời gian phản hồi (ms) và số lượng token tiêu thụ tại từng điểm chạm LLM.

---

## 8. KẾ HOẠCH TRIỂN KHAI MÃ NGUỒN (ACTIONABLE TASKS)

- [ ] **Task 1: Cập nhật `CaseState` (`orchestrator/state.py`)**: Thêm các trường `current_step_index`, `investigation_budget`, `re_triage_history`, `initial_hypothesis`, `re_triage_verdict`, `re_triage_action`.
- [ ] **Task 2: Tái cấu trúc Node Logic (`orchestrator/nodes.py`)**: Xóa bỏ toàn bộ chuỗi regex hardcode; triển khai `initial_triage_node`, `step_executor_node`, `re_triage_router`, `close_benign_node`.
- [ ] **Task 3: Triển khai Hàm Đánh giá LLM & Cognitive Tracing (`orchestrator/llm.py`)**: Xây dựng hàm `evaluate_re_triage_with_llm()` kèm cơ chế Code Sanity Check và truyền metadata tư duy.
- [ ] **Task 4: Tái cấu trúc StateGraph Vòng lặp (`orchestrator/graph.py`)**: Kết nối State Machine Re-Triage Loop trên LangGraph.
- [ ] **Task 5: Tích hợp LangSmith Cognitive Observability (`orchestrator/observability.py`)**: Bổ sung hàm ghi nhận Span Attributes cho giả thuyết, bằng chứng và phán quyết Re-Triage.
- [ ] **Task 6: Chuẩn hóa 37 Playbook YAML (`resources/playbooks/`)**: Xóa bỏ `default_tier: full_ir` gán cứng; bổ sung `evaluation_criteria` cho từng step.
- [ ] **Task 7: Kiểm thử Hồi quy (Regression Testing)**: Xác minh với bộ test `pytest` và chạy kiểm chứng trên LangSmith 2 ca bệnh: `40.80.148.42` (BOTSv1) và `T1003.001` (LSASS).
