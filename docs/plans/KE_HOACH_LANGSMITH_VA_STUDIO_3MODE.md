# KẾ HOẠCH TRIỂN KHAI: LANGSMITH OBSERVABILITY & TÍCH HỢP 3 MODE TRÊN LANGGRAPH STUDIO

> [!NOTE]
> Kế hoạch này được thiết kế để giải quyết 2 bài toán:
> 1. **Phần 2 (LangSmith Observability)**: Chuẩn bị toàn bộ khung giám sát, theo dõi vết (tracing), gắn thẻ (tags & metadata), theo dõi trạng thái StateGraph mà không làm gián đoạn hệ thống khi LangSmith Cloud đang bảo trì (sử dụng cơ chế Placeholder an toàn).
> 2. **Phần 3 (Interactive Studio UX)**: Nâng cấp trải nghiệm người dùng trên LangGraph Studio bằng Menu thả xuống (Dropdown) 3 Mode và hợp nhất Đồ thị StateGraph để chạy được cả 3 mode mà không cần viết Web Portal mới.

---

## 1. TỔNG QUAN KIẾN TRÚC MỤC TIÊU

```mermaid
flowchart TD
    subgraph UI_Layer["Giao diện Người dùng (LangGraph Studio / CLI)"]
        User["Người dùng thao tác"] --> StudioUI["LangGraph Studio Web UI<br/>(Dropdown Menu: 3 Chế độ)"]
        User --> CLI["main.py CLI"]
    end

    subgraph Router_Layer["Tầng Điều phối Đồ thị (Conditional Routing)"]
        StudioUI --> GraphStart["START (orchestrator/graph.py)"]
        CLI --> GraphStart
        GraphStart --> ModeCheck{"Kiểm tra state['mode']"}
    end

    subgraph Branch_Exec["Thực thi theo Chế độ"]
        ModeCheck -->|mode == 'benchmark'| BenchNode["benchmark_node<br/>(orchestrator/benchmark_runner.py)"]
        ModeCheck -->|mode == 'botsv1_offline'<br/>hoặc 'wazuh_live'| TriageNode["Phase 0: Triage Node"]
        
        TriageNode --> ReconNode["Phase 1: Recon Node"]
        ReconNode --> FanOut{"Fan-out (Song song)"}
        FanOut --> HostNode["Phase 2: Host Forensics"]
        FanOut --> NetNode["Phase 2: Network Forensics"]
        HostNode --> CorrNode["Phase 3: Correlation"]
        NetNode --> CorrNode
        CorrNode --> PivotNode["Phase 4: Pivot Recon"]
        PivotNode --> ReportNode["Phase 5: Reporting"]
    end

    subgraph Observability_Layer["Tầng Giám sát LangSmith (Graceful Fallback)"]
        ObsHelper["orchestrator/observability.py"]
        ObsHelper -.->|Tự động bắt vết nếu có Key| LSTrace["LangSmith Cloud Trace<br/>(Run Tree, Latency, State Diff)"]
        ObsHelper -.->|Bỏ qua nếu Key là Placeholder / Down| Silent["Chạy bình thường không gây lỗi sập"]
    end

    BenchNode --> GraphEnd["END"]
    ReportNode --> GraphEnd
```

---

## 2. KẾ HOẠCH CHI TIẾT THEO GIAI ĐOẠN (VERTICAL SLICES)

### GIAI ĐOẠN 1: PHẦN 2 — KHUNG OBSERVABILITY & DEBUG LANGSMITH (CƠ CHẾ PLACEHOLDER)

#### Mục tiêu:
Xây dựng lớp giám sát chuyên sâu cho SOC Agent. Khi người dùng nạp API Key của LangSmith (sau khi LangSmith hoàn tất bảo trì), toàn bộ vết thực thi, latency, token, state snapshot sẽ tự động đẩy lên dashboard. Nếu chưa có Key hoặc Key là placeholder, hệ thống vận hành hoàn toàn bình thường (không văng lỗi).

#### Các tác vụ thực hiện:
1. **Tạo mô-đun quản lý giám sát [`orchestrator/observability.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/observability.py)**:
   - Đọc cấu hình từ môi trường (`LANGSMITH_TRACING`, `LANGSMITH_API_KEY`, `LANGSMITH_PROJECT`, `LANGSMITH_ENDPOINT`).
   - Kiểm tra tính hợp lệ của key (phát hiện nếu key là `placeholder_lsv2_...`, chuỗi rỗng hoặc rớt mạng).
   - Hàm `get_run_config(mode: str, ioc: str, dataset_mode: str) -> dict`:
     - Tự động sinh `run_name` chuẩn hóa: `SOC-IR-{mode}-{ioc}` hoặc `SOC-Benchmark`.
     - Tự động gắn nhãn `tags`: `[mode, f"ioc:{ioc}", "soc-agent-v2"]`.
     - Tự động gắn `metadata`: `{ "dataset_mode": dataset_mode, "cluster": "docker-wazuh" }`.
   - **Bổ sung Cognitive Observability (Theo vết tư duy & giả thuyết Re-Triage)**:
     - Ghi nhận `initial_hypothesis` (Giả thuyết đối thủ), `re_triage_reasoning` (Diễn giải lý luận LLM), `cited_evidence` (Bằng chứng trích dẫn), và `re_triage_verdict` (Phán quyết Re-Triage) vào Run Metadata & Span Attributes để người dùng mở từng Node trên LangSmith xem được toàn bộ tiến trình suy luận và quyết định của Agent.
2. **Quản lý Tập trung qua Doppler Cloud**:
   - Tuân thủ nguyên tắc bảo mật: Không lưu secret trong `config.json`. Toàn bộ cấu hình LangSmith được lưu trữ trên Doppler Cloud (Environment `dev`):
     - `LANGSMITH_TRACING=true`
     - `LANGSMITH_ENDPOINT=https://api.smith.langchain.com`
     - `LANGSMITH_API_KEY=<key_langsmith_sau_khi_het_bao_tri>`
     - `LANGSMITH_PROJECT=soc-incident-response`
   - Bổ sung mẫu biến môi trường vào `.env.example` để làm tài liệu tham khảo.
3. **Bọc an toàn (Fail-Safe) trong [`orchestrator/llm.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/llm.py)**:
   - Đảm bảo khi LangSmith bảo trì hoặc rớt kết nối mạng, LangChain không ném exception làm gián đoạn node `reporting`.

---

### GIAI ĐOẠN 2: PHẦN 3 — GIAO DIỆN DROPDOWN 3 MODE TRÊN LANGGRAPH STUDIO

#### Mục tiêu:
Cho phép người dùng lựa chọn 3 chế độ hoạt động trực quan thông qua Dropdown Menu trên LangGraph Studio UI mà không cần gõ JSON thủ công và không cần viết Web Portal mới.

#### Các tác vụ thực hiện:
1. **Nâng cấp Schema Trạng thái [`orchestrator/state.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/state.py)**:
   - Sử dụng kiểu `Literal` từ thư viện `typing`:
     ```python
     from typing import Literal, Optional, List, Dict, Any, Annotated

     InvestigateMode = Literal["botsv1_offline", "wazuh_live", "benchmark"]

     class CaseState(TypedDict):
         ioc: str                                            # Chỉ số xâm nhập (mặc định "40.80.148.42")
         mode: InvestigateMode                               # Tự động sinh Dropdown trên LangGraph Studio
         dataset_mode: Optional[Literal["standard", "lab_isolated"]]
         ...
     ```
   - *Lợi ích:* LangGraph Studio inspect `CaseState` và tự động biến trường `mode` thành hộp chọn thả xuống (Dropdown Select box) gồm 3 lựa chọn: `botsv1_offline`, `wazuh_live`, `benchmark`.

2. **Tạo `benchmark_node` trong [`orchestrator/nodes.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/nodes.py)**:
   - Hàm `benchmark_node(state: CaseState) -> Dict[str, Any]`:
     - Nhận lệnh từ StateGraph, kích hoạt `run_benchmark(skill="all", output_dir=state.get("output_dir", "./reports"))`.
     - Đọc nội dung `reports/BENCHMARK_SCORECARD.md` gán vào `final_report_md` và `final_report_path`.
     - Cập nhật chuỗi kiểm chứng `verification_chain` với kết quả benchmark để hiển thị ngay trên bảng tóm tắt của Studio.

3. **Thiết lập Rẽ nhánh Điều kiện (Conditional Routing) trong [`orchestrator/graph.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/graph.py)**:
   - Thêm hàm router `route_by_mode(state: CaseState) -> str`:
     - Nếu `state.get("mode") == "benchmark"` $\rightarrow$ trả về `"benchmark_node"`.
     - Ngược lại $\rightarrow$ trả về `"triage"`.
   - Cấu trúc đồ thị mới:
     ```python
     builder.add_conditional_edges(
         START,
         route_by_mode,
         {
             "benchmark_node": "benchmark_node",
             "triage": "triage"
         }
     )
     builder.add_edge("benchmark_node", END)
     ```

---

### GIAI ĐOẠN 3: ĐỒNG BỘ CLI & HƯỚNG DẪN SỬ DỤNG STUDIO

#### Các tác vụ thực hiện:
1. **Cập nhật [`main.py`](file:///c:/Users/mcbao/Desktop/soc-agent/main.py)**:
   - Tận dụng `observability.py` để tự động truyền `config` (tags, metadata, run_name) vào `graph.invoke(initial_state, config=run_config)`.
   - Đồng bộ hóa logic gọi graph cho cả 3 mode.
2. **Cập nhật tài liệu [`README.md`](file:///c:/Users/mcbao/Desktop/soc-agent/README.md)**:
   - Bổ sung ảnh minh họa/hướng dẫn cách chọn Dropdown 3 Mode trên LangGraph Studio.
   - Thêm phần cấu hình placeholder LangSmith API Key để người dùng chỉ cần paste key vào Doppler là kích hoạt ngay.

---

## 3. TIÊU CHÍ NGHIỆM THU (ACCEPTANCE CRITERIA)

| Tiêu chí | Phương thức Kiểm thử | Kết quả mong đợi |
| :--- | :--- | :--- |
| **Fail-Safe Observability** | Chạy kiểm thử khi không có `LANGSMITH_API_KEY` hoặc key là placeholder | Pipeline chạy hoàn tất 100%, không phát sinh lỗi ngoại lệ (zero exceptions) |
| **Studio Dropdown Schema** | Kiểm tra typing `CaseState.mode` qua Pydantic/TypedDict inspector | Type signature trả về `Literal['botsv1_offline', 'wazuh_live', 'benchmark']` |
| **Benchmark Mode Routing** | Gọi `graph.invoke({"ioc": "BENCHMARK", "mode": "benchmark"})` | Đồ thị rẽ trực tiếp sang `benchmark_node`, kết thúc tại `END` trong $<1$s |
| **BOTSv1 Mode Routing** | Gọi `graph.invoke({"ioc": "40.80.148.42", "mode": "botsv1_offline"})` | Đồ thị chạy đủ 6 phase, xuất báo cáo IR đầy đủ |
| **Wazuh Live Routing** | Gọi `graph.invoke({"ioc": "192.168.1.100", "mode": "wazuh_live"})` | Đồ thị truy vấn live indexer/manager |
| **Test Suite Toàn vẹn** | Chạy `pytest tests/` | Toàn bộ các test cũ + test mới đều **PASSED** |

---

## 4. MA TRẬN RỦI RO & GIẢI PHÁP PHÒNG NGỪA

> [!WARNING]
> - **Rủi ro rớt mạng LangSmith Cloud**: Khi LangSmith bảo trì hoặc server cloud rớt mạng giữa lúc Agent đang gửi trace, request có thể bị timeout 10-30s.
>   - *Giải pháp:* Đặt cờ `LANGSMITH_TRACING=false` làm mặc định an toàn cho đến khi người dùng chủ động bật, đồng thời thiết lập timeout 2 giây cho background exporter.
> - **Rủi ro thiếu `ioc` khi chọn chế độ Benchmark**: Người dùng chọn mode `benchmark` trên Studio nhưng quên nhập `ioc`.
>   - *Giải pháp:* Trong `CaseState`, đặt giá trị mặc định cho `ioc` là `"40.80.148.42"` (hoặc tự động điền `"BENCHMARK_TARGET"` nếu người dùng bỏ trống).
