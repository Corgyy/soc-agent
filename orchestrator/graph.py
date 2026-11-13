from langgraph.graph import StateGraph, START, END
from orchestrator.state import CaseState
from orchestrator.analyst_debugger import live_trace_router_decision
from orchestrator.nodes import (
    triage_node,
    fast_path_node,
    step_executor_node,
    close_benign_node,
    re_triage_router,
    recon_node,
    host_node,
    network_node,
    correlation_node,
    pivot_node,
    report_node,
    benchmark_node
)

def route_investigation_mode(state: CaseState) -> str:
    """
    Router điều hướng cấp cao nhất theo chế độ chạy được chọn trên LangGraph Studio hoặc CLI.
    - 'benchmark' -> Chạy Benchmark Runner đánh giá năng lực skill, sau đó kết thúc (END).
    - Mặc định / chế độ khác -> Bắt đầu quy trình điều tra thích ứng (Triage Node).
    """
    mode = state.get("mode")
    if mode == "benchmark":
        decision = "benchmark_runner"
        reason = "Chế độ benchmark được chọn -> Chạy Benchmark Runner đánh giá năng lực skill"
    else:
        decision = "triage"
        reason = "Chế độ điều tra sự cố -> Bắt đầu quy trình Triage"
    live_trace_router_decision(
        router_name="route_investigation_mode",
        decision=decision,
        reason=reason,
        criteria={"mode": mode}
    )
    return decision

def route_after_triage(state: CaseState) -> str:
    """
    Router phân tầng điều tra thích ứng (Adaptive Tier Routing):
    - Mọi Alert có Playbook và chuỗi điều tra (investigation_chain) đều bắt buộc
      bước vào State Machine Re-Triage Loop (step_executor) để kiểm chứng bằng chứng.
    - Trường hợp không có chuỗi điều tra:
      + Nếu investigation_tier == 'fast_path' và không có cảnh báo endpoint -> rẽ fast_path.
      + Hoặc nếu status == 'INFORMATIONAL_ONLY' -> rẽ fast_path (đóng nhanh 0 token).
      + Ngược lại -> bắt đầu trực tiếp từ trục điều tra chuyên sâu OSINT (recon).
    """
    chain = state.get("mitre_context", {}).get("investigation_chain", [])
    tier = state.get("investigation_tier", "full_ir")
    triage_ctx = state.get("triage_context") or {}
    status = state.get("status") or triage_ctx.get("status")
    is_endpoint_alert = bool(triage_ctx.get("agent_id") or (triage_ctx.get("inferred_entities", {}).get("agent_ids")))
    
    if status == "INFORMATIONAL_ONLY":
        decision = "fast_path"
        reason = "Cảnh báo dưới ngưỡng mở ca (INFORMATIONAL_ONLY) -> Đóng ticket nhanh qua Fast-Path"
    elif chain and len(chain) > 0:
        decision = "step_executor"
        reason = f"Cảnh báo có Playbook và chuỗi kiểm chứng ({len(chain)} bước) -> Bắt đầu Re-Triage Loop"
    elif tier == "fast_path" and not is_endpoint_alert:
        decision = "fast_path"
        reason = "Phân tầng Fast-Path (Ngoại vi bị chặn, không phát sinh trên Endpoint) -> Đóng ticket nhanh 0 token"
    else:
        decision = "recon"
        reason = "Cảnh báo Endpoint hoặc không có Playbook bước kiểm chứng -> Bắt đầu trục điều tra chuyên sâu"
    live_trace_router_decision(
        router_name="route_after_triage",
        decision=decision,
        reason=reason,
        criteria={"chain_len": len(chain) if chain else 0, "tier": tier, "is_endpoint_alert": is_endpoint_alert, "status": status}
    )
    return decision

def route_after_correlation(state: CaseState) -> str:
    """
    Router kiểm soát vòng lặp đào sâu điều tra (Dynamic Bounded Pivot Router):
    - Nếu phát hiện IOC mới và pivot_count < 1 -> quay lại pivot_recon (tối đa 1 vòng lặp).
    - Ngược lại -> chuyển thẳng đến tổng hợp báo cáo (reporting).
    """
    needs_pivot = state.get("needs_pivot", False)
    pivot_cnt = state.get("pivot_count", 0) or 0
    if needs_pivot and pivot_cnt < 1:
        decision = "pivot_recon"
        reason = "Phát hiện IOC mới từ tương quan chéo và chưa vượt giới hạn pivot -> Đào sâu điều tra (Bounded Pivot)"
    else:
        decision = "reporting"
        reason = "Không có IOC mới hoặc đã hoàn thành pivot -> Chuyển sang tổng hợp báo cáo"
    live_trace_router_decision(
        router_name="route_after_correlation",
        decision=decision,
        reason=reason,
        criteria={"needs_pivot": needs_pivot, "pivot_count": pivot_cnt}
    )
    return decision

def create_investigation_graph():
    """
    Xây dựng Đồ thị Điều tra Sự cố Chuyên sâu State Machine Re-Triage Loop:
    1. Phase 0: Triage & Initial Hypothesis (triage_node)
    2. Tier 1 Fast-Path: Tóm tắt xác định 0 token đóng ticket <1s (fast_path_node)
    3. State Machine Re-Triage Loop:
       - step_executor: Chạy từng bước truy vấn SOP
       - re_triage_router: LLM Arbiter + Code Sanity Guardrails đánh giá bằng chứng
       - close_benign: Đóng False Positive an toàn
    4. Phase 1: OSINT Threat Intelligence (recon_node)
    5. Phase 2a: Sysmon Host Telemetry Collection (host_investigation)
    6. Phase 2b: Suricata/Zeek Network Telemetry Analysis (network_investigation)
    7. Phase 3: Cross-Telemetry Evidence Correlation & Scoring (correlation_node)
    8. Phase 4: Dynamic Bounded Pivot Investigation (pivot_recon)
    9. Phase 5: DeepSeek LLM Root Cause & Sigma Synthesis (reporting_node)
    """
    builder = StateGraph(CaseState)

    # 1. Khai báo các Node nghiệp vụ
    builder.add_node("triage", triage_node)
    builder.add_node("fast_path", fast_path_node)
    builder.add_node("step_executor", step_executor_node)
    builder.add_node("close_benign", close_benign_node)
    builder.add_node("recon", recon_node)
    builder.add_node("host_investigation", host_node)
    builder.add_node("network_investigation", network_node)
    builder.add_node("correlation", correlation_node)
    builder.add_node("pivot_recon", pivot_node)
    builder.add_node("reporting", report_node)

    # 2. Bắt đầu luồng điều tra trực tiếp từ Triage
    builder.add_edge(START, "triage")

    # 3. Phân tầng thích ứng ngay sau Triage
    builder.add_conditional_edges(
        "triage",
        route_after_triage,
        {
            "fast_path": "fast_path",
            "step_executor": "step_executor",
            "recon": "recon"
        }
    )

    # 4. Vòng lặp State Machine Re-Triage Loop
    builder.add_conditional_edges(
        "step_executor",
        re_triage_router,
        {
            "close_benign": "close_benign",
            "step_executor": "step_executor",
            "recon": "recon",
            "reporting": "reporting"
        }
    )

    # Các điểm dừng sớm (Deterministic Exits)
    builder.add_edge("fast_path", END)
    builder.add_edge("close_benign", END)

    # Trục điều tra chuyên sâu đa nguồn (Phase 1 -> Phase 2 -> Phase 3 -> Phase 4 -> Phase 5)
    builder.add_edge("recon", "host_investigation")
    builder.add_edge("recon", "network_investigation")
    builder.add_edge("host_investigation", "correlation")
    builder.add_edge("network_investigation", "correlation")
    builder.add_conditional_edges(
        "correlation",
        route_after_correlation,
        {
            "pivot_recon": "pivot_recon",
            "reporting": "reporting"
        }
    )
    builder.add_edge("pivot_recon", "reporting")
    builder.add_edge("reporting", END)

    # 5. Biên dịch đồ thị
    return builder.compile()

def create_benchmark_graph():
    """
    Đồ thị Benchmark Độc lập: Chạy đánh giá năng lực skill trên kho log mẫu data/logs_json/.
    Tách biệt thành đồ thị riêng để không làm biến dạng layout đồ thị điều tra chính trên LangGraph Studio.
    """
    builder = StateGraph(CaseState)
    builder.add_node("benchmark_runner", benchmark_node)
    builder.add_edge(START, "benchmark_runner")
    builder.add_edge("benchmark_runner", END)
    return builder.compile()

# Biến graph toàn cục phục vụ LangGraph Studio và file main.py
graph = create_investigation_graph()
investigation_graph = graph
benchmark_graph = create_benchmark_graph()
