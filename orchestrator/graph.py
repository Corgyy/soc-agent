from functools import wraps
from langgraph.graph import StateGraph, START, END
from orchestrator.state import CaseState
from orchestrator.schemas import CaseInputState
from orchestrator.case_store import record_lifecycle
from orchestrator.analyst_debugger import debugger, debugger_scope, live_trace_router_decision
from orchestrator.nodes import (
    triage_node,
    step_executor_node,
    reject_input_node,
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

def route_after_triage(state: CaseState) -> str:
    """
    Router phân tầng điều tra (Adaptive Tier Routing):
    - Mọi Alert có Playbook và chuỗi điều tra (investigation_chain) đều bắt buộc
      bước vào State Machine Re-Triage Loop (step_executor) để kiểm chứng bằng chứng.
    - Cảnh báo dưới ngưỡng mở ca (INFORMATIONAL_ONLY) KHÔNG được đóng sớm:
      vẫn đi trục điều tra chuyên sâu để tránh bỏ sót tấn công thật (A2).
    - Trường hợp không có chuỗi điều tra -> bắt đầu từ recon.
    """
    chain = state.get("mitre_context", {}).get("investigation_chain", [])
    tier = state.get("investigation_tier", "full_ir")
    triage_ctx = state.get("triage_context") or {}
    status = state.get("status") or triage_ctx.get("status")

    if status == "INVALID_INPUT":
        decision = "reject_input"
        reason = "Input không hợp lệ -> dừng trước khi gọi bất kỳ skill/LLM nào"
    elif status == "INFORMATIONAL_ONLY":
        decision = "recon"
        reason = "Cảnh báo dưới ngưỡng mở ca -> vẫn điều tra đầy đủ (A2), không đóng sớm"
    elif chain and len(chain) > 0:
        decision = "step_executor"
        reason = f"Cảnh báo có Playbook và chuỗi kiểm chứng ({len(chain)} bước) -> Bắt đầu Re-Triage Loop"
    else:
        decision = "recon"
        reason = "Không có Playbook bước kiểm chứng -> Bắt đầu trục điều tra chuyên sâu"
    live_trace_router_decision(
        router_name="route_after_triage",
        decision=decision,
        reason=reason,
        criteria={"chain_len": len(chain) if chain else 0, "tier": tier, "status": status}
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

def _with_debugger(fn, reset_first: bool = False):
    """Chạy node/router trong phạm vi logger của đúng investigation."""
    @wraps(fn)
    def wrapper(state, *args, **kwargs):
        key = (state or {}).get("output_dir") or (state or {}).get("run_id") or "default"
        with debugger_scope(key):
            if reset_first:
                debugger.reset()
            try:
                result = fn(state, *args, **kwargs)
            except Exception:
                if state.get("output_dir"):
                    record_lifecycle(state, fn.__name__, "failed")
                    from orchestrator.case_presentation import ensure_run_presentation
                    ensure_run_presentation(state["output_dir"])
                raise
            if isinstance(result, dict):
                merged = {**state, **result}
                if merged.get("output_dir"):
                    terminal = fn.__name__ in ("report_node", "reject_input_node", "close_benign_node")
                    record_lifecycle(merged, fn.__name__, "completed" if terminal else "running")
                    if terminal and fn.__name__ != "reject_input_node":
                        from orchestrator.case_presentation import ensure_run_presentation
                        ensure_run_presentation(merged["output_dir"])
            return result
    return wrapper


def create_investigation_graph():
    """
    Xây dựng Đồ thị Điều tra Sự cố Chuyên sâu State Machine Re-Triage Loop:
    1. Phase 0: Triage & Initial Hypothesis (triage_node)
    2. State Machine Re-Triage Loop:
       - step_executor: Chạy từng bước truy vấn SOP
       - re_triage_router: LLM Arbiter + Code Sanity Guardrails đánh giá bằng chứng
       - close_benign: Đóng False Positive an toàn (chỉ khi có bằng chứng)
    3. Phase 1: OSINT Threat Intelligence (recon_node)
    4. Phase 2a: Sysmon Host Telemetry Collection (host_investigation)
    5. Phase 2b: Suricata/Zeek Network Telemetry Analysis (network_investigation)
    6. Phase 3: Cross-Telemetry Evidence Correlation & Scoring (correlation_node)
    7. Phase 4: Dynamic Bounded Pivot Investigation (pivot_recon)
    8. Phase 5: DeepSeek LLM Root Cause & Sigma Synthesis (reporting_node)

    Mọi cảnh báo — kể cả INFORMATIONAL_ONLY — đều đi qua recon/host/network/reporting.
    Không còn nhánh đóng sớm fast_path (BUG-01 A2).
    """
    builder = StateGraph(CaseState, input_schema=CaseInputState)

    # 1. Khai báo các Node nghiệp vụ
    builder.add_node("triage", _with_debugger(triage_node, reset_first=True))
    builder.add_node("reject_input", _with_debugger(reject_input_node))
    builder.add_node("step_executor", _with_debugger(step_executor_node))
    builder.add_node("close_benign", _with_debugger(close_benign_node))
    builder.add_node("recon", _with_debugger(recon_node))
    builder.add_node("host_investigation", _with_debugger(host_node))
    builder.add_node("network_investigation", _with_debugger(network_node))
    builder.add_node("correlation", _with_debugger(correlation_node))
    builder.add_node("pivot_recon", _with_debugger(pivot_node))
    builder.add_node("reporting", _with_debugger(report_node))

    # 2. Bắt đầu luồng điều tra trực tiếp từ Triage
    builder.add_edge(START, "triage")

    # 3. Phân tầng thích ứng ngay sau Triage
    builder.add_conditional_edges(
        "triage",
        _with_debugger(route_after_triage),
        {
            "reject_input": "reject_input",
            "step_executor": "step_executor",
            "recon": "recon"
        }
    )

    # 4. Vòng lặp State Machine Re-Triage Loop
    builder.add_conditional_edges(
        "step_executor",
        _with_debugger(re_triage_router),
        {
            "close_benign": "close_benign",
            "step_executor": "step_executor",
            "recon": "recon",
            "reporting": "reporting"
        }
    )

    # Điểm dừng sớm hợp lệ: False Positive có bằng chứng, hoặc input bị từ chối.
    builder.add_edge("close_benign", END)
    builder.add_edge("reject_input", END)

    # Trục điều tra chuyên sâu đa nguồn (Phase 1 -> Phase 2 -> Phase 3 -> Phase 4 -> Phase 5)
    builder.add_edge("recon", "host_investigation")
    builder.add_edge("recon", "network_investigation")
    builder.add_edge("host_investigation", "correlation")
    builder.add_edge("network_investigation", "correlation")
    builder.add_conditional_edges(
        "correlation",
        _with_debugger(route_after_correlation),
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
