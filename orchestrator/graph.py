from langgraph.graph import StateGraph, START, END
from orchestrator.state import CaseState
from orchestrator.nodes import (
    triage_node,
    recon_node,
    host_node,
    network_node,
    correlation_node,
    pivot_node,
    report_node
)

def create_investigation_graph():
    """
    Xây dựng Đồ thị LangGraph StateGraph điều phối 6 giai đoạn điều tra sự cố.
    Bao gồm nhánh rẽ song song (Fan-out) cho Host & Network forensics,
    và hội tụ (Fan-in) tại Correlation node.
    """
    builder = StateGraph(CaseState)

    # 1. Khai báo các Node
    builder.add_node("triage", triage_node)
    builder.add_node("recon", recon_node)
    builder.add_node("host_investigation", host_node)
    builder.add_node("network_investigation", network_node)
    builder.add_node("correlation", correlation_node)
    builder.add_node("pivot_recon", pivot_node)
    builder.add_node("reporting", report_node)

    # 2. Thiết lập luồng tuần tự ban đầu
    builder.add_edge(START, "triage")
    builder.add_edge("triage", "recon")

    # 3. Rẽ nhánh song song (Fan-out): Recon -> Host VÀ Recon -> Network
    builder.add_edge("recon", "host_investigation")
    builder.add_edge("recon", "network_investigation")

    # 4. Hội tụ nhánh (Fan-in): Host -> Correlation VÀ Network -> Correlation
    builder.add_edge("host_investigation", "correlation")
    builder.add_edge("network_investigation", "correlation")

    # 5. Các bước tiếp theo
    builder.add_edge("correlation", "pivot_recon")
    builder.add_edge("pivot_recon", "reporting")
    builder.add_edge("reporting", END)

    # 6. Biên dịch đồ thị
    return builder.compile()

# Biến graph toàn cục để phục vụ LangGraph Studio và file main.py
graph = create_investigation_graph()
