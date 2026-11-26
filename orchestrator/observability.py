import os
from typing import Dict, Any, Optional


def remote_trace_status(trace_id: Optional[str]) -> Dict[str, Any]:
    """Check an actual recorded trace ID without inventing a remote URL."""
    if not trace_id:
        return {"status": "unavailable", "reason": "No trace ID was recorded"}
    if not is_langsmith_enabled():
        return {"status": "disabled", "traceId": trace_id}
    try:
        from langsmith import Client
        client = Client()
        run = client.read_run(trace_id)
        return {"status": "available", "traceId": str(run.trace_id), "runId": str(run.id),
                "url": client.get_run_url(run=run)}
    except Exception as exc:
        return {"status": "unavailable", "traceId": trace_id, "reason": type(exc).__name__}

def is_placeholder_key(key: Optional[str]) -> bool:
    """Kiểm tra xem LangSmith API Key có phải là placeholder hoặc chưa được cấu hình."""
    if not key:
        return True
    k = key.strip()
    if k == "":
        return True
    placeholders = [
        "placeholder",
        "placeholder_langsmith_api_key",
        "lsv2_pt_your_key_here",
        "your_langsmith_api_key",
        "none",
        "null"
    ]
    return any(p in k.lower() for p in placeholders)

def is_langsmith_enabled() -> bool:
    """
    Xác định xem tính năng Tracing của LangSmith có thực sự sẵn sàng để sử dụng hay không.
    Trả về False nếu:
    - LANGSMITH_TRACING không phải là 'true'
    - Hoặc LANGSMITH_API_KEY là placeholder / rỗng.
    """
    tracing_env = os.getenv("LANGSMITH_TRACING", "").strip().lower()
    if tracing_env != "true":
        return False
    
    api_key = os.getenv("LANGSMITH_API_KEY", "")
    return not is_placeholder_key(api_key)

def get_run_config(
    mode: str = "botsv1_offline",
    ioc: Optional[str] = None,
    dataset_mode: Optional[str] = "standard"
) -> Dict[str, Any]:
    """
    Khởi tạo từ điển RunnableConfig cho LangGraph invoke.
    Tự động gắn tag, metadata và run_name phục vụ theo dõi vết chuyên sâu trên LangSmith.
    Nếu LangSmith chưa bật hoặc key là placeholder, trả về cấu hình an toàn (Safe Config).
    """
    clean_mode = str(mode or "botsv1_offline")
    clean_ioc = str(ioc or "BENCHMARK_TARGET")
    
    run_name = f"SOC-Benchmark" if clean_mode == "benchmark" else f"SOC-IR-{clean_mode}-{clean_ioc}"
    tags = [clean_mode, f"ioc:{clean_ioc}", "soc-incident-response", "v2-langgraph"]
    metadata = {
        "mode": clean_mode,
        "ioc": clean_ioc,
        "dataset_mode": str(dataset_mode or "standard"),
        "platform": "windows" if os.name == "nt" else "linux",
        "tracing_status": "active" if is_langsmith_enabled() else "disabled_or_placeholder"
    }

    config: Dict[str, Any] = {
        "run_name": run_name,
        "tags": tags,
        "metadata": metadata
    }

    # Bọc an toàn: nếu LangSmith không bật, không ép buộc load tracer bên ngoài
    return config

def format_cognitive_metadata(
    initial_hypothesis: Optional[Dict[str, Any]] = None,
    re_triage_verdict: Optional[str] = None,
    re_triage_action: Optional[str] = None,
    re_triage_reasoning: Optional[str] = None,
    mitre_technique: Optional[str] = None
) -> Dict[str, Any]:
    """
    Chuẩn hóa các thuộc tính tư duy nhận thức (Cognitive Tracing Attributes / XAI)
    để hiển thị trực quan trên Run Tree và Metadata của LangSmith Cloud.
    Chuyên viên SOC có thể xem rõ giả thuyết, ý đồ đối thủ, bằng chứng dẫn chứng và phán quyết.
    """
    meta = {}
    if initial_hypothesis:
        meta["hypothesis_intent"] = initial_hypothesis.get("suspected_intent", "N/A")
        meta["hypothesis_technique"] = initial_hypothesis.get("mitre_technique_hypothesis", "N/A")
        meta["hypothesis_threat_level"] = initial_hypothesis.get("threat_level", "MEDIUM")
    if re_triage_verdict:
        meta["re_triage_verdict"] = re_triage_verdict
    if re_triage_action:
        meta["re_triage_action"] = re_triage_action
    if re_triage_reasoning:
        meta["re_triage_reasoning"] = re_triage_reasoning
    if mitre_technique:
        meta["mitre_technique"] = mitre_technique
    return meta
