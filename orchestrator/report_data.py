"""Report adapters for live cases, offline results, closures, and benchmarks.

Adapters only present existing analysis. They do not query telemetry, change
verdicts, or invent raw event IDs/GUID links for summarized offline evidence.
"""
import json
from pathlib import Path

from orchestrator.evidence import assess_evidence


def _load_result(state, key):
    value = state.get(key) or {}
    if not value or value.get("status") == "SKIPPED":
        return value
    if value.get("output_file"):
        path = Path(value["output_file"])
    else:
        return value
    if path.is_file():
        with path.open(encoding="utf-8") as stream:
            return json.load(stream)
    return value


def assessment_from_results(state):
    if state.get("evidence_assessment") is not None:
        return state["evidence_assessment"]
    if state.get("mode") == "benchmark":
        return {"event_count": 0, "processes": [], "connections": [], "findings": [],
                "telemetry_gaps": ["Các skill benchmark dùng bộ dữ liệu độc lập; không ghép thành một sự cố hoặc attack path."],
                "benchmark": True}
    host = _load_result(state, "host_evidence")
    network = _load_result(state, "network_evidence")
    records, connections, extra = [], [], []
    owner = state.get("victim_ip") or "unknown-endpoint"

    def reference(item, collection, index, filename):
        return item.get("evidence_ref") or {"index": "local-result:" + filename,
                                           "id": f"{collection}[{index}]"}

    for index, item in enumerate(host.get("suspicious_processes", [])):
        records.append({"timestamp": item.get("time") or item.get("utc_time"),
                        "agent": {"id": item.get("agent_id") or owner, "ip": owner},
                        "_evidence": reference(item, "suspicious_processes", index, "log_collector_result.json"),
                        "data": {"EventID": "1", "Image": item.get("image") or "",
                                 "CommandLine": item.get("command_line") or "", "ParentImage": item.get("parent_image") or "",
                                 "User": item.get("user"), "ProcessGuid": item.get("process_guid"),
                                 "ParentProcessGuid": item.get("parent_process_guid")}})
    for index, item in enumerate(host.get("network_connections", [])):
        if not item.get("destination_ip"):
            continue
        connections.append({**item, "agent_id": item.get("agent_id") or owner, "host": owner,
                            "src_ip": item.get("source_ip"),
                            "evidence_ref": reference(item, "network_connections", index, "log_collector_result.json")})
    for index, item in enumerate(host.get("file_creation_events", [])):
        extra.append({"kind": "file_creation", "status": "observed", "technique_id": None,
                      "timestamp": item.get("time"),
                      "detail": f"Tệp được ghi nhận: {item.get('target_filename')}; tiến trình: {item.get('image')}",
                      "evidence_refs": [reference(item, "file_creation_events", index, "log_collector_result.json")]})
    for index, item in enumerate(host.get("auth_anomalies", [])):
        extra.append({"kind": "authentication_summary", "status": "observed", "technique_id": None,
                      "timestamp": item.get("time"), "detail": json.dumps(item, ensure_ascii=False),
                      "evidence_refs": [reference(item, "auth_anomalies", index, "log_collector_result.json")]})
    for collection in ("critical_findings", "contextual_findings"):
        for index, item in enumerate(network.get(collection, [])):
            extra.append({"kind": "network_anomaly", "status": "suspicious" if collection == "critical_findings" else "observed",
                          "technique_id": None, "timestamp": item.get("time"),
                          "detail": f"{item.get('type')}: {item.get('value')} — {item.get('context', '')}",
                          "evidence_refs": [reference(item, collection, index, "network_analyzer_result.json")]})
    assessment = assess_evidence(records)
    assessment["connections"].extend(connections)
    assessment["findings"].extend(extra)
    assessment["event_count"] = len(records) + len(connections) + len(extra)
    assessment["requires_investigation"] = any(f.get("status") == "suspicious" for f in assessment["findings"])
    assessment["telemetry_gaps"] = [
        "HTML dựng từ kết quả phân tích offline; các tham chiếu local-result là vị trí trong JSON kết quả, không phải document ID SIEM.",
        "Không có GUID thì không nối quan hệ nhân quả; thiếu thời gian thì không đặt sự kiện lên một thời điểm giả."
    ]
    assessment["from_summary"] = True
    return assessment


def attach_html_output(state, result, llm_review=None, renderer=None):
    """A non-fatal, shared export hook for every report-producing route."""
    from orchestrator.html_report import render_html_report
    render = renderer or render_html_report
    merged = {**state, **result}
    merged["final_report_path"] = result.get("final_report_path") or result.get("scorecard_file")
    # Reuse metadata supplied by the existing report call; never infer here.
    presentation = getattr(llm_review, "presentation", None)
    if presentation and state.get("output_dir"):
        try:
            from orchestrator.case_presentation import persist
            persist(state["output_dir"], presentation, method="report-synthesis", model=getattr(llm_review, "model", None))
        except (ValueError, TypeError, OSError, AttributeError):
            result = {**result, "errors": list(result.get("errors") or []) + ["Presentation unavailable; original report remains available."]}
    if merged.get("mode") == "benchmark":
        merged["benchmark_results"] = result.get("details") or state.get("benchmark_results") or {}
    try:
        merged["evidence_assessment"] = assessment_from_results(merged)
        path = render(merged, state.get("output_dir"), llm_review=llm_review)
        # Allows regeneration of any mode, including early closures and benches.
        context = {key: merged.get(key) for key in (
            "ioc", "mode", "status", "victim_ip", "attacker_ip", "triage_context", "initial_hypothesis",
            "evidence_assessment", "benchmark_results", "final_report_path", "re_triage_reasoning")}
        context["total_time_sec"] = merged.get("total_time_sec")
        Path(path).with_name("html_report_context.json").write_text(
            json.dumps(context, ensure_ascii=False, indent=2), encoding="utf-8")
        return {**result, "final_report_html_path": path}
    except Exception as exc:
        return {**result, "final_report_html_path": None,
                "errors": list(result.get("errors") or []) + [
                    f"HTML report generation failed ({type(exc).__name__}); original report is available."]}
