import os
import re
import json
import time
import hashlib
from datetime import datetime, timezone, timedelta
from typing import Dict, Any
from orchestrator.evidence import (deduplicate, infer_entities, assess_evidence,
                                   assessment_markdown, normalize_event, matches_ioc,
                                   parse_timestamp, prioritize_processes,
                                   extract_portproxy_links)
from orchestrator.schemas import validate_case_input
from orchestrator.ioc_parser import parse_ioc
from orchestrator.run_paths import resolve_output_dir
from orchestrator.html_report import render_html_report
from orchestrator.report_data import attach_html_output
from orchestrator.analyst_debugger import debugger, live_trace_router_decision
from orchestrator.code_tracer import audit_step
from orchestrator.state import CaseState
from orchestrator.mitre_provider import MitreAttckProvider
from orchestrator.playbook_engine import PlaybookEngine
from orchestrator.adapters import (
    run_alert_triage,
    run_initial_recon,
    run_log_collector,
    run_network_analyzer,
    run_correlation_analyzer,
    run_pivot_recon
)
from orchestrator.llm import (
    generate_ai_analysis,
    generate_initial_hypothesis_with_llm,
    evaluate_re_triage_evidence,
    code_sanity_guardrail,
    generate_mitre_technique_mapping
)

def _live_search(client, method, *args, **kwargs):
    """Keep received evidence on transport failure; query audit stays error/partial."""
    from orchestrator.wazuh_api_client import WazuhQueryError
    try:
        return getattr(client, method)(*args, **kwargs)
    except WazuhQueryError:
        partial = client.last_query.get("results") or []
        if method in ("search_alerts_by_ioc", "search_network_events") and args:
            partial = [event for event in partial if matches_ioc(event, args[0])]
        client.last_search.update(status="error", partial=bool(partial),
                                  query_id=client.last_query.get("query_id"))
        return partial


def clean_ioc(raw_ioc: Any) -> str:
    """
    Chuẩn hóa và làm sạch target IOC.
    Xử lý trường hợp người dùng dán cả chuỗi JSON {"ioc": "40.80.148.42"} vào ô input trên LangGraph Studio.
    """
    if not raw_ioc:
        return "unknown_ioc"
    s = str(raw_ioc).strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, dict) and "ioc" in parsed:
                s = str(parsed["ioc"]).strip()
        except Exception:
            m = re.search(r'[\'"]?ioc[\'"]?\s*:\s*[\'"]?([^\s\'"}]+)[\'"]?', s)
            if m:
                s = m.group(1).strip()
    s = s.replace("\n", "").replace("\r", "").strip()
    return s

def _derive_ioc_from_events(events) -> str:
    for event in events or []:
        data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
        value = (data.get("srcip") or data.get("SourceIp") or event.get("src_ip")
                 or event.get("agent", {}).get("ip"))
        if value:
            return str(value)
    return "UNKNOWN_SELECTOR"


def safe_report_basename(ioc: Any, max_len: int = 64) -> str:
    """Filesystem-safe, bounded report filename component (BUG-07)."""
    raw = str(ioc if ioc is not None else "UNKNOWN")
    safe = re.sub(r"[^\w.-]", "_", raw).strip("._") or "UNKNOWN"
    if len(safe) > max_len:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        safe = safe[: max_len - 9] + "_" + digest
    return safe


def is_rfc1918(ip: Any) -> bool:
    """Kiểm tra xem địa chỉ IP có thuộc dải mạng nội bộ RFC1918 hay không."""
    if not ip or str(ip) == "Unknown":
        return False
    parts = str(ip).strip().split(".")
    if len(parts) == 4:
        try:
            p0, p1 = int(parts[0]), int(parts[1])
            if p0 == 10:
                return True
            if p0 == 172 and 16 <= p1 <= 31:
                return True
            if p0 == 192 and p1 == 168:
                return True
        except Exception:
            pass
    return False

@audit_step("Giai đoạn 0: Sàng lọc Triage", "Thẩm định sơ bộ cảnh báo, xác định thực thể và phân tầng điều tra ban đầu")
def triage_node(state: CaseState) -> Dict[str, Any]:
    """
    Phase 0: Định danh Use Case, Sàng lọc cảnh báo ban đầu & Khởi tạo Giả thuyết (OODA Step 1).
    Sử dụng LLM DeepSeek để nhận diện ý đồ đối thủ (Initial Hypothesis), xóa bỏ hardcode phỏng đoán.
    """
    out_dir = resolve_output_dir(state.get("output_dir"), state.get("ioc"))
    os.makedirs(out_dir, exist_ok=True)
    triage_path = os.path.join(out_dir, "triage_context.json")
    from orchestrator.case_store import record_lifecycle
    record_lifecycle({**state, "output_dir": out_dir}, "triage_node")
    raw_ioc = state.get("ioc")
    
    # Auto-unpack nested JSON object if the user pasted the entire config payload into the 'ioc' field on Studio
    if isinstance(raw_ioc, str) and raw_ioc.strip().startswith("{") and raw_ioc.strip().endswith("}"):
        try:
            parsed = json.loads(raw_ioc.strip())
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if k not in state or state[k] is None or (k == "ioc" and state[k] == raw_ioc):
                        state[k] = v
                raw_ioc = state.get("ioc")
        except Exception:
            pass

    normalized_state, input_errors = validate_case_input(state)
    if input_errors:
        report_file = os.path.join(out_dir, "invalid_input_summary.md")
        content = (
            "# YÊU CẦU ĐIỀU TRA KHÔNG HỢP LỆ (INVALID INPUT)\n\n"
            + "\n".join(f"- {error}" for error in input_errors)
            + "\n"
        )
        with open(report_file, "w", encoding="utf-8") as handle:
            handle.write(content)
        return {
            "ioc": None,
            "output_dir": out_dir,
            "mode": state.get("mode"),
            "status": "INVALID_INPUT",
            "final_report_path": report_file,
            "final_report_md": content,
            "triage_context": {"status": "INVALID_INPUT", "errors": input_errors},
            "errors": input_errors,
            "verification_chain": [{
                "phase": "Input validation",
                "tool": "validate_case_input",
                "timestamp": str(datetime.now(timezone.utc)),
                "status": "REJECTED",
                "errors": input_errors,
            }],
        }

    state = normalized_state
    raw_ioc = state.get("ioc")
    target_ts = state.get("target_timestamp")
    start_time = state.get("start_time")
    end_time = state.get("end_time")
    user_window = state.get("time_window_minutes")
    window_min = user_window or 15
    min_lvl = state.get("min_severity_level")
    ioc = clean_ioc(raw_ioc) if raw_ioc and str(raw_ioc).strip() not in ("", "unknown_ioc", "None") else "unknown_ioc"
    original_ioc = ioc
    ioc_info = parse_ioc(ioc)
    ioc = ioc_info["value"]
    ioc_port = ioc_info["port"]
    rule_id = state.get("rule_id")
    document_id = state.get("document_id")
    document_index = state.get("document_index")
    source_ip = state.get("source_ip")
    dest_ip = state.get("dest_ip")
    structured_port = state.get("port")
    wazuh_search = None
    evidence_assessment = None
    wazuh_case_file = None
    query_history = []
    mode = state.get("mode")
    alert_f = state.get("alert_file") or "./data/alerts_trigger_botsv1.json"
    sysmon_f = state.get("sysmon_file") or "./data/sysmon_logs_botsv1.json"

    is_wazuh_offline = (mode == "wazuh_offline")
    if not is_wazuh_offline and mode != "wazuh_live" and os.path.exists(alert_f):
        try:
            with open(alert_f, "r", encoding="utf-8", errors="ignore") as f_chk:
                for line in f_chk:
                    line = line.strip()
                    if line:
                        sample = json.loads(line)
                        if isinstance(sample, dict) and ("rule" in sample or "agent" in sample):
                            is_wazuh_offline = True
                        break
        except Exception:
            pass

    # Mode 3: Live Wazuh SIEM REST API or Offline Wazuh Ingestion
    if mode == "wazuh_live" or is_wazuh_offline:
        if mode == "wazuh_live":
            from orchestrator.wazuh_api_client import WazuhLiveClient
            client = WazuhLiveClient()
            if hasattr(client, "enable_partitioned_scope"): client.enable_partitioned_scope()
            client.audit_directory = out_dir
            case_data = state.get("case_data")
            if case_data:
                trigger = case_data.get("trigger_alert")
                children = case_data.get("child_alerts") or []
                live_hits = [trigger] + [c for c in children if c != trigger] if trigger else children
                all_ts = [c.get("timestamp") for c in live_hits if isinstance(c, dict) and c.get("timestamp")]
                wazuh_search = {
                    "time_range": {"gte": min(all_ts), "lte": max(all_ts)} if all_ts else None,
                    "status": "matched",
                    "attempts": [{"returned_count": len(live_hits), "candidates_evaluated": len(live_hits)}]
                }
            elif document_id:
                live_hits = _live_search(client, "search_by_document_id",
                    document_id,
                    index_pattern=document_index or "wazuh-alerts-*,wazuh-archives-*",
                )
                if ioc and ioc != "unknown_ioc":
                    live_hits = [event for event in live_hits if matches_ioc(event, ioc)]
                else:
                    ioc = _derive_ioc_from_events(live_hits)
                wazuh_search = {
                    "time_range": None,
                    "status": "matched" if live_hits else "not_found",
                    "attempts": [{"returned_count": len(live_hits),
                                  "candidates_evaluated": len(live_hits)}],
                    "selectors": {"document_id": document_id, "document_index": document_index},
                }
            elif source_ip or dest_ip or structured_port:
                live_hits = _live_search(client, "search_alerts_by_entities",
                    source_ip=source_ip, dest_ip=dest_ip, port=structured_port,
                    rule_id=rule_id, start_time=start_time, end_time=end_time,
                )
                if ioc and ioc != "unknown_ioc":
                    live_hits = [event for event in live_hits if matches_ioc(event, ioc)]
                else:
                    ioc = _derive_ioc_from_events(live_hits)
                wazuh_search = {
                    "time_range": {"gte": start_time, "lte": end_time} if start_time and end_time else None,
                    "status": "matched" if live_hits else "not_found",
                    "attempts": [{"returned_count": len(live_hits),
                                  "candidates_evaluated": len(live_hits)}],
                    "selectors": {"source_ip": source_ip, "dest_ip": dest_ip,
                                  "port": structured_port, "rule_id": rule_id},
                }
            elif rule_id:
                time_range = {"gte": start_time, "lte": end_time} if start_time and end_time else None
                live_hits = _live_search(client, "search_alerts_by_rule_id", rule_id, time_range=time_range)
                if ioc and ioc != "unknown_ioc":
                    live_hits = [event for event in live_hits if matches_ioc(event, ioc)]
                else:
                    ioc = _derive_ioc_from_events(live_hits)
                wazuh_search = {
                    "time_range": time_range,
                    "status": "matched" if live_hits else "not_found",
                    "attempts": [{"returned_count": len(live_hits),
                                  "candidates_evaluated": len(live_hits)}],
                    "selectors": {"rule_id": rule_id},
                }
            elif start_time and end_time:
                candidate_alerts = _live_search(client, "search_alerts_by_time_window",
                    start_time, end_time, min_level=min_lvl or 0, ioc=ioc
                )
                if ioc and ioc != "unknown_ioc":
                    candidate_alerts = [event for event in candidate_alerts if matches_ioc(event, ioc)]
                live_hits = candidate_alerts
                wazuh_search = {
                    "time_range": {"gte": start_time, "lte": end_time},
                    "status": "matched" if candidate_alerts else "not_found",
                    "attempts": [{"returned_count": len(candidate_alerts),
                                  "candidates_evaluated": len(candidate_alerts)}],
                }
                if candidate_alerts and (not ioc or ioc == "unknown_ioc"):
                    trigger = candidate_alerts[0]
                    t_data = trigger.get("data", {}) if isinstance(trigger.get("data"), dict) else {}
                    ioc = (
                        t_data.get("srcip")
                        or t_data.get("SourceIp")
                        or trigger.get("src_ip")
                        or trigger.get("agent", {}).get("ip")
                        or "Unknown_Src"
                    )
            elif (not raw_ioc or str(raw_ioc).strip() in ("", "unknown_ioc", "None")) and target_ts:
                # TIME-FIRST HUNTING (Zero-IOC)
                try:
                    ts_anchor = datetime.fromisoformat(str(target_ts).replace("Z", "+00:00"))
                except Exception:
                    ts_anchor = datetime.now(timezone.utc)
                t_start = (ts_anchor - timedelta(minutes=window_min)).isoformat()
                t_end = (ts_anchor + timedelta(minutes=window_min)).isoformat()
                candidate_alerts = _live_search(client, "search_alerts_by_time_window", t_start, t_end, min_level=min_lvl)
                wazuh_search = {
                    "time_range": {"gte": t_start, "lte": t_end},
                    "status": "matched" if candidate_alerts else "not_found",
                    "attempts": [{"returned_count": len(candidate_alerts), "candidates_evaluated": len(candidate_alerts)}]
                }
                if candidate_alerts:
                    trigger = candidate_alerts[0]
                    t_data = trigger.get("data", {}) if isinstance(trigger.get("data"), dict) else {}
                    ioc = (
                        t_data.get("srcip")
                        or t_data.get("SourceIp")
                        or trigger.get("src_ip")
                        or trigger.get("agent", {}).get("ip")
                        or "Unknown_Src"
                    )
                    live_hits = candidate_alerts
                else:
                    live_hits = []
                    ioc = "TIME_WINDOW_NO_ALERT"
            else:
                if target_ts:
                    try:
                        live_hits = _live_search(client, "search_alerts_by_ioc",
                            ioc, target_timestamp=target_ts,
                            window_minutes=user_window, port=ioc_port,
                        )
                    except TypeError:
                        live_hits = _live_search(client, "search_alerts_by_ioc", ioc, target_timestamp=target_ts)
                else:
                    try:
                        live_hits = _live_search(client, "search_alerts_by_ioc",
                            ioc, window_minutes=user_window, port=ioc_port
                        )
                    except TypeError:
                        live_hits = _live_search(client, "search_alerts_by_ioc", ioc)
                wazuh_search = client.last_search

            failed_queries = [q for q in client.query_audit if q.get("status") == "error"]
            if failed_queries:
                wazuh_search = {**(wazuh_search or {}), "status": "error", "partial": bool(live_hits),
                                "failed_query_ids": [q.get("query_id") for q in failed_queries]}
            if not live_hits and not failed_queries and (wazuh_search or {}).get("time_range"):
                # A zero-alert result is not a zero-telemetry result. Reuse the
                # existing Indexer boundary without a rule/severity filter.
                search_range = wazuh_search["time_range"]
                if original_ioc not in ("unknown_ioc", "None", ""):
                    live_hits = _live_search(client, "search_network_events", ioc, time_range=search_range)
                else:
                    query = {"size": 500, "query": {"bool": {"filter": [
                        {"range": {client.time_field: client._time_range(search_range)}}]}},
                        "sort": [{client.time_field: {"order": "desc"}}]}
                    client._apply_replay_filter(query)
                    live_hits = _live_search(client, "_query_indexer", query)
                    if live_hits:
                        ioc = _derive_ioc_from_events(live_hits)
                wazuh_search["seed_source"] = "raw_fallback"
                wazuh_search["status"] = "matched_raw" if live_hits else "not_found"

            trigger_threshold = (
                state.get("trigger_min_level")
                or state.get("min_severity_level")
                or client.cfg.get("trigger_min_level", 10)
            )
        else:
            # Mode: Offline Wazuh SIEM Export
            offline_events = []
            if os.path.exists(alert_f):
                debugger.record_file_access(alert_f, "READ", f"Đọc tệp cảnh báo Wazuh offline để trích xuất telemetry IOC {ioc}", actor="triage_node")
                with open(alert_f, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read().strip()
                    if content.startswith("["):
                        try:
                            items = json.loads(content)
                            if isinstance(items, list):
                                for item in items:
                                    if isinstance(item, dict):
                                        offline_events.append(normalize_event(item))
                        except Exception:
                            pass
                    else:
                        for line in content.splitlines():
                            line = line.strip()
                            if not line: continue
                            try:
                                record = json.loads(line)
                                if isinstance(record, dict):
                                    offline_events.append(normalize_event(record))
                            except Exception:
                                pass

            if start_time and end_time:
                start_dt = parse_timestamp(start_time)
                end_dt = parse_timestamp(end_time)
                if start_dt and end_dt:
                    offline_events = [
                        event for event in offline_events
                        if (event_dt := parse_timestamp(event.get("timestamp")))
                        and start_dt <= event_dt <= end_dt
                    ]

            if rule_id:
                offline_events = [
                    event for event in offline_events
                    if str((event.get("rule") or {}).get("id")) == str(rule_id)
                ]
            if document_id:
                offline_events = [
                    event for event in offline_events
                    if str((event.get("_evidence") or {}).get("id")) == str(document_id)
                    or str(event.get("id")) == str(document_id)
                ]
            if source_ip:
                offline_events = [
                    event for event in offline_events
                    if (event.get("data") or {}).get("srcip") == source_ip
                    or (event.get("data") or {}).get("SourceIp") == source_ip
                ]
            if dest_ip:
                offline_events = [
                    event for event in offline_events
                    if (event.get("data") or {}).get("dstip") == dest_ip
                    or (event.get("data") or {}).get("DestinationIp") == dest_ip
                ]
            port_filter = structured_port or ioc_port
            if port_filter:
                offline_events = [
                    event for event in offline_events
                    if str((event.get("data") or {}).get("dstport")) == str(port_filter)
                    or str((event.get("data") or {}).get("destinationPort")) == str(port_filter)
                    or str((event.get("data") or {}).get("DestinationPort")) == str(port_filter)
                ]

            filtered_hits = []
            clean_target_ioc = ioc if ioc not in ("unknown_ioc", "None", "") else ""
            for ev in offline_events:
                ev_agent = ev.get("agent", {})
                ev_data = ev.get("data", {})
                ev_ips = {
                    str(ev_agent.get("ip")), str(ev_agent.get("name")),
                    str(ev_data.get("srcip")), str(ev_data.get("dstip")),
                    str(ev_data.get("SourceIp")), str(ev_data.get("DestinationIp"))
                }
                if not clean_target_ioc or clean_target_ioc in ev_ips or matches_ioc(ev, clean_target_ioc):
                    filtered_hits.append(ev)

            live_hits = filtered_hits or offline_events
            trigger_threshold = state.get("trigger_min_level") or state.get("min_severity_level") or 10
            wazuh_search = {
                "time_range": {"gte": start_time, "lte": end_time} if start_time and end_time else None,
                "status": "matched" if live_hits else "not_found",
                "attempts": [{"returned_count": len(live_hits), "candidates_evaluated": len(offline_events)}]
            }
        has_alert_rules = any(isinstance(hit.get("rule"), dict) and "level" in hit["rule"] for hit in live_hits)
        max_alert_level = max([hit.get("rule", {}).get("level", 0) for hit in live_hits if isinstance(hit.get("rule"), dict)], default=0)

        if live_hits and has_alert_rules and max_alert_level < trigger_threshold:
            # A2: vẫn đánh giá bằng chứng và phân tầng host/network trước khi full IR.
            informational_roles = infer_entities(live_hits, ioc)
            informational_assessment = assess_evidence(live_hits)
            evidence_assessment = informational_assessment
            wazuh_case_file = os.path.join(out_dir, "live_case_evidence.json")
            with open(wazuh_case_file, "w", encoding="utf-8") as f:
                json.dump(live_hits, f, ensure_ascii=False, indent=2)
            with open(os.path.join(out_dir, "evidence_assessment.json"), "w", encoding="utf-8") as f:
                json.dump(informational_assessment, f, ensure_ascii=False, indent=2)
            query_history = client.query_audit if ('client' in locals() and client) else []
            result = {
                "ioc_investigated": ioc,
                "matched_records_count": len(live_hits),
                "status": "INFORMATIONAL_ONLY",
                "warnings": [
                    f"Các cảnh báo phát hiện (Level cao nhất: {max_alert_level}) dưới ngưỡng kích hoạt ca điều tra (Level {trigger_threshold}). Vẫn tiếp tục điều tra đầy đủ (A2), không đóng sớm."
                ],
                "inferred_entities": informational_roles,
                "evidence_assessment": informational_assessment,
                "query_history": query_history,
                "timeline": {"first_seen": live_hits[0].get("timestamp", "Unknown"), "duration_minutes": 0, "recommended_window_minutes": 10}
            }
            with open(triage_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
        elif live_hits:
            roles = infer_entities(live_hits, ioc)
            primary_agent_ids = set(roles.get("agent_ids", []))
            primary_victim_ip = roles.get("victim_ip")

            # A display-primary host is not an investigation scope. Keep all
            # IOC-relevant seeds, including other endpoint and sensor owners.
            case_events = deduplicate(live_hits)
            evidence_assessment = assess_evidence(case_events)
            query_history = client.query_audit if ('client' in locals() and client) else []
            if any(q.get("truncated") for q in query_history):
                evidence_assessment["telemetry_gaps"].append(
                    "Collection budget reached; some candidate events were not retrieved. Findings are partial."
                )
            wazuh_case_file = os.path.join(out_dir, "live_case_evidence.json")
            with open(wazuh_case_file, "w", encoding="utf-8") as f:
                json.dump(case_events, f, ensure_ascii=False, indent=2)
            with open(os.path.join(out_dir, "evidence_assessment.json"), "w", encoding="utf-8") as f:
                json.dump(evidence_assessment, f, ensure_ascii=False, indent=2)
            temp_alerts = os.path.join(out_dir, "live_wazuh_alerts.json")
            with open(temp_alerts, "w", encoding="utf-8") as f:
                json.dump(case_events, f)
            result = run_alert_triage(
                ioc=ioc,
                alert_file=temp_alerts,
                sysmon_file="nonexistent.json",
                output_file=triage_path
            )
            result["inferred_entities"] = roles
            host_seeds = [event for event in live_hits
                          if event.get("agent", {}).get("id") in roles["agent_ids"]]
            if host_seeds:
                result.setdefault("timeline", {})["first_seen"] = min(
                    event["timestamp"] for event in host_seeds if event.get("timestamp")
                )
            result["query_history"] = query_history
            # Behavioral context survives generic/misconfigured SIEM rule names.
            behavioral_signatures = [{"signature": f"{item['kind']} ({item['technique_id']}): {item['detail']}",
                                      "count": 1} for item in evidence_assessment["findings"]
                                     if item["status"] in ("suspicious", "critical")]
            result["top_signatures"] = behavioral_signatures[:8] + result.get("top_signatures", [])[:2]
            result["evidence_assessment"] = evidence_assessment
        else:
            result = {
                "ioc_investigated": ioc,
                "source_data": "Live Wazuh Indexer",
                "matched_records_count": 0,
                "warnings": [f"No matching records retrieved for IOC '{ioc}' in the recorded search scope. This does not establish benign activity."],
                "inferred_entities": {"attacker_ip": ioc, "victim_ip": "Unknown"},
                "timeline": {"first_seen": "Unknown", "duration_minutes": 0, "recommended_window_minutes": 10}
            }
        if mode == "wazuh_live":
            failed_queries = [q for q in client.query_audit if q.get("status") == "error"]
            if failed_queries:
                wazuh_search = {**(wazuh_search or {}), "status": "error", "partial": bool(live_hits),
                                "failed_query_ids": [q.get("query_id") for q in failed_queries]}
        result["wazuh_search"] = wazuh_search
        if (wazuh_search or {}).get("status") == "error":
            result.setdefault("warnings", []).append("Collection failed or is partial; unavailable evidence is not zero matches.")
        if mode == "wazuh_live":
            query_history = client.query_audit
            result["query_history"] = query_history
        if wazuh_search and wazuh_search.get("attempts") and wazuh_search["attempts"][-1].get("result_limit_reached"):
            result.setdefault("warnings", []).append(
                "Wazuh collection budget reached: search results are incomplete."
            )
        with open(triage_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
    else:
        alert_f = state.get("alert_file") or "./data/alerts_trigger_botsv1.json"
        sysmon_f = state.get("sysmon_file") or "./data/sysmon_logs_botsv1.json"
        t0 = time.perf_counter()
        result = run_alert_triage(
            ioc=ioc,
            alert_file=alert_f,
            sysmon_file=sysmon_f,
            output_file=triage_path
        )
        triage_dur = (time.perf_counter() - t0) * 1000

        # 1. Luôn ghi nhận tệp cảnh báo IDS đã được đọc ở Bước 1
        debugger.record_file_access(alert_f, "READ", f"Đọc tệp cảnh báo IDS để lọc các sự kiện liên quan đến IOC {ioc}", actor="triage_node")

        # 2. Kiểm tra chính xác xem Bước 2 (Sysmon Fallback) có thực sự xảy ra hay không
        source_data = result.get("source_data") or result.get("source_used", "Alerts")
        if source_data == "Sysmon":
            debugger.record_file_access(sysmon_f, "READ", "Fallback đọc tệp Sysmon do không tìm thấy sự kiện nào trong tệp cảnh báo IDS", actor="triage_node")
        else:
            matched_count = result.get("matched_records_count", 0)
            debugger.record_timeline_event(
                event_type="FILE_SKIPPED",
                actor="triage_node",
                action=f"SKIP `{os.path.basename(sysmon_f)}`",
                intent=f"Bỏ qua đọc tệp Sysmon do đã khớp {matched_count} sự kiện trong tệp cảnh báo IDS",
                status="SKIPPED",
                result_summary="Bỏ qua tệp dung lượng lớn (Tối ưu I/O)"
            )

        inferred = result.get("inferred_entities", {})
        attacker_ip = inferred.get("attacker_ip") or ioc
        victim_ip = inferred.get("victim_ip") or "Unknown"
        matched_count = result.get("matched_records_count", 0)
        debugger.record_skill_execution("alert-triage", f"python ./skills/alert-triage/triage_alerts.py --ioc {ioc}", "Xác định vai trò IP và phân tầng điều tra ban đầu", 0, triage_dur, triage_path, result_summary=f"Attacker: {attacker_ip}, Victim: {victim_ip} ({matched_count} alerts)")
        debugger.record_file_access(triage_path, "WRITE", "Lưu ngữ cảnh Triage có cấu trúc vào reports/triage_context.json", actor="triage_node")
    
    inferred = result.get("inferred_entities", {})
    timeline = result.get("timeline", {})
    attacker_ip = inferred.get("attacker_ip") or ioc
    victim_ip = inferred.get("victim_ip") or "Unknown"
    # Bảo vệ mốc thời gian do người dùng hoặc state chỉ định (chống state contamination)
    user_target_ts = state.get("target_timestamp")
    if user_target_ts and str(user_target_ts).strip() not in ("", "None", "Unknown"):
        target_ts = user_target_ts
    else:
        target_ts = timeline.get("first_seen") or inferred.get("target_timestamp") or target_ts or "Unknown"
    recommended_window = (
        timeline.get("recommended_window_minutes")
        or inferred.get("recommended_window_minutes")
    )
    window = user_window or recommended_window or 10
    top_signatures = result.get("top_signatures", [])
    matched_count = result.get("matched_records_count", 0)
    is_victim_internal = is_rfc1918(victim_ip)
    
    if result.get("status") == "INFORMATIONAL_ONLY":
        # A2: dưới ngưỡng KHÔNG có nghĩa là vô hại. Không gán kỹ thuật/scan giả định;
        # vẫn phân tầng theo thực thể quan sát và điều tra đầy đủ.
        initial_hypothesis = {
            "mitre_technique_hypothesis": None,
            "suspected_intent": "Cảnh báo dưới ngưỡng mở ca; cần kiểm chứng bằng bằng chứng thực tế",
            "threat_level": "UNKNOWN",
            "llm_provider": "informational_gate"
        }
        tech_id = None
        threat_level = "UNKNOWN"
        mitre_context = {
            "technique": {"id": "UNKNOWN", "name": "Informational / below trigger", "tactics": []},
            "playbook_id": None,
            "playbook_name": None,
            "resolution_level": "INFORMATIONAL_GATE",
            "investigation_chain": []
        }
        has_concrete_victim = bool(
            inferred.get("agent_ids")
            or (victim_ip and victim_ip not in ("Unknown", "local_or_internal"))
        )
        if has_concrete_victim:
            investigation_tier = "full_ir"
            target_domains = ["host", "network"]
        elif victim_ip not in (None, "", "Unknown") and (
            attacker_ip in (None, "", "Unknown") or attacker_ip == victim_ip
        ):
            investigation_tier = "single_domain"
            target_domains = ["host"]
        elif attacker_ip not in (None, "", "Unknown"):
            investigation_tier = "single_domain"
            target_domains = ["network"]
        else:
            investigation_tier = "full_ir"
            target_domains = ["host", "network"]
    else:
        # =========================================================================
        # ĐIỂM CHẠM 1: Sinh Giả thuyết Điều tra Ban đầu (LLM Initial Hypothesis)
        # Triệt tiêu hoàn toàn lỗi suy đoán chuỗi 'scan' hardcoded trước đây!
        # =========================================================================
        if matched_count == 0:
            # No evidence means no basis for a technique hypothesis (BUG-11).
            initial_hypothesis = {
                "mitre_technique_hypothesis": None,
                "suspected_intent": "Không có bản ghi cảnh báo nào khớp IOC; không đủ dữ liệu để suy đoán ý đồ",
                "threat_level": "UNKNOWN",
                "llm_provider": "no_evidence_gate",
            }
        else:
            initial_hypothesis = generate_initial_hypothesis_with_llm(
                ioc=ioc,
                attacker_ip=attacker_ip,
                victim_ip=victim_ip,
                is_victim_internal=is_victim_internal,
                top_signatures=top_signatures,
                matched_count=matched_count,
                investigation_context={"objective": state.get("objective"), "continuation": state.get("continuation_context")}
            )
            if evidence_assessment and initial_hypothesis.get("llm_provider") == "rule_based_fallback":
                candidates = [item for item in evidence_assessment["findings"] if item.get("technique_id")]
                candidates.sort(key=lambda item: item["status"] not in ("suspicious", "critical"))
                if candidates:
                    primary = candidates[0]
                    initial_hypothesis.update({
                        "mitre_technique_hypothesis": primary["technique_id"],
                        "suspected_intent": f"Hành vi cần xác minh: {primary['kind']}",
                        "threat_level": "HIGH" if primary["status"] in ("suspicious", "critical") else "MEDIUM"
                    })

        tech_id = initial_hypothesis.get("mitre_technique_hypothesis") or "UNKNOWN"
        threat_level = initial_hypothesis.get("threat_level", "MEDIUM")
        
        mitre_provider = MitreAttckProvider()
        tech = mitre_provider.get_technique(tech_id)
        playbook_res = PlaybookEngine().resolve_playbook(tech_id)
        active_pb = playbook_res.get("playbook", {})
        
        mitre_context = {
            "technique": tech.to_dict() if tech else {"id": tech_id, "tactics": ["Execution"]},
            "playbook_id": active_pb.get("playbook_id"),
            "playbook_name": active_pb.get("name"),
            "resolution_level": playbook_res.get("resolution_level"),
            "investigation_chain": active_pb.get("investigation_chain", [])
        }

        # =========================================================================
        # PHÂN TẦNG THÍCH ỨNG DỰA TRÊN THỰC THỂ & PLAYBOOK SOP (Adaptive Tier Matrix)
        # Không hardcode bất kỳ Technique ID nào (kể cả T1595 Reconnaissance).
        # Mọi quyết định đóng/tiếp tục điều tra đều phải thông qua chu trình Re-Triage
        # dựa trên bằng chứng thực tế từ telemetry (Drop vs Pass, open ports).
        # =========================================================================
        pb_target_domain = active_pb.get("target_domain", "all")
        victim_agent_ids = inferred.get("agent_ids") or []
        has_concrete_victim = bool(
            victim_agent_ids
            or (victim_ip and victim_ip not in ("Unknown", "local_or_internal"))
        )
        if has_concrete_victim and attacker_ip and attacker_ip != "Unknown":
            investigation_tier = "full_ir"
            target_domains = ["host", "network"]
        elif pb_target_domain == "host":
            target_domains = ["host"]
            investigation_tier = "single_domain"
        elif pb_target_domain == "network":
            # Nếu đã có máy nạn nhân / agent.id cụ thể, không được phép triệt tiêu điều tra host
            if has_concrete_victim:
                investigation_tier = "full_ir"
                target_domains = ["host", "network"]
            else:
                target_domains = ["network"]
                investigation_tier = "single_domain"
        elif victim_ip != "Unknown" and (attacker_ip == "Unknown" or attacker_ip == victim_ip):
            investigation_tier = "single_domain"
            target_domains = ["host"]
        elif victim_ip == "Unknown" and attacker_ip != "Unknown":
            investigation_tier = "single_domain"
            target_domains = ["network"]
        else:
            investigation_tier = "full_ir"
            target_domains = ["host", "network"]

        # A playbook's primary domain must not suppress observed cross-domain stages.
        if evidence_assessment and evidence_assessment.get("requires_investigation"):
            investigation_tier = "full_ir"
            target_domains = ["host", "network"]

    # Xuất tệp trace kiểm chứng nhận thức riêng biệt (Cognitive XAI Trace): reports/llm_triage_trace.json
    trace_path = os.path.join(out_dir, "llm_triage_trace.json")
    trace_payload = {
        "timestamp": str(datetime.now(timezone.utc)),
        "target_ioc": ioc,
        "attacker_ip": attacker_ip,
        "victim_ip": victim_ip,
        "is_victim_internal": is_victim_internal,
        "matched_count": matched_count,
        "llm_provider": initial_hypothesis.get("llm_provider", "unknown"),
        "sigs_text": initial_hypothesis.get("sigs_text", ""),
        "raw_prompt": initial_hypothesis.get("raw_prompt", ""),
        "initial_hypothesis": initial_hypothesis
    }
    try:
        with open(trace_path, "w", encoding="utf-8") as tf:
            json.dump(trace_payload, tf, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[Triage Trace] Không thể lưu file trace: {e}")

    audit_entry = {
        "phase": "Phase 0 - Initial Triage & Hypothesis",
        "tool": "generate_initial_hypothesis_with_llm",
        "timestamp": str(datetime.now(timezone.utc)),
        "ioc": ioc,
        "attacker_ip": attacker_ip,
        "victim_ip": victim_ip,
        "target_timestamp": target_ts,
        "window_minutes": window,
        "wazuh_search": wazuh_search,
        "investigation_tier": investigation_tier,
        "mitre_technique_hypothesis": tech_id,
        "suspected_intent": initial_hypothesis.get("suspected_intent"),
        "threat_level": threat_level,
        "llm_provider": initial_hypothesis.get("llm_provider", "unknown"),
        "raw_prompt": initial_hypothesis.get("raw_prompt", ""),
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    return {
        "output_dir": out_dir,
        "ioc": original_ioc if original_ioc not in ("", "unknown_ioc") else ioc,
        "ioc_port": ioc_port,
        "rule_id": rule_id,
        "document_id": document_id,
        "document_index": document_index,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "port": structured_port,
        "mode": state.get("mode"),
        "alert_file": alert_f if "alert_f" in locals() else state.get("alert_file"),
        "sysmon_file": sysmon_f if "sysmon_f" in locals() else state.get("sysmon_file"),
        "network_file": network_f if "network_f" in locals() else state.get("network_file"),
        "attacker_ip": attacker_ip,
        "victim_ip": victim_ip,
        "matched_records_count": matched_count,
        "target_timestamp": target_ts,
        "time_window_minutes": user_window if user_window else window,
        "recommended_window_minutes": recommended_window,
        "min_severity_level": min_lvl,
        "trigger_min_level": trigger_threshold if (state.get("mode") in ("wazuh_live", "wazuh_offline") or is_wazuh_offline) else state.get("trigger_min_level"),
        "correlation_min_level": state.get("correlation_min_level"),
        "status": "INFORMATIONAL_ONLY" if result.get("status") == "INFORMATIONAL_ONLY" else "INITIALIZED",
        "triage_context": result,
        "wazuh_search": wazuh_search,
        "evidence_assessment": evidence_assessment,
        "wazuh_case_file": wazuh_case_file,
        "investigation_tier": investigation_tier,
        "target_domains": target_domains,
        "mitre_context": mitre_context,
        "initial_hypothesis": initial_hypothesis,
        "current_step_index": 0,
        "investigation_budget": 4,
        "re_triage_verdict": "INCONCLUSIVE",
        "re_triage_action": "CONTINUE_NEXT_STEP",
        "re_triage_reasoning": initial_hypothesis.get("suspected_intent", ""),
        "re_triage_history": [],
        "pivot_count": 0,
        "needs_pivot": False,
        "queries_history": query_history,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def reject_input_node(state: CaseState) -> Dict[str, Any]:
    """Terminal guard for invalid input; triage already wrote the rejection report."""
    return {}


def close_benign_node(state: CaseState) -> Dict[str, Any]:
    """
    Điểm dừng Re-Triage: Đóng case Báo động giả / Hành vi Hợp lệ (False Positive).
    Tiết kiệm 100% token LLM và thời gian điều tra đa nguồn khi bằng chứng đã chứng minh
    hành vi là của phần mềm bảo mật (Antivirus), tác vụ sao lưu hoặc quản trị hợp lệ.
    """
    out_dir = state.get("output_dir", "./reports")
    os.makedirs(out_dir, exist_ok=True)
    report_file = os.path.join(out_dir, "benign_case_summary.md")
    ioc = clean_ioc(state.get("ioc", "UNKNOWN"))
    
    hypothesis = state.get("initial_hypothesis") or {}
    tech = state.get("mitre_context", {}).get("technique", {})
    verdict = state.get("re_triage_verdict", "BENIGN")
    reasoning = state.get("re_triage_reasoning", "Bằng chứng viễn trắc chứng minh đây là hoạt động hợp lệ hoặc quét định kỳ của phần mềm an ninh.")
    
    summary_content = (
        f"# BÁO CÁO THẨM ĐỊNH BÁO ĐỘNG GIẢ (BENIGN / FALSE POSITIVE TRIAGE REPORT)\n\n"
        f"- **Mục tiêu IOC:** `{ioc}`\n"
        f"- **Mốc thời gian:** `{state.get('target_timestamp', 'N/A')}`\n"
        f"- **Kỹ thuật MITRE nghi vấn:** `{tech.get('id', 'N/A')} - {tech.get('name', 'N/A')}`\n"
        f"- **Giả thuyết ban đầu:** `{hypothesis.get('suspected_intent', 'N/A')}`\n"
        f"- **Phán quyết Re-Triage (Arbiter Verdict):** `{verdict}`\n"
        f"- **Lý giải chuyên môn từ LLM & Guardrails:** {reasoning}\n"
        f"- **Đánh giá rủi ro:** Không phát hiện mã độc thực thi, không có file dump nguy hiểm, tiến trình thuộc danh mục hệ thống/Antivirus tin cậy.\n"
        f"- **Kết luận điều tra:** Vụ việc được phân loại là **Báo động giả (False Positive)** và đóng an toàn qua State Machine Re-Triage Loop.\n"
        f"- **Trạng thái:** `closed_false_positive`\n"
    )
    
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(summary_content)
    debugger.record_file_access(report_file, "WRITE", "Lưu báo cáo thẩm định đóng case False Positive")
    debugger.export_debug_reports(output_dir=out_dir, ioc=ioc)
        
    audit_entry = {
        "phase": "Re-Triage - Benign Closure",
        "tool": "close_benign_node",
        "timestamp": str(datetime.now(timezone.utc)),
        "ioc": ioc,
        "status": "SUCCESS",
        "verdict": verdict,
        "action": "CLOSE_FALSE_POSITIVE"
    }
    
    return attach_html_output(state, {
        "final_report_path": report_file,
        "final_report_md": summary_content,
        "status": "closed_false_positive",
        "verification_chain": [audit_entry]
    }, renderer=render_html_report)

def _current_case_assessment(state):
    """Refresh common evidence for early-report and re-triage paths as well."""
    from pathlib import Path
    from orchestrator.case_store import _read_json
    from orchestrator.evidence import aggregate_findings
    directory = Path(state.get("output_dir", "./reports"))
    records = []
    for name in ("live_case_evidence.json", "live_wazuh_network.json"):
        value, _ = _read_json(directory / name)
        if isinstance(value, list):
            records.extend(value)
    if not records:
        return state.get("evidence_assessment") or assess_evidence([])
    assessment = assess_evidence(deduplicate(records))
    saved, _ = _read_json(directory / "evidence_assessment.json")
    model = {f.get("id") or json.dumps(f, sort_keys=True, default=str): f
             for source in ((saved or {}).get("findings", []), (state.get("evidence_assessment") or {}).get("findings", []), state.get("agent_findings") or [])
             for f in source if f.get("origin") == "investigation_model"}
    assessment["findings"] = aggregate_findings(assessment["findings"] + list(model.values()))
    return assessment


def step_executor_node(state: CaseState) -> Dict[str, Any]:
    """
    OODA Loop Step: Thực thi bước điều tra trong Playbook SOP (0 Token Python SIEM / Log Retrieval).
    Sau khi thu được bằng chứng, gọi Điểm chạm 2 (LLM Re-Triage Arbiter) + Code Sanity Guardrail
    để cập nhật phán quyết và trạng thái case.
    """
    out_dir = state.get("output_dir", "./reports")
    os.makedirs(out_dir, exist_ok=True)
    
    cur_step = state.get("current_step_index", 0) or 0
    chain = state.get("mitre_context", {}).get("investigation_chain", [])
    step_spec = chain[cur_step] if cur_step < len(chain) else {
        "step": cur_step + 1,
        "hypothesis": "Thu thập viễn trắc bổ sung để kiểm chứng sự cố",
        "query_slot": {"entity_type": "host", "target_field": "command_line"}
    }
    
    slot = step_spec.get("query_slot", {})
    entity_type = slot.get("entity_type", "host")
    target_field = slot.get("target_field", "")
    evaluation_criteria = step_spec.get("evaluation_criteria", {})
    victim_ip = state.get("victim_ip", "Unknown")
    attacker_ip = state.get("attacker_ip") or state.get("ioc", "Unknown")
    
    # 1. Thu thập bằng chứng theo loại thực thể và tiêu chí query_slot
    step_evidence = {}
    host_summary = state.get("host_evidence")
    net_summary = state.get("network_evidence")
    
    if entity_type in ["process", "host"]:
        if not host_summary or not host_summary.get("suspicious_processes"):
            host_res = host_node(state)
            host_summary = host_res.get("host_evidence", {})
        
        procs = host_summary.get("suspicious_processes", [])
        crit_inds = [str(x).lower() for x in evaluation_criteria.get("critical_indicators", [])] if evaluation_criteria else []
        benign_inds = [str(x).lower() for x in evaluation_criteria.get("benign_indicators", [])] if evaluation_criteria else []
        
        # Lọc và xếp hạng tiến trình theo tiêu chí query_slot và evaluation_criteria
        matching_procs = []
        for p in procs:
            f_val = str(p.get(target_field, "")).lower() if target_field in p else ""
            cmd_val = str(p.get("command_line", "")).lower()
            img_val = str(p.get("image", "")).lower()
            parent_val = str(p.get("parent_image", "")).lower()
            combined = f"{img_val} {cmd_val} {parent_val} {f_val}"
            
            if crit_inds and any(c in combined for c in crit_inds):
                matching_procs.append(p)
            elif benign_inds and any(b in combined for b in benign_inds):
                matching_procs.append(p)
            elif target_field == "parent_image" and any(srv in parent_val for srv in ["w3wp", "nginx", "apache", "httpd", "tomcat", "node", "php"]):
                matching_procs.append(p)
        
        selected_proc = matching_procs[0] if matching_procs else (procs[0] if procs else None)
        if selected_proc:
            step_evidence = {
                "entity_type": "process",
                "target_field_queried": target_field,
                "image": selected_proc.get("image", "Unknown"),
                "command_line": selected_proc.get("command_line", "Unknown"),
                "parent_image": selected_proc.get("parent_image", "Unknown"),
                "decoded_command": selected_proc.get("decoded_command"),
                "total_suspicious": len(procs),
                "matching_count": len(matching_procs),
                "sample_processes": [f"{p.get('image')} | {p.get('command_line')}" for p in (matching_procs or procs)[:3]]
            }
        else:
            step_evidence = {
                "entity_type": "process",
                "target_field_queried": target_field,
                "image": "None",
                "command_line": "None",
                "total_suspicious": 0
            }

    elif entity_type == "file":
        if not host_summary or not host_summary.get("file_creation_events"):
            host_res = host_node(state)
            host_summary = host_res.get("host_evidence", {})
            
        files = host_summary.get("file_creation_events", [])
        step_evidence = {
            "entity_type": "file",
            "target_field_queried": target_field,
            "total_files_created": len(files),
            "file_creation_events": files[:5],
            "sample_files": [f.get("target_filename") for f in files[:3]]
        }

    elif entity_type == "auth":
        if not host_summary or not host_summary.get("auth_anomalies"):
            host_res = host_node(state)
            host_summary = host_res.get("host_evidence", {})
            
        auths = host_summary.get("auth_anomalies", [])
        step_evidence = {
            "entity_type": "auth",
            "target_field_queried": target_field,
            "total_auth_events": len(auths),
            "sample_events": auths[:5]
        }

    elif entity_type in ["network", "c2", "flow", "waf"]:
        if not net_summary or not net_summary.get("total_flows_analyzed"):
            net_res = network_node(state)
            net_summary = net_res.get("network_evidence", {})
            
        crit = net_summary.get("critical_findings_sample", [])
        uris = net_summary.get("suspicious_uris", [])
        total_f = net_summary.get("total_flows_analyzed", 0)
        fw_blocks = net_summary.get("feature_vector", {}).get("firewall_blocks_count", 0)
        step_evidence = {
            "entity_type": "network",
            "target_field_queried": target_field,
            "src_ip": attacker_ip,
            "dest_ips": net_summary.get("distinct_dest_ips", []),
            "critical_findings": crit[:5],
            "suspicious_uris": uris[:5],
            "total_flows": total_f,
            "firewall_blocks_count": fw_blocks,
            "flow_status": "0 flows" if total_f == 0 else ("blocked" if fw_blocks > 0 and len(crit) == 0 else "active")
        }
    else:
        step_evidence = {
            "entity_type": entity_type,
            "target_field": target_field,
            "status": "Queried"
        }

    assessment = _current_case_assessment(state)
    if state.get("mode") in ("wazuh_live", "wazuh_offline") or bool(state.get("evidence_assessment")):
        step_evidence["case_findings"] = assessment.get("findings", [])
        step_evidence["telemetry_gaps"] = assessment.get("telemetry_gaps", [])
        step_evidence["requires_investigation"] = assessment.get("requires_investigation", False)
        step_evidence["coverage_incomplete"] = (
            not assessment.get("event_count") or
            any(q.get("truncated") for q in state.get("queries_history", []))
        )

    # 2. Điểm chạm 2: Gọi LLM Re-Triage Arbiter + Code Sanity Guardrail
    hypothesis = state.get("initial_hypothesis") or {
        "suspected_intent": "Kiểm tra viễn trắc an ninh",
        "mitre_technique_hypothesis": state.get("mitre_context", {}).get("technique", {}).get("id", "UNKNOWN")
    }
    
    decision = evaluate_re_triage_evidence(
        hypothesis,
        step_evidence,
        step_index=cur_step + 1,
        evaluation_criteria=evaluation_criteria
    )
    
    verdict = decision.get("verdict", "INCONCLUSIVE")
    action = decision.get("action", "CONTINUE_NEXT_STEP")
    reasoning = decision.get("reasoning", "")
    code_sanity = decision.get("code_sanity_check", "PASSED")
    
    history_entry = {
        "turn_id": state.get("turn_id"),
        "step": cur_step + 1,
        "hypothesis": step_spec.get("hypothesis", "Xác minh bằng chứng"),
        "evidence_analyzed": step_evidence,
        "verdict": verdict,
        "action": action,
        "code_sanity_check": code_sanity,
        "reasoning": reasoning,
        "timestamp": str(datetime.now(timezone.utc))
    }
    
    audit_entry = {
        "phase": f"Re-Triage Loop - Step {cur_step + 1}",
        "tool": "step_executor_node",
        "timestamp": str(datetime.now(timezone.utc)),
        "step": cur_step + 1,
        "verdict": verdict,
        "action": action,
        "code_sanity_check": code_sanity,
        "status": "SUCCESS"
    }

    tier = state.get("investigation_tier", "full_ir")
    if action == "ESCALATE_FULL_IR":
        tier = "full_ir"

    return {
        **({"evidence_assessment": assessment} if state.get("mode") in ("wazuh_live", "wazuh_offline") or state.get("evidence_assessment") is not None else {}),
        "current_step_index": cur_step + 1,
        "re_triage_verdict": verdict,
        "re_triage_action": action,
        "re_triage_reasoning": reasoning,
        "re_triage_history": [history_entry],
        "investigation_tier": tier,
        "host_evidence": host_summary,
        "network_evidence": net_summary,
        "verification_chain": [audit_entry]
    }

def re_triage_router(state: CaseState) -> str:
    """
    Router điều khiển chu trình Re-Triage trong LangGraph StateGraph (State Machine OODA):
    - Đọc phán quyết re_triage_action và re_triage_verdict.
    - Phân nhánh linh hoạt dựa trên bằng chứng thực nghiệm và stream trực tiếp lên LangSmith:
      + 'close_benign': Hành vi vô hại / Antivirus quét -> đóng False Positive ngay.
      + 'step_executor': Chưa đủ dữ liệu khẳng định và còn step trong ngân sách -> lặp tiếp.
      + 'recon': Bằng chứng xác thực độc hại -> nâng cấp điều tra đa nguồn (Tier 3 Full-IR).
      + 'reporting': Đã hết step và ngân sách -> tổng hợp báo cáo.
    """
    action = state.get("re_triage_action")
    verdict = state.get("re_triage_verdict")
    chain = state.get("mitre_context", {}).get("investigation_chain", [])
    budget = state.get("investigation_budget", 4) or 4
    cur_step = state.get("current_step_index", 0) or 0
    
    selected_branch = "reporting"
    reason = "Kết thúc chu trình Re-Triage"

    if action == "CLOSE_FALSE_POSITIVE" or verdict == "BENIGN":
        selected_branch = "close_benign"
        reason = f"Phán quyết {verdict}: Bằng chứng viễn trắc chứng minh vô hại/Antivirus -> Đóng case False Positive"
    elif action == "ESCALATE_FULL_IR" or verdict == "CONFIRMED_MALICIOUS":
        selected_branch = "recon"
        reason = f"Phán quyết {verdict}: Có bằng chứng cần điều tra thêm -> Điều tra đa nguồn (Tier 3 Full-IR)"
    elif cur_step < len(chain) and cur_step < budget:
        selected_branch = "step_executor"
        reason = f"Phán quyết {verdict}: Chưa đủ bằng chứng và còn bước điều tra (Bước {cur_step + 1}/{len(chain)}) -> Tiếp tục thẩm định"
    elif state.get("investigation_tier") in ("full_ir", "single_domain"):
        selected_branch = "recon"
        reason = f"Hết bước thẩm định ({state.get('investigation_tier')}) -> Chuyển sang trục điều tra chuyên sâu"
    else:
        selected_branch = "reporting"
        reason = "Hết bước thẩm định và ngân sách -> Chuyển sang tổng hợp báo cáo"
        
    live_trace_router_decision(
        router_name="re_triage_router",
        decision=selected_branch,
        reason=reason,
        criteria={"verdict": verdict, "action": action, "cur_step": cur_step, "tier": state.get("investigation_tier")}
    )
    return selected_branch

@audit_step("Giai đoạn 1: Tình báo Mối đe dọa (Recon)", "Truy vấn Threat Intelligence (VirusTotal/AbuseIPDB) thu thập danh tiếng IOC")
def recon_node(state: CaseState) -> Dict[str, Any]:
    """Phase 1: Trinh sát OSINT ban đầu cho IP tấn công."""
    out_dir = state.get("output_dir", "./reports")
    recon_path = os.path.join(out_dir, "recon_result.json")
    target_ip = state.get("attacker_ip") or state["ioc"]
    
    # Ở chế độ single_domain chỉ có Host: Bỏ qua OSINT mạng ngoại vi nhưng vẫn ghi vết kiểm toán
    if state.get("target_domains") == ["host"]:
        audit_entry = {
            "phase": "Phase 1 - Initial Recon",
            "tool": "analyze_recon.py",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SKIPPED",
            "note": "Single-domain Host investigation - external OSINT not required"
        }
        return {
            "initial_recon": {"status": "SKIPPED"},
            "verification_chain": [audit_entry]
        }

    # Bỏ qua truy vấn bên ngoài đối với IP Private RFC1918 (tiết kiệm thời gian và quota)
    if is_rfc1918(target_ip):
        audit_entry = {
            "phase": "Phase 1 - Initial Recon",
            "tool": "analyze_recon.py",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SKIPPED",
            "note": f"RFC1918 Private IP {target_ip} - external OSINT not applicable"
        }
        result = {
            "ioc": target_ip,
            "type": "ip",
            "is_private_ip": True,
            "sources": {"note": "RFC1918 Private IP - external OSINT skipped"},
            "is_malicious": False
        }
        with open(recon_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
        debugger.record_file_access(recon_path, "WRITE", "Lưu báo cáo trinh sát (bỏ qua IP nội bộ)", actor="recon_node")
        return {
            "initial_recon": result,
            "verification_chain": [audit_entry]
        }

    t0 = time.perf_counter()
    result = run_initial_recon(ioc=target_ip, output_file=recon_path)
    recon_dur = (time.perf_counter() - t0) * 1000
    debugger.record_skill_execution("recon-analyzer", f"python ./skills/recon-analyzer/analyze_recon.py --ioc {target_ip}", "Truy vấn danh tiếng IP nguồn qua VirusTotal & AbuseIPDB", 0, recon_dur, recon_path, result_summary=f"OSINT IP {target_ip}")
    debugger.record_file_access(recon_path, "WRITE", "Lưu báo cáo trinh sát ban đầu", actor="recon_node")
    
    audit_entry = {
        "phase": "Phase 1 - Initial Recon",
        "tool": "analyze_recon.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "target_ioc": target_ip,
        "output_file": recon_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    return {
        "initial_recon": result,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

@audit_step("Giai đoạn 2: Điều tra Bằng chứng Host", "Thu thập và phân tích sự kiện tiến trình, dòng lệnh và hành vi nghi vấn trên Endpoint")
def host_node(state: CaseState) -> Dict[str, Any]:
    """Phase 2a: Thu thập bằng chứng máy chủ từ Sysmon (Nhánh song song 1)."""
    out_dir = state.get("output_dir", "./reports")
    log_path = os.path.join(out_dir, "log_collector_result.json")
    victim_ip = state.get("victim_ip", "Unknown")
    target_ts = state.get("target_timestamp", "Unknown")

    existing_host = state.get("host_evidence")
    if existing_host and existing_host.get("status") != "SKIPPED" and existing_host.get("output_file"):
        return {
            "host_evidence": {**existing_host, "status": "REUSED"},
            "verification_chain": [{
                "phase": "Phase 2 - Host Evidence Collection",
                "tool": "collect_logs.py",
                "timestamp": str(datetime.now(timezone.utc)),
                "status": "REUSED",
                "output_file": existing_host.get("output_file"),
                "note": "Reused host evidence already collected in this investigation",
            }],
        }

    # Ở chế độ single_domain chỉ có Network: Bỏ qua thu thập Host chỉ khi không có danh tính nạn nhân cụ thể
    has_victim = bool(
        (victim_ip and victim_ip not in ("Unknown", "local_or_internal"))
        or (state.get("triage_context") or {}).get("inferred_entities", {}).get("agent_ids")
        or (state.get("case_data") or {}).get("agent_id")
    )
    if state.get("target_domains") == ["network"] and not has_victim:
        audit_entry = {
            "phase": "Phase 2 - Host Evidence Collection",
            "tool": "collect_logs.py",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SKIPPED",
            "note": "Single-domain Network investigation - host telemetry not required"
        }
        return {
            "host_evidence": {"status": "SKIPPED"},
            "verification_chain": [audit_entry]
        }
    
    # Ở chế độ lab_isolated: bỏ bộ lọc thời gian để không làm mất bản ghi do lệch năm giữa các tệp mẫu
    if state.get("dataset_mode") == "lab_isolated":
        target_ts = ""
        
    window = state.get("time_window_minutes", 10)
    
    # Mode 3: Live Wazuh SIEM
    t0 = time.perf_counter()
    updated_assessment = None
    if state.get("mode") in ("wazuh_live", "wazuh_offline") or bool(state.get("evidence_assessment")):
        if state.get("wazuh_case_file") and os.path.exists(state["wazuh_case_file"]):
            with open(state["wazuh_case_file"], encoding="utf-8") as f:
                live_sysmon = json.load(f)
        else:
            live_sysmon = []
        
        # Bổ trợ viễn trắc endpoint toàn diện tại host_node (Separation of Concerns)
        triage_ctx = state.get("triage_context") or {}
        inferred = triage_ctx.get("inferred_entities") or {}
        agent_ids = sorted({host["id"] for host in inferred.get("related_hosts", []) if host.get("id")} | set(inferred.get("agent_ids") or []))
        if not agent_ids and state.get("case_data"):
            aid = state["case_data"].get("agent_id")
            if aid:
                agent_ids = [aid]
        
        if state.get("mode") == "wazuh_live":
            from orchestrator.wazuh_api_client import WazuhLiveClient
            client = WazuhLiveClient()
            if hasattr(client, "enable_partitioned_scope"): client.enable_partitioned_scope()
            client.audit_directory = out_dir
            search_range = (state.get("wazuh_search") or {}).get("time_range")
            endpoint_hits = _live_search(client, "enrich_endpoint_telemetry",
                victim_ip, time_range=search_range, agent_ids=agent_ids
            )
            if endpoint_hits:
                live_sysmon = deduplicate(live_sysmon + endpoint_hits)
        else:
            sysmon_f = state.get("sysmon_file")
            if sysmon_f and os.path.exists(sysmon_f):
                archive_hits = []
                with open(sysmon_f, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line: continue
                        try:
                            record = json.loads(line)
                            if isinstance(record, dict):
                                norm = normalize_event(record)
                                aid = norm.get("agent", {}).get("id")
                                aip = norm.get("agent", {}).get("ip")
                                if (aid and aid in agent_ids) or (aip and aip == victim_ip):
                                    archive_hits.append(norm)
                        except Exception:
                            pass
                if archive_hits:
                    live_sysmon = deduplicate(live_sysmon + archive_hits)

        if live_sysmon:
            case_f = state.get("wazuh_case_file") or os.path.join(out_dir, "live_case_evidence.json")
            temp_case = case_f + ".tmp"
            with open(temp_case, "w", encoding="utf-8") as f:
                json.dump(live_sysmon, f, ensure_ascii=False, indent=2)
            os.replace(temp_case, case_f)
            updated_assessment = assess_evidence(live_sysmon)
            assess_f = os.path.join(out_dir, "evidence_assessment.json")
            temp_assess = assess_f + ".tmp"
            with open(temp_assess, "w", encoding="utf-8") as f:
                json.dump(updated_assessment, f, ensure_ascii=False, indent=2)
            os.replace(temp_assess, assess_f)

        temp_sysmon = os.path.join(out_dir, "live_wazuh_sysmon.json")
        with open(temp_sysmon, "w", encoding="utf-8") as f:
            json.dump(live_sysmon, f)
        ts_for_skill = target_ts if target_ts and str(target_ts).strip() not in ("None", "Unknown") else "None"
        result = run_log_collector(
            dest_ip=victim_ip,
            target_timestamp=ts_for_skill,
            window_minutes=window,
            sysmon_file=temp_sysmon,
            output_file=log_path
        )
        host_dur = (time.perf_counter() - t0) * 1000
        proc_count = len(result.get("suspicious_processes", [])) if isinstance(result, dict) else 0
        debugger.record_skill_execution("log-collector", f"python ./skills/log-collector/collect_logs.py --dest-ip {victim_ip}", "Trích xuất tiến trình đáng ngờ EID 1, mạng EID 3, file EID 11 từ Sysmon (Wazuh Live)", 0, host_dur, log_path, result_summary=f"Trích xuất {proc_count} tiến trình nghi vấn")
        debugger.record_file_access(log_path, "WRITE", "Lưu kết quả trích xuất Sysmon", actor="host_node")
    else:
        sysmon_f = state.get("sysmon_file") or "./data/sysmon_logs_botsv1.json"
        debugger.record_file_access(sysmon_f, "READ", f"Nạp log Sysmon máy chủ để lọc tiến trình và mạng của máy nạn nhân {victim_ip}", actor="host_node")
        result = run_log_collector(
            dest_ip=victim_ip,
            target_timestamp=target_ts,
            window_minutes=window,
            sysmon_file=sysmon_f,
            output_file=log_path
        )
        host_dur = (time.perf_counter() - t0) * 1000
        proc_count = len(result.get("suspicious_processes", [])) if isinstance(result, dict) else 0
        debugger.record_skill_execution("log-collector", f"python ./skills/log-collector/collect_logs.py --dest-ip {victim_ip}", "Trích xuất tiến trình đáng ngờ EID 1, mạng EID 3, file EID 11 từ Sysmon", 0, host_dur, log_path, result_summary=f"Trích xuất {proc_count} tiến trình nghi vấn")
        debugger.record_file_access(log_path, "WRITE", "Lưu kết quả trích xuất Sysmon", actor="host_node")
    
    proc_count = len(result.get("suspicious_processes", [])) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 2 - Host Evidence Collection",
        "tool": "collect_logs.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "victim_ip": victim_ip,
        "suspicious_processes_found": proc_count,
        "output_file": log_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    # Rút gọn dữ liệu lưu trong State để tránh làm tràn RAM / nghẽn giao diện Studio
    host_summary = {
        "output_file": log_path,
        "victim_ip": victim_ip,
        "total_suspicious_processes": proc_count,
        "suspicious_processes": result.get("suspicious_processes", [])[:10] if isinstance(result, dict) else [],
        "file_creation_events": result.get("file_creation_events", [])[:5] if isinstance(result, dict) else [],
        "auth_anomalies": result.get("auth_anomalies", []) if isinstance(result, dict) else []
    }
    
    ret = {
        "host_evidence": host_summary,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }
    if updated_assessment:
        ret["evidence_assessment"] = updated_assessment
    return ret

@audit_step("Giai đoạn 2: Điều tra Bằng chứng Network", "Phân tích lưu lượng mạng, DNS, HTTP sessions và luồng kết nối nghi vấn")
def network_node(state: CaseState) -> Dict[str, Any]:
    """Phase 2b: Phân tích luồng mạng (Nhánh song song 2)."""
    out_dir = state.get("output_dir", "./reports")
    net_path = os.path.join(out_dir, "network_analyzer_result.json")
    attacker_ip = state.get("attacker_ip") or state["ioc"]
    target_ts = state.get("target_timestamp", "Unknown")

    existing_net = state.get("network_evidence")
    if existing_net and existing_net.get("status") != "SKIPPED" and existing_net.get("output_file"):
        return {
            "network_evidence": {**existing_net, "status": "REUSED"},
            "verification_chain": [{
                "phase": "Phase 2 - Network Evidence Collection",
                "tool": "analyze_network.py",
                "timestamp": str(datetime.now(timezone.utc)),
                "status": "REUSED",
                "output_file": existing_net.get("output_file"),
                "note": "Reused network evidence already collected in this investigation",
            }],
        }

    # Ở chế độ single_domain chỉ có Host: Bỏ qua thu thập Network nhưng vẫn ghi vết kiểm toán
    if state.get("target_domains") == ["host"]:
        audit_entry = {
            "phase": "Phase 2 - Network Evidence Collection",
            "tool": "analyze_network.py",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SKIPPED",
            "note": "Single-domain Host investigation - network telemetry not required"
        }
        return {
            "network_evidence": {"status": "SKIPPED"},
            "verification_chain": [audit_entry]
        }
    
    # Ở chế độ lab_isolated: bỏ bộ lọc thời gian để không làm mất bản ghi do lệch năm giữa các tệp mẫu
    if state.get("dataset_mode") == "lab_isolated":
        target_ts = ""
        
    window = state.get("time_window_minutes", 10)
    
    # Mode 3: Live Wazuh SIEM
    if state.get("mode") in ("wazuh_live", "wazuh_offline") or bool(state.get("evidence_assessment")):
        case_file = state.get("wazuh_case_file")
        live_net = []
        if case_file and os.path.exists(case_file):
            for _ in range(10):
                try:
                    if os.path.getsize(case_file) > 0:
                        with open(case_file, encoding="utf-8") as f:
                            live_net = json.load(f)
                            break
                except (json.JSONDecodeError, OSError):
                    time.sleep(0.05)
        if state.get("mode") == "wazuh_live":
            from orchestrator.wazuh_api_client import WazuhLiveClient
            client = WazuhLiveClient()
            if hasattr(client, "enable_partitioned_scope"): client.enable_partitioned_scope()
            client.audit_directory = out_dir
            search_range = (state.get("wazuh_search") or {}).get("time_range")
            live_net = deduplicate(live_net + _live_search(client, "search_network_events", attacker_ip, time_range=search_range))
        temp_net = os.path.join(out_dir, "live_wazuh_network.json")
        with open(temp_net, "w", encoding="utf-8") as f:
            json.dump(live_net, f)
        t_net = time.perf_counter()
        ts_for_skill = target_ts if target_ts and str(target_ts).strip() not in ("None", "Unknown") else "None"
        result = run_network_analyzer(
            src_ip=attacker_ip,
            target_timestamp=ts_for_skill,
            window_minutes=window,
            network_file=temp_net,
            output_file=net_path
        )
        net_dur = (time.perf_counter() - t_net) * 1000
        debugger.record_skill_execution("network-analyzer", f"python ./skills/network-analyzer/analyze_network.py --src-ip {attacker_ip} --live", "Phát hiện dị thường lưu lượng mạng và C2 Beaconing (Wazuh Live)", 0, net_dur, net_path, result_summary="Phân tích lưu lượng mạng Wazuh Live")
        debugger.record_file_access(net_path, "WRITE", "Lưu kết quả phân tích mạng", actor="network_node")
    else:
        net_f = state.get("network_file") or "./data/network_streams_botsv1.json"
        debugger.record_file_access(net_f, "READ", f"Nạp log luồng mạng để phân tích lưu lượng liên quan đến {attacker_ip}", actor="network_node")
        t_net = time.perf_counter()
        result = run_network_analyzer(
            src_ip=attacker_ip,
            target_timestamp=target_ts,
            window_minutes=window,
            network_file=net_f,
            output_file=net_path
        )
        net_dur = (time.perf_counter() - t_net) * 1000
        flows = result.get("feature_vector", {}).get("flow_count", result.get("total_flows", 0)) if isinstance(result, dict) else 0
        debugger.record_skill_execution("network-analyzer", f"python ./skills/network-analyzer/analyze_network.py --src-ip {attacker_ip}", "Phát hiện dị thường lưu lượng mạng và C2 Beaconing", 0, net_dur, net_path, result_summary=f"Phân tích {flows} luồng mạng")
        debugger.record_file_access(net_path, "WRITE", "Lưu kết quả phân tích mạng", actor="network_node")
    
    flows = result.get("feature_vector", {}).get("flow_count", result.get("total_flows", 0)) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 2 - Network Evidence Collection",
        "tool": "analyze_network.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "src_ip": attacker_ip,
        "total_flows_analyzed": flows,
        "output_file": net_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    net_summary = {
        "output_file": net_path,
        "src_ip": attacker_ip,
        "total_flows_analyzed": flows,
        "feature_vector": result.get("feature_vector", {}) if isinstance(result, dict) else {},
        "distinct_dest_ips": result.get("distinct_dest_ips", []) if isinstance(result, dict) else [],
        "total_critical_findings": len(result.get("critical_findings", [])) if isinstance(result, dict) else 0,
        "critical_findings_sample": result.get("critical_findings", [])[:10] if isinstance(result, dict) else [],
        "contextual_findings_sample": result.get("contextual_findings", [])[:10] if isinstance(result, dict) else [],
        "suspicious_uris": result.get("suspicious_uris", [])[:10] if isinstance(result, dict) else []
    }
    
    return {
        "network_evidence": net_summary,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def _planner_record(record):
    """Business fields and provenance; avoid repeating JSON logs and Win metadata."""
    record = normalize_event(record)
    data = {k:v for k,v in (record.get("data") or {}).items() if k != "win" and v not in (None, "")}
    windows = (record.get("data") or {}).get("win") or {}
    known = {key.casefold(): value for key,value in data.items()}
    extra = {key:value for key,value in (windows.get("eventdata") or {}).items()
             if key.casefold() not in known or known[key.casefold()] != value}
    if extra:
        data["windows_extra"] = extra
    # Provider identity/message can carry evidence absent from eventdata.
    for key, value in windows.items():
        if key != "eventdata" and value not in (None, "", {}):
            data["windows_" + key] = value
    raw = record.get("full_log") or ""
    try:
        raw_is_object = isinstance(json.loads(raw), dict)
    except (ValueError, TypeError):
        raw_is_object = False
    return {"timestamp": record.get("timestamp"), "event_time": record.get("event_time"),
            "clock_skew_seconds": record.get("clock_skew_seconds"), "ingest_timestamp": record.get("_ingest_timestamp"),
            "agent": record.get("agent"), "event": record.get("event"), "decoder": record.get("decoder"),
            "predecoder": record.get("predecoder"), "rule": record.get("rule"), "data": data,
            "full_log": "JSON original is retained in saved query results; normalized fields above" if raw_is_object else raw,
            "evidence_ref": record.get("_evidence"), "location": record.get("location")}


def _planner_preview(record):
    """Representative business fields; full records remain model-readable."""
    from orchestrator.case_qa import _trim
    from orchestrator.evidence import clean_text
    value = _planner_record(record)
    data, seen = {}, set()
    def fields(item, prefix=""):
        for key, child in item.items():
            path = prefix + key
            if key == "windows_system":
                # Provider metadata/message stays in the full saved record.
                continue
            if isinstance(child, dict):
                fields(child, path + ".")
            else:
                identity = (key.casefold(), clean_text(str(child)))
                if identity not in seen:
                    data[path] = child
                    seen.add(identity)
    fields(value["data"])
    return {**_trim({k:v for k,v in value.items() if k != "data"}), "data": _trim(data), "preview": True}


def _planner_entity_preview(entities):
    from orchestrator.evidence import entity_previews
    return entity_previews(entities)


def _read_planner_evidence(records, entities, request):
    # Reuse the saved QA reader's selectors/paging, within this investigation.
    from orchestrator.case_qa import read_saved_rows
    collection = request.get("collection", "records")
    values = entities if collection == "entities" else records
    if request.get("field") and collection == "entities":
        values = [item for item in values if item["field"] == request["field"]]
    rows = [{"kind": collection, "data": item,
             "refs": [f"{r.get('index')}/{r.get('id')}" for r in item.get("evidence_refs", item.get("_evidence_sources", [item.get("_evidence", {})]))]}
            for item in values]
    return read_saved_rows(rows, request)


def _source_result_samples(records):
    groups = {}
    for record in records:
        key = ((record.get("event") or {}).get("dataset") or (record.get("decoder") or {}).get("name"),
               (record.get("agent") or {}).get("id"),
               str(((record.get("data") or {}).get("win") or {}).get("system", {}).get("eventID") or (record.get("rule") or {}).get("id")),
               (record.get("predecoder") or {}).get("program_name"),
               tuple(sorted(set(re.findall(r"\b([A-Za-z_][\w.-]*)=", record.get("full_log") or "")))))
        group = groups.setdefault(key, {"count": 0, "first": record, "last": record})
        group["count"] += 1
        group["last"] = record
    return [{**group, "first": _planner_preview(group["first"]), "last": _planner_preview(group["last"])} for group in groups.values()]


def _investigate_evidence_leads(state, records, assessment):
    """Extend the current correlation step with model-selected evidence queries."""
    from pathlib import Path
    from orchestrator.case_store import _read_json, _write_json_atomic, _queries
    from orchestrator.llm import generate_investigation_followup
    from orchestrator.wazuh_api_client import WazuhLiveClient, query_field_diagnostics, query_coverage_uncertain
    from orchestrator.wazuh_query_generator import SCHEMA_DICT
    from orchestrator.evidence import investigation_entities, aggregate_findings
    from orchestrator.case_qa import _trim
    directory = Path(state["output_dir"])
    client = WazuhLiveClient()
    if hasattr(client, "enable_partitioned_scope"): client.enable_partitioned_scope()
    client.audit_directory = str(directory)
    discovery = client.discover_sources((state.get("wazuh_search") or {}).get("time_range"))
    _write_json_atomic(directory / "source_discovery.json", discovery)
    leads, agent_findings, outcome = [], [], None
    attempted = set()
    planner_updates = []
    protocol_failures = 0
    action_counts = {}
    while True:
        queries = _queries(directory, {})
        samples = {}
        known_refs = {}
        for record in records:
            for ref in record.get("_evidence_sources") or [record.get("_evidence") or {}]:
                if ref.get("index") and ref.get("id"):
                    known_refs[(ref["index"], ref["id"])] = ref
            dataset = (record.get("event") or {}).get("dataset") or (record.get("decoder") or {}).get("name") or "unknown"
            event_type = str(((record.get("data") or {}).get("win") or {}).get("system", {}).get("eventID") or (record.get("rule") or {}).get("id") or "")
            owner = (record.get("agent") or {}).get("id")
            key = (dataset, owner, event_type, (record.get("predecoder") or {}).get("program_name"),
                   tuple(sorted(set(re.findall(r"\b([A-Za-z_][\w.-]*)=", record.get("full_log") or "")))))
            group = samples.setdefault(key, {"source": dataset, "agent_id": owner, "event_type": event_type,
                                              "count": 0, "first": record, "last": record})
            group["count"] += 1
            group["last"] = record
        entities = investigation_entities(records)
        field_groups = {}
        for field, types in discovery.get("field_caps", {}).items():
            signature = "; ".join(kind + (" searchable" if info.get("searchable") else "") + (" aggregatable" if info.get("aggregatable") else "") for kind, info in types.items())
            field_groups.setdefault(signature, []).append(field)
        context = {
            "saved_evidence_access": {"records": len(records), "entities": len(entities),
                "preview": "Initial source/field examples are previews only. Full records and all entity values remain readable with read_saved."},
            "ioc": state.get("ioc"), "objective": state.get("objective"),
            "event_scope": (state.get("wazuh_search") or {}).get("time_range"),
            "continuation": state.get("continuation_context"), "leads": leads,
            "available_index_pattern": client.cfg.get("index_pattern"), "field_schema": SCHEMA_DICT,
            "event_count": len(records), "source_host_type_samples": [{**{k:v for k,v in sample.items() if k not in ("first", "last")},
                "first": _planner_preview(sample["first"]),
                "last": _planner_preview(sample["last"]) if sample["last"] != sample["first"] else {"same_as_first": True}}
                for sample in samples.values()],
            "source_discovery": {**{k:v for k,v in discovery.items() if k not in ("field_caps", "sources")}, "sources": [{**entry, "examples": [_planner_preview(normalize_event(example)) for example in entry.get("examples", [])]} for entry in discovery.get("sources", [])], "field_caps_by_type_and_flags": field_groups}, "entities": _planner_entity_preview(entities),
            "model_observations": agent_findings,
            "findings": [{**{k: v for k, v in f.items() if k not in ("observations", "evidence_refs")}, "evidence_count": len(f.get("evidence_refs", [])), "evidence_refs": (f.get("evidence_refs", []) if len(f.get("evidence_refs", [])) <= 2 else [f["evidence_refs"][0], f["evidence_refs"][-1]]), "preview": True} for f in aggregate_findings(assessment.get("findings", []))],
            "telemetry_gaps": assessment.get("telemetry_gaps", []),
            "executions": [{k: v for k, v in q.items() if k not in ("results", "evidence_refs", "aggregations", "requests")} for q in queries],
            "last_outcome": outcome,
        }
        stop_reason = None
        try:
            plan = generate_investigation_followup(context)
        except json.JSONDecodeError as exc:
            protocol_failures += 1
            outcome = {"status": "planner_response_error", "error": str(exc),
                       "reason": "Previous response was not valid JSON. Return a concise valid JSON update and next query or explicit stop."}
            _write_json_atomic(directory / "investigation_leads.json", {
                "leads": leads, "agent_findings": agent_findings, "last_outcome": outcome, "stop_reason": None})
            if protocol_failures < 3:
                continue
            plan = None
            stop_reason = "Planner stopped after 3 consecutive invalid responses; investigation incomplete."
        except Exception as exc:
            if type(exc).__name__ == "LengthFinishReasonError":
                protocol_failures += 1
                outcome = {"status": "planner_response_error", "error": "Provider response was truncated",
                           "reason": "Return only incremental business updates and the next query or explicit stop. Do not repeat unchanged evidence, leads or source catalog."}
                _write_json_atomic(directory / "investigation_leads.json", {
                    "leads": leads, "agent_findings": agent_findings, "last_outcome": outcome, "stop_reason": None})
                if protocol_failures < 3:
                    continue
            plan = None
            code = getattr(exc, "status_code", None)
            outcome = {"status": "provider_error", "error_type": type(exc).__name__, "http_status": code}
            stop_reason = f"Follow-up planner unavailable: {type(exc).__name__}" + (f" (HTTP {code})" if code else "")
        if plan is not None:
            protocol_failures = 0
            action = json.dumps([len(records), plan.get("read_saved"), plan.get("next_query")], sort_keys=True, default=str)
            action_counts[action] = action_counts.get(action, 0) + 1
            if action_counts[action] >= 3:
                stop_reason = "Planner repeated the same action without progress; investigation incomplete."
        planner_updates.append({"sequence": len(planner_updates)+1, "plan": plan,
                                "last_outcome_status": (outcome or {}).get("status"),
                                "event_count": len(records), "query_count": len(queries)})
        _write_json_atomic(directory / "investigation_planner_updates.json", planner_updates)
        if plan is None:
            stop_reason = stop_reason or "Follow-up model is not configured; existing investigation output retained."
        else:
            known_leads = {lead.get("id"): lead for lead in leads if isinstance(lead, dict) and lead.get("id")}
            for lead in plan.get("leads") or []:
                if isinstance(lead, dict) and lead.get("id"):
                    known_leads[lead["id"]] = {**known_leads.get(lead["id"], {}), **lead}
            leads = list(known_leads.values())
            if plan.get("source_assessment"):
                discovery["source_assessment"] = plan["source_assessment"]
                _write_json_atomic(directory / "source_discovery.json", discovery)
            for finding in plan.get("findings") or []:
                if not isinstance(finding, dict):
                    continue
                refs = [ref for ref in finding.get("evidence_refs") or [] if isinstance(ref, dict)
                        and (ref.get("index"), ref.get("id")) in known_refs]
                if refs:
                    saved = {"technique_id": None, "timestamp": None, "status": "inferred", **finding,
                             "evidence_refs": refs, "origin": "investigation_model"}
                    previous = next((i for i, f in enumerate(agent_findings) if saved.get("id") and f.get("id") == saved["id"]), None)
                    if previous is not None:
                        saved["evidence_refs"] = list({(r["index"], r["id"]): r for r in agent_findings[previous]["evidence_refs"] + refs}.values())
                        agent_findings[previous] = {**agent_findings[previous], **saved}
                    elif saved not in agent_findings:
                        agent_findings.append(saved)
            if not plan.get("next_query") and not plan.get("read_saved"):
                stop_reason = str(plan.get("stop_reason") or "Agent selected no further useful query in the recorded scope.")
        _write_json_atomic(directory / "investigation_leads.json", {
            "leads": leads, "agent_findings": agent_findings,
            "last_outcome": outcome, "stop_reason": stop_reason})
        if stop_reason:
            for lead in leads:
                if isinstance(lead, dict) and lead.get("status") in (None, "open", "investigating"):
                    lead.update(status="unresolved", resolution_reason=lead.get("resolution_reason") or stop_reason)
            _write_json_atomic(directory / "investigation_leads.json", {
                "leads": leads, "agent_findings": agent_findings, "last_outcome": outcome, "stop_reason": stop_reason})
            return records, assessment, leads, agent_findings
        if plan.get("read_saved"):
            request = plan["read_saved"]
            if isinstance(request, dict):
                page = _read_planner_evidence(records, entities, request)
                outcome = {"status": "saved_evidence_read", "request": request, **page}
            else:
                outcome = {"status": "invalid_saved_read", "reason": "read_saved requires selector object"}
            continue
        request = plan["next_query"]
        if not isinstance(request, dict) or not isinstance(request.get("query"), dict):
            outcome = {"status": "invalid_query_plan", "reason": "The existing search tool requires a DSL object."}
            continue
        body = dict(request["query"])
        scope = (state.get("wazuh_search") or {}).get("time_range")
        if scope:
            body["query"] = {"bool": {"must": [body.get("query") or {"match_all": {}}],
                                      "filter": [{"range": {request.get("time_field") or client.time_field: client._time_range(scope)}}]}}
        pattern = request.get("index_pattern") or client.cfg.get("index_pattern")
        signature = json.dumps([pattern, body], sort_keys=True)
        if signature in attempted and not request.get("retry_reason"):
            outcome = {"status": "already_executed", "reason": "Same request already executed. Choose new evidence or explain an intentional retry."}
            continue
        attempted.add(signature)
        diagnostics = query_field_diagnostics(body, discovery.get("field_caps", {}), records)
        client.query_context = {"purpose": request.get("purpose"), "lead_id": request.get("lead_id"), "field_diagnostics": diagnostics}
        try:
            result = client._query_indexer(body, index_pattern=pattern)
            outcome = {"status": "completed", "query_id": client.last_query.get("query_id"), "returned_count": len(result),
                       "aggregations": client.last_query.get("aggregations"), "partial": client.last_query.get("partial"),
                       "field_diagnostics": diagnostics,
                       "result_entities": _planner_entity_preview(investigation_entities(result)),
                       "result_records": [{**_planner_preview(record), "_evidence": record.get("_evidence")} for record in result] if len(result) <= 48 else _source_result_samples(result),
                       "result_records_sampled": True, "saved_result_count": len(result)}
            if not result and query_coverage_uncertain(diagnostics):
                outcome.update(status="coverage_uncertain",
                               reason="Empty result with ambiguous field/mapping semantics does not establish absence. Refine the query or retain the coverage gap.")
        except Exception as exc:
            result = client.last_query.get("results") or []
            outcome = {"status": "error", "query_id": client.last_query.get("query_id"), "error_type": type(exc).__name__, "error": client.last_query.get("error"), "field_diagnostics": diagnostics,
                       "partial_results": _source_result_samples(result), "saved_result_count": len(result), "result_records_sampled": True}
        for lead in leads:
            if lead.get("id") == request.get("lead_id"):
                lead["query_ids"] = list(dict.fromkeys((lead.get("query_ids") or []) + [client.last_query.get("query_id")]))
                lead["last_result"] = {k: v for k, v in outcome.items() if k not in ("result_records", "partial_results")}
        if result:
            records = deduplicate(records + result)
            assessment = assess_evidence(records)
            _write_json_atomic(directory / "live_case_evidence.json", records)
        # An empty/aggregation query changes the plan, not the saved event set.
        _write_json_atomic(directory / "evidence_assessment.json", {**assessment, "findings": assessment.get("findings", []) + agent_findings})


@audit_step("Giai đoạn 3: Phân tích Tương quan & So khớp Chéo", "Tương quan bằng chứng Host - Network và xác nhận các chuỗi tấn công High-Fidelity")
def correlation_node(state: CaseState) -> Dict[str, Any]:
    """Phase 3: So khớp chéo bằng chứng (Hội tụ 2 nhánh song song)."""
    out_dir = state.get("output_dir", "./reports")
    manifest_path = os.path.join(out_dir, "pivot_manifest.json")
    if state.get("mode") in ("wazuh_live", "wazuh_offline") or bool(state.get("evidence_assessment")):
        assessment = state.get("evidence_assessment") or {}
        from orchestrator.evidence import aggregate_findings
        # Both parallel branches have completed here. Merge their actual records
        # once, rather than letting host/network overwrite each other's evidence.
        from pathlib import Path
        from orchestrator.case_store import _read_json, _write_json_atomic, _queries
        combined = []
        for name in ("live_case_evidence.json", "live_wazuh_network.json"):
            records, _ = _read_json(Path(out_dir) / name)
            if isinstance(records, list):
                combined.extend(records)
        if combined:
            combined = deduplicate(combined)
            assessment = assess_evidence(combined)
            _write_json_atomic(Path(out_dir) / "live_case_evidence.json", combined)
            _write_json_atomic(Path(out_dir) / "evidence_assessment.json", assessment)
        # Co-occurrence or a reputation lookup is not confirmation of compromise.
        # Live correlation uses host-scoped GUID links and temporal auth chains.
        portproxy_links = []
        portproxy_error = None
        if state.get("mode") == "wazuh_live":
            try:
                from orchestrator.wazuh_api_client import WazuhLiveClient
                client = WazuhLiveClient()
                if hasattr(client, "enable_partitioned_scope"): client.enable_partitioned_scope()
                client.audit_directory = out_dir
                pivot_records = client.search_portproxy_events(
                    time_range=(state.get("wazuh_search") or {}).get("time_range"))
                portproxy_links = extract_portproxy_links(pivot_records, victim_ip=state.get("victim_ip"))
                combined = deduplicate(combined + pivot_records)
                assessment = assess_evidence(combined)
                _write_json_atomic(Path(out_dir) / "live_case_evidence.json", combined)
            except Exception as exc:
                portproxy_error = type(exc).__name__
        leads, agent_findings = [], []
        if state.get("mode") == "wazuh_live":
            combined, assessment, leads, agent_findings = _investigate_evidence_leads(state, combined, assessment)
            assessment["findings"] = aggregate_findings(assessment.get("findings", []) + agent_findings)
            assessment["requires_investigation"] = assessment.get("requires_investigation") or any(
                finding.get("status") in ("suspicious", "critical") for finding in agent_findings)
            _write_json_atomic(Path(out_dir) / "evidence_assessment.json", assessment)
        correlation = {"lineage": assessment.get("lineage", []),
                       "process_network_links": [conn for conn in assessment.get("connections", [])
                                                 if conn.get("process_evidence_ref")],
                       "auth_chains": assessment.get("auth_chains", []),
                       "scan_patterns": assessment.get("scan_patterns", []),
                       "portproxy_links": portproxy_links}
        if portproxy_error:
            correlation["portproxy_error"] = portproxy_error
        manifest = {"iocs": [], "commands": [], "correlation": correlation,
                    "portproxy_links": portproxy_links,
                    "note": "Observed peers remain evidence; no automatic malicious confirmation from co-occurrence."}
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)
        existing_ids = {q.get("query_id") for q in state.get("queries_history", []) if q.get("query_id")}
        new_queries = [q for q in _queries(Path(out_dir), {}) if q.get("query_id") and q["query_id"] not in existing_ids]
        return {"correlation_results": correlation, "pivot_manifest": manifest,
                "evidence_assessment": assessment, "queries_history": new_queries,
                "leads": leads, "agent_findings": agent_findings,
                "needs_pivot": False,
                "verification_chain": [{"phase": "Phase 3 - Source-cited Correlation", "status": "SUCCESS",
                                        "lineage_links": len(correlation["lineage"]),
                                        "process_network_links": len(correlation["process_network_links"]),
                                        "portproxy_links": len(portproxy_links)}]}
    log_path = os.path.join(out_dir, "log_collector_result.json")
    net_path = os.path.join(out_dir, "network_analyzer_result.json")
    triage_path = os.path.join(out_dir, "triage_context.json")
    
    debugger.record_file_access(log_path, "READ", "Nạp bằng chứng host cho tương quan chéo", actor="correlation_node")
    debugger.record_file_access(net_path, "READ", "Nạp bằng chứng mạng cho tương quan chéo", actor="correlation_node")
    debugger.record_file_access(triage_path, "READ", "Nạp ngữ cảnh triage cho tương quan chéo", actor="correlation_node")
    t_corr = time.perf_counter()
    result = run_correlation_analyzer(
        log_file=log_path,
        net_file=net_path,
        triage_file=triage_path,
        output_file=manifest_path
    )
    corr_dur = (time.perf_counter() - t_corr) * 1000
    cmd_count = len(result.get("commands", [])) if isinstance(result, dict) else 0
    debugger.record_skill_execution("correlation-analyzer", "python ./skills/correlation-analyzer/correlation_analyzer.py", "Tương quan chéo Host và Network, xếp hạng điểm rủi ro thuật toán", 0, corr_dur, manifest_path, result_summary=f"Tương quan đa nguồn, sinh {cmd_count} lệnh điều tra mở rộng")
    debugger.record_file_access(manifest_path, "WRITE", "Lưu manifest chứa các IOC có độ tin cậy cao", actor="correlation_node")
    
    cmd_count = len(result.get("commands", [])) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 3 - Cross-Evidence Correlation",
        "tool": "correlation_analyzer.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "pivot_commands_generated": cmd_count,
        "output_file": manifest_path,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    corr_summary = {
        "output_file": manifest_path,
        "metadata": result.get("metadata", {}) if isinstance(result, dict) else {},
        "pivot_commands": result.get("commands", []) if isinstance(result, dict) else [],
        "total_iocs_found": len(result.get("iocs", [])) if isinstance(result, dict) else 0,
        "sample_iocs": result.get("iocs", [])[:10] if isinstance(result, dict) else [],
        "single_domain_normalized": (state.get("investigation_tier") == "single_domain")
    }
    
    # Bounded Pivot Logic (Vòng lặp có kiểm soát, max 1 vòng):
    has_new_iocs = len(result.get("iocs", [])) > 0 if isinstance(result, dict) else False
    pivot_cnt = state.get("pivot_count") or 0
    needs_pivot = has_new_iocs and (pivot_cnt < 1) and (state.get("investigation_tier") == "full_ir")

    return {
        "correlation_results": corr_summary,
        "pivot_manifest": corr_summary,
        "needs_pivot": needs_pivot,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

@audit_step("Giai đoạn 4: Mở rộng Điều tra (Pivot)", "Mở rộng dấu vết dựa trên các IOC thứ cấp được phát hiện")
def pivot_node(state: CaseState) -> Dict[str, Any]:
    """Phase 4: Trinh sát mở rộng các IOC pivot và tổng hợp."""
    out_dir = state.get("output_dir", "./reports")
    manifest_path = os.path.join(out_dir, "pivot_manifest.json")
    
    # Nếu không có cờ needs_pivot hoặc đã hoàn thành pivot: Bỏ qua an toàn nhưng vẫn ghi vết kiểm toán
    if not state.get("needs_pivot", False) or (state.get("pivot_count", 0) or 0) >= 1:
        audit_entry = {
            "phase": "Phase 4 - Pivot Recon",
            "tool": "run_pivot_recon",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SKIPPED",
            "note": "No new IOCs detected during correlation - bounded pivot not required"
        }
        return {
            "pivot_summary": {
                "output_file": os.path.join(out_dir, "pivot_summary.json"),
                "total_malicious_iocs": 0,
                "malicious_iocs_found": [],
                "status": "SKIPPED"
            },
            "pivot_count": state.get("pivot_count", 0),
            "needs_pivot": False,
            "verification_chain": [audit_entry]
        }

    t_piv = time.perf_counter()
    result = run_pivot_recon(pivot_manifest_file=manifest_path, output_dir=out_dir)
    pivot_dur = (time.perf_counter() - t_piv) * 1000
    mal_count = len(result.get("malicious_iocs_found", [])) if isinstance(result, dict) else 0
    debugger.record_skill_execution("recon-analyzer (pivot)", "python ./skills/recon-analyzer/recon_analyzer.py --pivot", "Trinh sát mở rộng các IOC phát hiện từ tương quan chéo", 0, pivot_dur, os.path.join(out_dir, "pivot_summary.json"), result_summary=f"Phát hiện {mal_count} IOC độc hại qua Pivot")
    debugger.record_file_access(os.path.join(out_dir, "pivot_summary.json"), "WRITE", "Lưu kết quả trinh sát mở rộng Pivot", actor="pivot_node")
    
    mal_count = len(result.get("malicious_iocs_found", [])) if isinstance(result, dict) else 0
    audit_entry = {
        "phase": "Phase 4 - Pivot Recon",
        "tool": "run_pivot_recon",
        "timestamp": str(datetime.now(timezone.utc)),
        "malicious_iocs_identified": mal_count,
        "status": "SUCCESS" if "error" not in result else "ERROR"
    }
    
    pivot_summary = {
        "output_file": os.path.join(out_dir, "pivot_summary.json"),
        "total_malicious_iocs": mal_count,
        "malicious_iocs_found": result.get("malicious_iocs_found", [])[:15] if isinstance(result, dict) else []
    }
    
    return {
        "pivot_summary": pivot_summary,
        "pivot_count": (state.get("pivot_count") or 0) + 1,
        "needs_pivot": False,
        "verification_chain": [audit_entry],
        "errors": [result["error"]] if "error" in result else []
    }

def _report_live_case(state: CaseState) -> Dict[str, Any]:
    """Source-cited live report; never fill missing kill-chain stages by assumption."""
    out_dir = state.get("output_dir", "./reports")
    ioc = clean_ioc(state["ioc"])
    assessment = _current_case_assessment(state)
    state = {**state, "evidence_assessment": assessment}
    hypothesis = state.get("initial_hypothesis") or {}
    content = ["# Báo cáo điều tra bằng chứng Wazuh", "",
               f"IOC/seed đang điều tra: `{ioc}`. Endpoint liên quan: `{state.get('victim_ip')}`.",
               f"Nguồn giả thuyết: `{hypothesis.get('llm_provider', 'unknown')}`.",
               f"Giả thuyết cần xác minh: {hypothesis.get('suspected_intent', 'Chưa xác định')}.",
               "Vai trò của peer và ý định tấn công phải được xác minh từ bằng chứng; IP riêng không đồng nghĩa máy nạn nhân.",
               "Các IP nguồn quan sát trên endpoint: `" + ", ".join(
                   (state.get("triage_context") or {}).get("inferred_entities", {}).get("observed_host_source_ips", [])) + "`.",
               "", assessment_markdown(assessment, state.get("wazuh_search")), "",
               "## Tiến trình và tài khoản quan sát được", "",
               "| UTC | Tài khoản | Image | Parent | Command | Evidence ID |", "|---|---|---|---|---|---|"]
    for proc in prioritize_processes(assessment.get("processes", []), limit=200):
        values = [proc.get("time"), proc.get("user"), proc.get("image"), proc.get("parent_image"),
                  proc.get("command_line"), proc["evidence_ref"]["id"]]
        content.append("| " + " | ".join(str(v or "").replace("|", "\\|").replace("\n", " ") for v in values) + " |")
    if len(assessment.get("processes", [])) > 200:
        content.append("Bảng hiển thị 200 tiến trình ưu tiên theo rủi ro; xem evidence_assessment.json để có toàn bộ dữ liệu.")
    portproxy_links = (state.get("correlation_results") or {}).get("portproxy_links") or []
    if portproxy_links:
        content.extend(["", "## Pivot portproxy (T1090)", ""])
        for link in portproxy_links:
            content.append(
                f"- Pivot host `{link.get('pivot_host')}` listen `:{link.get('listen_port')}` "
                f"→ `{link.get('connect_address')}:{link.get('connect_port')}` "
                f"(evidence `{link.get('evidence_ref')}`)"
            )
    content.extend(["", "## Các bước điều tra và thẩm định", ""])
    for step in state.get("re_triage_history", []):
        if state.get("turn_id") and step.get("turn_id") != state["turn_id"]:
            continue
        content.append(f"- Bước {step['step']}: {step.get('hypothesis')}. Kết quả `{step.get('verdict')}`: {step.get('reasoning')}.")
    content.extend(["", "## Đầu mối và hướng điều tra", ""])
    for lead in state.get("leads") or []:
        if isinstance(lead, dict):
            content.append(f"- {lead.get('id')}: {lead.get('description')} — {lead.get('status')}. "
                           f"{lead.get('resolution_reason') or lead.get('reason') or ''} "
                           f"Nguồn: {json.dumps(lead.get('evidence_refs') or [], ensure_ascii=False)}; queries: {lead.get('query_ids') or []}")
    content.extend(["", "## Trạng thái kết luận", "",
                    "Có hành vi đáng ngờ cần analyst kiểm chứng." if assessment.get("requires_investigation")
                    else "Chưa đủ bằng chứng để xác nhận hay phủ định xâm nhập. Không tự kết luận báo động giả.",
                    "Các lệnh được ghi nhận phản ánh yêu cầu thực thi; quyền nhóm, nội dung tệp, thành công khai thác và nhận dữ liệu ở máy đích cần bằng chứng bổ sung.",
                    "", "## Hướng xác minh tiếp theo", "",
                    "- Đối chiếu ProcessGuid, ParentProcessGuid, timestamp và tài khoản trong các document ID đã dẫn.",
                    "- Bổ sung mail/application/audit và flow telemetry còn thiếu; xác minh quyền thực thi và hành vi chuyển dữ liệu.",
                    "- Analyst kiểm tra trước khi quyết định ứng phó; agent không thay đổi endpoint hoặc SIEM."])
    from pathlib import Path
    from orchestrator.case_store import _read_json, _queries
    discovery, _ = _read_json(Path(out_dir) / "source_discovery.json")
    discovery = discovery or {}
    executions = _queries(Path(out_dir), {})
    coverage = {"source_discovery": {**discovery, "field_caps": {field: "; ".join(kind + (" searchable" if info.get("searchable") else "") + (" aggregatable" if info.get("aggregatable") else "") for kind, info in types.items()) for field, types in discovery.get("field_caps", {}).items()}}, "entities": assessment.get("entities", []),
                "queries": [{k: v for k, v in q.items() if k not in ("results", "evidence_refs", "requests", "aggregations")} for q in executions]}
    assessment["investigation_coverage"] = coverage
    content.extend(["", "## Phạm vi nguồn, thực thể và truy vấn", "",
                    "Catalog là dữ liệu có sẵn trong phạm vi, không chứng minh tất cả nguồn đều liên quan hoặc đã được điều tra.",
                    "Không truy vấn khác với không có dữ liệu. Chi tiết đầy đủ: source_discovery.json và query_execution_*.json.",
                    "Diễn giải LLM là mẫu, không phải phân tích toàn bộ: tối đa 48 finding, 15 tiến trình và 48 quan hệ mỗi loại. "
                    "Finding/tiến trình dùng thứ tự ưu tiên hiện có; quan hệ dùng thứ tự đã lưu. "
                    "Tổng đã lưu: " + json.dumps({key: len(assessment.get(key) or []) for key in
                        ("findings", "processes", "connections", "authentication", "lineage")}, ensure_ascii=False) +
                    ". Xem toàn bộ record qua saved evidence/pagination, kể cả các record ngoài mẫu."])
    for entry in (discovery or {}).get("sources", []):
        content.append("- Source/host available: " + json.dumps(entry["identity"], ensure_ascii=False) + "; documents=" + str(entry["document_count"]))
    for choice in (discovery or {}).get("source_assessment", []):
        content.append("- Source selection: " + json.dumps(choice, ensure_ascii=False))
    for query in executions:
        content.append(f"- Query {query.get('query_id')}: {query.get('purpose')}; {query.get('index_pattern')}; {query.get('status')}; raw documents={query.get('returned_count')}; normalized={query.get('agent_result_count')}; partial={query.get('partial')}; error={query.get('error')}")
    content.append("- Observed hosts: " + json.dumps([{**item, "evidence_count": len(item["evidence_refs"]), "evidence_refs": item["evidence_refs"][:3]} for item in assessment.get("entities", []) if item.get("field", "").startswith("agent.")], ensure_ascii=False))
    host_for_llm = dict(state.get("host_evidence") or {})
    host_for_llm["suspicious_processes"] = prioritize_processes(
        assessment.get("processes", []), limit=15
    )
    triage_for_llm = {**(state.get("triage_context") or {}), "evidence_assessment": assessment,
                      "objective": state.get("objective"), "continuation_context": state.get("continuation_context"),
                      "event_scope": (state.get("wazuh_search") or {}).get("time_range"),
                      "leads": state.get("leads") or [], "correlation_results": state.get("correlation_results") or {}}
    ai_review = generate_ai_analysis(
        ioc=ioc, attacker_ip=state.get("attacker_ip") or "Unknown",
        victim_ip=state.get("victim_ip") or "Unknown", target_timestamp=state.get("target_timestamp") or "Unknown",
        triage_data=triage_for_llm, recon_data=state.get("initial_recon") or {},
        log_data=host_for_llm, net_data=state.get("network_evidence") or {},
        manifest_data=state.get("pivot_manifest") or {}, pivot_summary=state.get("pivot_summary") or {}
    )
    if ai_review:
        content.extend(["", "## Diễn giải bổ sung từ LLM cần analyst thẩm định", "", ai_review])
    else:
        content.extend(["", "LLM chưa cung cấp diễn giải trong lượt chạy này; kết quả trên dùng phân tích Python có thể kiểm chứng."])
    content = "\n".join(content)
    path = os.path.join(out_dir, "IR_REPORT_" + safe_report_basename(ioc) + ".md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    debug_files = debugger.export_debug_reports(output_dir=out_dir, ioc=ioc)
    result = attach_html_output(state, {"final_report_path": path, "final_report_md": content, "errors": [],
            "architecture_audit_path": debug_files.get("architecture_audit"),
            "attack_timeline": assessment.get("findings", []),
            "status": "REQUIRES_REVIEW" if assessment.get("requires_investigation") else "INCONCLUSIVE",
            "verification_chain": [{"phase": "Phase 5 - Evidence Reporting", "status": "COMPLETED",
                                    "report_saved_at": path,
                                    "findings": len(assessment.get("findings", []))}]},
                                llm_review=ai_review, renderer=render_html_report)
    result["verification_chain"][0].update({"html_report_saved_at": result["final_report_html_path"],
                                            "html_status": "COMPLETED" if result["final_report_html_path"] else "ERROR"})
    return result


@audit_step("Giai đoạn 5: Tổng hợp & Báo cáo Sự cố", "Tổng hợp toàn bộ bằng chứng, dòng thời gian, báo cáo IR và kiểm toán kiến trúc")
def report_node(state: CaseState) -> Dict[str, Any]:
    """
    Phase 5: Tổng hợp bằng chứng, ánh xạ MITRE ATT&CK & Cyber Kill Chain,
    và xuất Báo cáo Điều tra Sự cố cuối cùng.
    """
    if state.get("mode") in ("wazuh_live", "wazuh_offline") or bool(state.get("evidence_assessment")):
        return _report_live_case(state)
    out_dir = state.get("output_dir", "./reports")
    ioc = clean_ioc(state["ioc"])
    
    def _read_json(filename):
        p = os.path.join(out_dir, filename)
        if os.path.exists(p):
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    triage_data = _read_json("triage_context.json")
    recon_data = _read_json("recon_result.json")
    log_data = _read_json("log_collector_result.json")
    net_data = _read_json("network_analyzer_result.json")
    manifest_data = _read_json("pivot_manifest.json")
    pivot_summary = _read_json("pivot_summary.json")

    attacker_ip = state.get("attacker_ip") or triage_data.get("inferred_entities", {}).get("attacker_ip", ioc)
    victim_ip = state.get("victim_ip") or triage_data.get("inferred_entities", {}).get("victim_ip", "Unknown")
    time_window = state.get("target_timestamp") or triage_data.get("timeline", {}).get("first_seen") or triage_data.get("inferred_entities", {}).get("target_timestamp", "Unknown")

    # 2. Xây dựng Dòng thời gian chi tiết
    timeline_events = []
    
    # Từ Triage
    first_seen = triage_data.get("timeline", {}).get("first_seen") or triage_data.get("timeline_context", {}).get("first_seen")
    if first_seen:
        timeline_events.append({
            "timestamp": first_seen,
            "stage": "Reconnaissance / Initial Access",
            "source": "Alerts IDS",
            "description": f"Phát hiện cảnh báo xâm nhập từ Attacker {attacker_ip} tới Victim {victim_ip}."
        })

    # Từ Sysmon processes
    for proc in log_data.get("suspicious_processes", [])[:10]:
        t = proc.get("utc_time")
        img = os.path.basename(proc.get("image", ""))
        cmd = proc.get("command_line", "")
        decoded = proc.get("decoded_command")
        desc = f"Tiến trình `{img}` thực thi: `{cmd}`"
        if decoded:
            desc += f" (Decoded command: `{decoded}`)"
        if t:
            timeline_events.append({
                "timestamp": t,
                "stage": "Execution / Installation",
                "source": "Sysmon EID 1",
                "description": desc
            })

    # Từ Network flows
    for flow in net_data.get("recent_flows", [])[:5]:
        t = flow.get("time")
        app = flow.get("app")
        dest = flow.get("dest")
        port = flow.get("port")
        uri = flow.get("uri")
        desc = f"Kết nối mạng giao thức `{app}` tới `{dest}:{port}`"
        if uri:
            desc += f" - URI: `{uri}`"
        if t:
            timeline_events.append({
                "timestamp": t,
                "stage": "Command & Control / Actions",
                "source": "Network Stream",
                "description": desc
            })

    timeline_events.sort(key=lambda x: str(x.get("timestamp", "")))

    hypothesis = state.get("initial_hypothesis") or {}
    threat_level = hypothesis.get("threat_level", "HIGH")
    threat_level_display = {
        "CRITICAL": "**CRITICAL (Rất nghiêm trọng)**",
        "HIGH": "**HIGH (Cao)**",
        "MEDIUM": "**MEDIUM (Trung bình)**",
        "LOW": "**LOW (Thấp)**",
        "INFORMATIONAL": "**INFORMATIONAL (Thông tin)**"
    }.get(threat_level, f"**{threat_level}**")
    
    suspected_intent = hypothesis.get("suspected_intent", "Phát hiện chuỗi hoạt động bất thường cần điều tra chuyên sâu.")
    source_name = triage_data.get("source_data", "Hệ thống Cảnh báo IDS / SIEM")

    # 3. Định hình Báo cáo theo Cyber Kill Chain & MITRE ATT&CK
    lines = [
        f"# BÁO CÁO ĐIỀU TRA SỰ CỐ AN NINH MẠNG (INCIDENT RESPONSE REPORT)",
        f"**Mã định danh sự cố (Target IOC):** `{ioc}`  ",
        f"**Thời gian lập báo cáo:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
        f"**Nền tảng điều phối:** LangGraph StateGraph (Hybrid Incident Response Architecture)  ",
        "",
        "---",
        "",
        "## 1. TÓM TẮT ĐIỀU HÀNH (EXECUTIVE SUMMARY)",
        f"- **Đối tượng điều tra chính:** Kẻ tấn công mang IP `{attacker_ip}`, mục tiêu là máy chủ nội bộ `{victim_ip}`.",
        f"- **Mốc thời gian phát hiện:** Khoảng `{time_window}`.",
        f"- **Mức độ nghiêm trọng:** {threat_level_display}.",
        f"- **Bản chất sự cố:** {suspected_intent}.",
        "",
        "## 2. HỒ SƠ KẺ TẤN CÔNG & TÌNH BÁO MỐI ĐE DỌA (THREAT INTELLIGENCE)",
        f"- **Địa chỉ IP kẻ tấn công:** `{attacker_ip}`",
        f"- **Đánh giá danh tiếng ban đầu (OSINT):**",
    ]

    vt_stats = recon_data.get("sources", {}).get("virustotal", {})
    lines.append(f"  - **VirusTotal:** {vt_stats.get('malicious_count', 0)} engines gắn cờ độc hại (Reputation: {vt_stats.get('reputation', 0)})")
    abuse_stats = recon_data.get("sources", {}).get("abuseipdb", {})
    if abuse_stats:
        lines.append(f"  - **AbuseIPDB:** Điểm tự tin độc hại: {abuse_stats.get('abuse_score', 0)}% ({abuse_stats.get('total_reports', 0)} lượt báo cáo)")

    lines.extend([
        "",
        "## 3. PHÂN TÍCH THEO PHƯƠNG PHÁP LUẬN CYBER KILL CHAIN",
        "",
        "### 3.1. Trinh sát (Reconnaissance) & Tiếp cận ban đầu (Initial Access)",
        f"- {source_name} ghi nhận các tín hiệu cảnh báo liên quan đến `{attacker_ip}` và máy chủ mục tiêu `{victim_ip}`.",
        f"- Các mẫu chữ ký cảnh báo hàng đầu:",
    ])

    for sig in triage_data.get("top_signatures", [])[:5]:
        lines.append(f"  - `{sig.get('signature')}`: {sig.get('count')} lần")

    lines.extend([
        "",
        "### 3.2. Khai thác & Thực thi (Exploitation & Execution)",
        f"- Phân tích log Sysmon máy chủ `{victim_ip}` cho thấy nhiều tiến trình thực thi bất thường:",
    ])

    for proc in log_data.get("suspicious_processes", [])[:6]:
        img = proc.get("image", "")
        cmd = proc.get("command_line", "")
        lines.append(f"  - **Tiến trình:** `{img}`")
        lines.append(f"    - **Command Line:** `{cmd}`")
        if proc.get("decoded_command"):
            lines.append(f"    - **Decoded Command:** `{proc.get('decoded_command')}`")

    lines.extend([
        "",
        "### 3.3. Cài đặt & Duy trì hiện diện (Installation & Persistence)",
        f"- Ghi nhận các file thực thi và mã độc được sinh ra:",
    ])

    for f_ev in log_data.get("file_creation_events", [])[:5]:
        lines.append(f"  - Tệp tạo mới: `{f_ev.get('target_filename')}` (Bởi tiến trình: `{f_ev.get('image')}`)")

    lines.extend([
        "",
        "### 3.4. Điều khiển từ xa (Command & Control) & Hành động trên mục tiêu",
        f"- Dữ liệu luồng mạng ghi nhận các phiên kết nối C2 và các phát hiện bất thường:",
    ])

    findings = net_data.get("critical_findings", []) + net_data.get("contextual_findings", [])
    if findings:
        for f_item in findings[:6]:
            lines.append(f"  - [{f_item.get('type')}] `{f_item.get('value')}`: {f_item.get('context')} (Score: {f_item.get('score')})")
    elif net_data.get("suspicious_uris"):
        for uri_item in net_data.get("suspicious_uris", [])[:6]:
            lines.append(f"  - URI: `{uri_item.get('uri')}` (Số lần: {uri_item.get('count')}, Entropy: {uri_item.get('entropy')})")

    fw_blocks = net_data.get("feature_vector", {}).get("firewall_blocks_count", 0)
    if fw_blocks > 0:
        lines.append(f"  - **Tường lửa (pfSense Firewall):** Ghi nhận {fw_blocks} gói tin vi phạm bị chặn bởi chính sách bảo mật.")

    lines.extend([
        "",
        "## 4. DÒNG THỜI GIAN CHI TIẾT (ATTACK TIMELINE)",
        "| Thời gian (UTC) | Giai đoạn (Kill Chain) | Nguồn bằng chứng | Diễn biến chi tiết |",
        "| :--- | :--- | :--- | :--- |",
    ])

    for ev in timeline_events:
        lines.append(f"| {ev.get('timestamp')} | {ev.get('stage')} | {ev.get('source')} | {ev.get('description')} |")

    # 5. Ánh xạ Kỹ thuật MITRE ATT&CK Động qua LLM Reasoning & Tri thức STIX (0 Hardcode)
    mitre_provider = MitreAttckProvider()
    mitre_rows = generate_mitre_technique_mapping(
        initial_hypothesis=state.get("initial_hypothesis") or {},
        top_signatures=triage_data.get("top_signatures", []),
        suspicious_processes=log_data.get("suspicious_processes", []),
        file_events=log_data.get("file_creation_events", []),
        critical_network=net_data.get("critical_findings", []) + net_data.get("contextual_findings", []),
        mitre_provider=mitre_provider
    )

    lines.extend([
        "",
        "## 5. ÁNH XẠ KỸ THUẬT MITRE ATT&CK (EVIDENCE MAPPING)",
        "| Tactic | Technique ID | Tên kỹ thuật | Bằng chứng quan sát |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for item in mitre_rows:
        lines.append(f"| {item.get('tactic', 'General')} | {item.get('technique_id', 'N/A')} | {item.get('technique_name', 'N/A')} | {item.get('observed_evidence', 'N/A')} |")

    # 6. Lịch sử Thẩm định Re-Triage (Cognitive XAI Audit)
    lines.extend([
        "",
        "## 6. LỊCH SỬ THẨM ĐỊNH TỰ ĐỘNG & QUYẾT ĐỊNH RE-TRIAGE (STATE MACHINE OODA AUDIT)",
        "| Bước | Giả thuyết điều tra | Phán quyết (Verdict) | Hành động điều phối | Code Sanity Check | Lý do chuyên môn |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    re_triage_hist = state.get("re_triage_history", [])
    if re_triage_hist:
        for h in re_triage_hist:
            lines.append(f"| Bước {h.get('step', 1)} | {h.get('hypothesis', 'Xác minh')} | **{h.get('verdict', 'N/A')}** | `{h.get('action', 'N/A')}` | {h.get('code_sanity_check', 'PASSED')} | {h.get('reasoning', '')} |")
    else:
        init_intent = state.get("initial_hypothesis", {}).get("suspected_intent", "Phân loại trực tiếp sang trục Full-IR")
        lines.append(f"| Khởi tạo | {init_intent} | **CONFIRMED_MALICIOUS** | `ESCALATE_FULL_IR` | PASSED | Phát hiện chuỗi cảnh báo xâm nhập nguy cấp. |")

    created_files = [f.get("target_filename") for f in log_data.get("file_creation_events", []) if f.get("target_filename")]
    file_cleanup_note = f"Xóa bỏ các tệp tin mã độc đã được định danh ({', '.join(created_files[:3]) if created_files else 'mã độc, tệp tin lạ'}) và quét toàn bộ thư mục hệ thống liên quan."
    
    susp_procs = log_data.get("suspicious_processes", [])
    proc_names = sorted(list(set(
        p.get("image", "").replace("\\", "/").split("/")[-1]
        for p in susp_procs
        if p.get("image")
    )))
    if proc_names:
        proc_remediation = f"Dừng và cách ly các tiến trình đáng ngờ được ghi nhận ({', '.join(proc_names[:5])}) và thu hồi phiên xác thực của service account liên quan."
    else:
        proc_remediation = "Rà soát và chấm dứt các phiên kết nối / tiến trình lạ đang chạy dưới quyền tài khoản liên quan."

    lines.extend([
        "",
        "## 7. KHUYẾN NGHỊ NGĂN CHẶN & ỨNG PHÓ TỨC THỜI (CONTAINMENT & REMEDIATION)",
        f"1. **Cô lập máy chủ:** Ngắt kết nối mạng máy chủ `{victim_ip}` để ngăn chặn mã độc lây lan sang các vùng mạng khác.",
        f"2. **Chặn IP độc hại:** Cấu hình tường lửa chặn ngay toàn bộ lưu lượng vào/ra đối với địa chỉ IP kẻ tấn công `{attacker_ip}`.",
        f"3. **Tiêu diệt tiến trình & Khóa tài khoản:** {proc_remediation}",
        f"4. **Kiểm tra tính toàn vẹn:** {file_cleanup_note}",
        "",
        "---",
        "*(Báo cáo được khởi tạo tự động bởi hệ thống LangGraph StateGraph Incident Response Orchestrator)*"
    ])

    ai_audit = None
    ai_analysis = generate_ai_analysis(
        ioc=ioc,
        attacker_ip=attacker_ip,
        victim_ip=victim_ip,
        target_timestamp=time_window,
        triage_data=triage_data,
        recon_data=recon_data,
        log_data=log_data,
        net_data=net_data,
        manifest_data=manifest_data,
        pivot_summary=pivot_summary
    )
    if ai_analysis:
        lines.extend([
            "",
            "---",
            "",
            "## 7. ĐÁNH GIÁ CHUYÊN SÂU & ĐỀ XUẤT ỨNG PHÓ TỪ AI (DEEPSEEK LLM)",
            "",
            ai_analysis,
            ""
        ])
        ai_audit = {
            "phase": "Phase 5 - AI Analysis",
            "tool": "DeepSeek-Chat",
            "timestamp": str(datetime.now(timezone.utc)),
            "status": "SUCCESS"
        }

    report_content = "\n".join(lines)
    
    safe_ioc_filename = safe_report_basename(ioc)
    main_report_file = os.path.join(out_dir, f"IR_REPORT_{safe_ioc_filename}.md")
    backup_report_file = os.path.join(out_dir, "BAO_CAO_IR.md")
    
    with open(main_report_file, 'w', encoding='utf-8') as f:
        f.write(report_content)
    with open(backup_report_file, 'w', encoding='utf-8') as f:
        f.write(report_content)

    debugger.record_file_access(main_report_file, "WRITE", "Lưu báo cáo Incident Response chính thức bằng Markdown", actor="report_node")
    debugger.record_file_access(backup_report_file, "WRITE", "Lưu báo cáo Incident Response dự phòng bằng Markdown", actor="report_node")
    debug_files = debugger.export_debug_reports(output_dir=out_dir, ioc=ioc)

    audit_entry = {
        "phase": "Phase 5 - Incident Reporting",
        "tool": "report_node",
        "timestamp": str(datetime.now(timezone.utc)),
        "report_saved_at": main_report_file,
        "backup_report": backup_report_file,
        "timeline_events_count": len(timeline_events),
        "ai_enriched": bool(ai_analysis),
        "status": "COMPLETED"
    }

    chain = [audit_entry]
    if ai_audit:
        chain.append(ai_audit)

    return attach_html_output(state, {
        "attack_timeline": timeline_events,
        "final_report_path": main_report_file,
        "final_report_md": report_content,
        "architecture_audit_path": debug_files.get("architecture_audit"),
        "status": "COMPLETED",
        "verification_chain": chain
    }, llm_review=ai_analysis, renderer=render_html_report)

def benchmark_node(state: CaseState) -> Dict[str, Any]:
    """
    Mode 1: Benchmark Node tích hợp trong LangGraph StateGraph.
    Thực thi đánh giá độc lập từng skill trên kho dữ liệu data/logs_json/
    và cập nhật bảng điểm năng lực trực tiếp vào trạng thái vụ việc.
    """
    out_dir = state.get("output_dir") or "./reports"
    os.makedirs(out_dir, exist_ok=True)
    
    from orchestrator.benchmark_runner import run_benchmark
    bench_result = run_benchmark(skill="all", output_dir=out_dir)
    
    scorecard_path = bench_result.get("scorecard_file") or os.path.join(out_dir, "BENCHMARK_SCORECARD.md")
    scorecard_md = ""
    if os.path.exists(scorecard_path):
        with open(scorecard_path, "r", encoding="utf-8") as f:
            scorecard_md = f.read()
    else:
        scorecard_md = "# BÁO CÁO BENCHMARK\nKhông tìm thấy file scorecard."

    audit_entry = {
        "phase": "Mode 1 - Skill Benchmark Evaluation",
        "tool": "benchmark_runner.py",
        "timestamp": str(datetime.now(timezone.utc)),
        "scorecard_path": scorecard_path,
        "total_elapsed_seconds": bench_result.get("total_elapsed_seconds", 0),
        "status": "BENCHMARK_COMPLETED"
    }

    return {
        "ioc": state.get("ioc") or "BENCHMARK_ALL",
        "attacker_ip": "Benchmark-N/A",
        "victim_ip": "Benchmark-N/A",
        "target_timestamp": str(datetime.now(timezone.utc)),
        "final_report_path": scorecard_path,
        "final_report_md": scorecard_md,
        "final_report_html_path": bench_result.get("final_report_html_path"),
        "status": "BENCHMARK_COMPLETED",
        "errors": bench_result.get("errors") or [],
        "verification_chain": [audit_entry]
    }
