"""An additive, offline case viewer. Telemetry is escaped, never executable.

Graph edges require same-host process GUID evidence. Neighboring observations
are not connected just because a narrative would be convenient.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html import escape
import json
import ntpath
from pathlib import Path
import re

from orchestrator.evidence import parse_timestamp


KINDS = {
    "signed_binary_script_execution": ("Thực thi script qua binary hệ thống", "Thực thi"),
    "powershell_execution": ("Thực thi PowerShell", "Thực thi"),
    "archive_operation": ("Thao tác tệp nén", "Tệp tin"),
    "account_discovery": ("Khám phá tài khoản và quyền", "Khám phá"),
    "system_discovery": ("Khám phá hệ thống", "Khám phá"),
    "file_discovery": ("Tìm kiếm tệp", "Khám phá"),
    "local_file_access_command": ("Lệnh truy cập dữ liệu cục bộ", "Dữ liệu"),
    "file_transfer_command": ("Lệnh đọc và gửi dữ liệu", "Dữ liệu"),
    "web_service_spawned_shell": ("Web service sinh shell", "Thực thi"),
    "web_injection_attempt": ("Yêu cầu web có dấu hiệu injection", "Ứng dụng"),
    "authentication_failure_success_chain": ("Đăng nhập thành công sau chuỗi thất bại", "Xác thực"),
    "port_scan_pattern": ("Mẫu thăm dò nhiều cổng", "Mạng"),
    "file_creation": ("Ghi nhận tạo tệp", "Tệp tin"),
    "authentication_summary": ("Quan sát xác thực", "Xác thực"),
    "network_anomaly": ("Dấu hiệu mạng cần kiểm tra", "Mạng"),
}


def e(value):
    return escape(str(value if value is not None else "—"), quote=True)


def ref_key(ref):
    return (str(ref.get("index") or "local"), str(ref.get("id") or "unknown"))


def time_label(value):
    parsed = parse_timestamp(value)
    return parsed.strftime("%d/%m/%Y · %H:%M:%S UTC") if parsed else str(value or "Chưa có mốc thời gian")


def _refs(refs):
    unique = dict.fromkeys(ref_key(ref) for ref in refs)
    return '<ul class="refs">' + "".join(
        f'<li><span>{e(index)}</span><code>{e(identifier)}</code></li>'
        for index, identifier in unique) + '</ul>'


def grouped_findings(findings):
    groups = {}
    for item in findings:
        key = (item.get("kind"), item.get("timestamp"), item.get("detail"), item.get("status"))
        if key not in groups:
            groups[key] = {**item, "evidence_refs": [], "record_count": 0}
        groups[key]["evidence_refs"].extend(item.get("evidence_refs", []))
        groups[key]["record_count"] += 1
    return sorted(groups.values(), key=lambda item: item.get("timestamp") or "")


def readable_gap(gap, assessment):
    translations = {
        "Command execution logs do not prove command output, file contents, remote receipt, or privilege escalation.":
            "Log thực thi lệnh không chứng minh kết quả lệnh, nội dung tệp, dữ liệu bên nhận hoặc nâng quyền thành công.",
        "No network telemetry retrieved; this is not evidence of benign activity.":
            "Chưa lấy được dữ liệu mạng; điều này không chứng minh hoạt động vô hại.",
        "No authentication telemetry retrieved; account takeover is not established.":
            "Chưa lấy được dữ liệu xác thực; chưa đủ căn cứ xác nhận tài khoản bị chiếm đoạt.",
        "No mail delivery evidence retrieved; an attachment execution does not prove phishing delivery.":
            "Chưa có bằng chứng giao email; thực thi tệp đính kèm không tự chứng minh email phishing đã được giao.",
        "Collection budget reached; some candidate events were not retrieved. Findings are partial.":
            "Đã chạm ngân sách thu thập; kết quả chỉ bao phủ một phần các sự kiện ứng viên.",
    }
    if "event/ingest time difference" in str(gap):
        return f"{len(assessment.get('clock_skew', []))} sự kiện lệch thời gian hành vi và thời gian tiếp nhận hơn 5 phút; cần xác minh đồng hồ hoặc độ trễ trước khi khẳng định trình tự."
    return translations.get(str(gap), str(gap))


def build_attack_graph(assessment, ioc, limit=24):
    """Build a bounded evidence graph without guessed causal/temporal edges."""
    processes = assessment.get("processes", [])
    by_key, by_ref = {}, {}
    for index, proc in enumerate(processes):
        key = (proc.get("agent_id"), proc.get("process_guid") or "ref:" + str(index))
        by_key.setdefault(key, {**proc, "refs": []})
        by_key[key]["refs"].append(proc.get("evidence_ref", {}))
        by_ref[ref_key(proc.get("evidence_ref", {}))] = key
    selected, suspicious, context_keys = [], set(), []
    findings = sorted(assessment.get("findings", []), key=lambda f: f.get("status") != "suspicious")
    for item in findings:
        # Ordinary PowerShell observations are available in the explorer; avoid
        # filling the attack overview with unrelated maintenance commands.
        if item.get("kind") == "powershell_execution" and item.get("status") != "suspicious":
            continue
        for reference in item.get("evidence_refs", []):
            key = by_ref.get(ref_key(reference))
            if key is not None:
                if item.get("status") == "suspicious":
                    suspicious.add(key)
                    if key not in selected and len(selected) < limit:
                        selected.append(key)
                elif key not in context_keys:
                    context_keys.append(key)
    # Include directly evidenced descendants before less relevant observations.
    # This makes a script -> compiler/shell branch visible even when the child
    # command is not itself labelled as a finding.
    frontier = list(selected)
    for _ in range(2):
        next_frontier = []
        for parent_key in frontier:
            if not by_key[parent_key].get("process_guid"):
                continue
            for child_key, proc in by_key.items():
                if ((proc.get("agent_id"), proc.get("parent_process_guid")) == parent_key
                        and child_key not in selected and len(selected) < max(1, limit - 5)):
                    selected.append(child_key)
                    next_frontier.append(child_key)
        frontier = next_frontier
    # Add known ancestors so the view is a graph of actual lineage, rather than
    # a row of pre-labelled attack phases.
    for key in list(selected):
        cursor = key
        for _ in range(3):
            parent = (by_key[cursor].get("agent_id"), by_key[cursor].get("parent_process_guid"))
            if parent not in by_key or parent == cursor:
                break
            if parent not in selected:
                if len(selected) >= limit:
                    break
                selected.append(parent)
            cursor = parent
    for key in context_keys:
        if key not in selected and len(selected) < limit:
            selected.append(key)
    nodes, edges, node_ids = [], [], {}
    for key in selected:
        proc = by_key[key]
        identifier = "p" + str(len(nodes))
        node_ids[key] = identifier
        nodes.append({"id": identifier, "kind": "process", "label": ntpath.basename(proc.get("image") or "Tiến trình"),
                      "subtitle": proc.get("user") or proc.get("host") or "Chưa rõ tài khoản",
                      "time": proc.get("time"), "detail": proc.get("command_line") or "Chưa có command line",
                      "refs": proc["refs"], "suspicious": key in suspicious,
                      "guid": proc.get("process_guid"), "agent_id": proc.get("agent_id")})
    for key, identifier in node_ids.items():
        parent = (by_key[key].get("agent_id"), by_key[key].get("parent_process_guid"))
        if parent in node_ids and parent != key:
            edges.append({"source": node_ids[parent], "target": identifier, "kind": "parent_guid"})
    connections = sorted(assessment.get("connections", []),
                         key=lambda c: c.get("destination_ip") != ioc)
    seen = set()
    for conn in connections:
        parent = (conn.get("agent_id"), conn.get("process_guid"))
        if conn.get("destination_ip") != ioc and parent not in node_ids:
            continue
        key = (parent, conn.get("destination_ip"), str(conn.get("destination_port")))
        if key in seen or len(seen) >= 8:
            continue
        seen.add(key)
        identifier = "n" + str(len(seen))
        linked = parent in node_ids
        nodes.append({"id": identifier, "kind": "network", "label": str(conn.get("destination_ip") or "Đích chưa rõ"),
                      "subtitle": f"Port {conn.get('destination_port') or '?'} · {ntpath.basename(conn.get('image') or 'flow')}",
                      "time": conn.get("time"), "detail": f"{conn.get('src_ip')} → {conn.get('destination_ip')}:{conn.get('destination_port')}",
                      "refs": [conn.get("evidence_ref", {})], "suspicious": False,
                      "missing_link": not linked, "guid": conn.get("process_guid"), "agent_id": conn.get("agent_id")})
        if linked:
            edges.append({"source": node_ids[parent], "target": identifier, "kind": "process_guid"})
    by_id = {node["id"]: node for node in nodes}
    for edge in edges:
        start = parse_timestamp(by_id[edge["source"]].get("time"))
        end = parse_timestamp(by_id[edge["target"]].get("time"))
        edge["time_conflict"] = bool(start and end and end < start)
    return {"nodes": nodes, "edges": edges, "process_limit": limit,
            "total_processes": len(by_key), "selected_processes": len(selected)}


def _graph_svg(graph):
    nodes, edges = graph["nodes"], graph["edges"]
    if not nodes:
        return '<div class="empty">Chưa đủ ProcessGuid để dựng sơ đồ. Xem nhóm hành vi và timeline; không suy ra một chuỗi tấn công từ dữ liệu thiếu.</div>'
    parents = {node["id"]: [] for node in nodes}
    for edge in edges:
        parents[edge["target"]].append(edge["source"])

    def depth(identifier, visited=None):
        visited = set(visited or ())
        if identifier in visited:
            return 0
        visited.add(identifier)
        return min(8, max((depth(p, visited) + 1 for p in parents[identifier]), default=0))

    layers = defaultdict(list)
    for node in nodes:
        layers[depth(node["id"])].append(node)
    positions = {}
    for column, items in layers.items():
        for row, node in enumerate(sorted(items, key=lambda n: n.get("time") or "")):
            positions[node["id"]] = (28 + column * 258, 35 + row * 108)
    width = max(900, (max(layers) + 1) * 258 + 24)
    height = max(260, max(map(len, layers.values())) * 108 + 45)
    result = [f'<svg role="img" aria-label="Attack path: các cạnh dựa trên GUID cùng endpoint" viewBox="0 0 {width} {height}" style="min-width:{width}px;max-height:none">',
              '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#6b9b97"/></marker></defs>']
    for edge in edges:
        x1, y1 = positions[edge["source"]]
        x2, y2 = positions[edge["target"]]
        conflict = ' style="stroke:#bc841d;stroke-dasharray:5 4"' if edge.get("time_conflict") else ''
        note = ' · Thứ tự Event Time mâu thuẫn, cần xác minh' if edge.get("time_conflict") else ''
        result.append(f'<path class="graph-edge"{conflict} d="M{x1+214},{y1+38} C{x1+240},{y1+38} {x2-26},{y2+38} {x2},{y2+38}" marker-end="url(#arrow)"><title>{e(edge["kind"])} · cùng agent{note}</title></path>')
    for node in nodes:
        x, y = positions[node["id"]]
        tone = "suspect" if node["suspicious"] else "network" if node["kind"] == "network" else "process"
        missing = " missing-link" if node.get("missing_link") else ""
        label = str(node["label"])
        subtitle = str(node["subtitle"])
        note = "Thiếu Process Create để nối GUID" if node.get("missing_link") else node.get("group_note") or time_label(node.get("time"))
        result.append(f'<a class="graph-link" href="#evidence-{node["id"]}"><g class="graph-node {tone}{missing}"><title>{e(node["detail"])}</title><rect x="{x}" y="{y}" width="214" height="77" rx="12"/><text x="{x+14}" y="{y+25}" class="node-label">{e(label[:27])}</text><text x="{x+14}" y="{y+45}" class="node-subtitle">{e(subtitle[:34])}</text><text x="{x+14}" y="{y+63}" class="node-note">{e(note[:37])}</text></g></a>')
    result.append('</svg>')
    return "".join(result)


def compact_attack_graph(graph):
    """Group display nodes, retaining only edges supported in the raw graph.

An aggregated edge means at least one source pair is linked, not every event
in either group. Never manufacture an edge between disconnected components.
"""
    nodes, keys, aliases = [], {}, {}
    for original in graph["nodes"]:
        key = (original["kind"], original["label"].lower(), original.get("agent_id"),
               original.get("suspicious", False), original.get("missing_link", False),
               original["subtitle"] if original["kind"] == "network" else None)
        if key not in keys:
            grouped = {**original, "id": "g" + str(len(nodes)), "refs": [], "commands": [], "count": 0}
            nodes.append(grouped)
            keys[key] = grouped
        grouped = keys[key]
        aliases[original["id"]] = grouped["id"]
        grouped["count"] += 1
        grouped["refs"].extend(original["refs"])
        if original["detail"] not in grouped["commands"]:
            grouped["commands"].append(original["detail"])
    edges = {}
    for original in graph["edges"]:
        source, target = aliases[original["source"]], aliases[original["target"]]
        if source == target:
            continue
        key = (source, target)
        edge = edges.setdefault(key, {**original, "source": source, "target": target,
                                     "kind": "GUID có bằng chứng trong nhóm", "time_conflict": False})
        edge["time_conflict"] |= original.get("time_conflict", False)
    for node in nodes:
        node["detail"] = "\n\n".join(node.pop("commands"))
        if node["count"] > 1:
            node["label"] += f" ×{node['count']}"
            node["subtitle"] = "Gộp hiển thị · xem nguồn từng bản ghi"
            node["group_note"] = f"{node['count']} bản ghi · mốc thời gian trong nguồn"
    return {**graph, "nodes": nodes, "edges": list(edges.values())}


def timeline_groups(assessment, ioc, benchmark=None):
    if benchmark is not None:
        return [{"id": "t" + str(i), "label": name.replace("_", " "),
                 "group": "Skill", "status": value.get("status", "Chưa rõ"),
                 "start": None, "end": None, "count": 1,
                 "caption": f"{value.get('time_sec', '?')} giây · {value.get('status', '?')}",
                 "detail": json.dumps(value, ensure_ascii=False, indent=2),
                 "refs": [{"index": "local-result:BENCHMARK_SCORECARD.md", "id": name}]}
                for i, (name, value) in enumerate(benchmark.items())]
    findings = grouped_findings(assessment.get("findings", []))
    focused = [f for f in findings if f.get("kind") != "powershell_execution" or f.get("status") == "suspicious"]
    if not focused:
        focused = findings
    items = []
    for finding in focused:
        label, group = KINDS.get(finding.get("kind"), (finding.get("kind") or "Quan sát", "Khác"))
        items.append({"key": finding.get("kind"), "label": label, "group": group,
                      "time": finding.get("timestamp"), "detail": finding.get("detail", ""),
                      "status": finding.get("status"), "refs": finding.get("evidence_refs", [])})
    for connection in assessment.get("connections", []):
        if connection.get("destination_ip") == ioc:
            destination = f"{connection['destination_ip']}:{connection.get('destination_port') or '?'}"
            items.append({"key": "network:" + destination, "label": destination, "group": "Kết nối",
                          "time": connection.get("time"), "status": "observed",
                          "detail": f"Kết nối ghi nhận bởi {connection.get('image') or 'nguồn mạng'}. Không chứng minh dữ liệu đã được nhận.",
                          "refs": [connection.get("evidence_ref", {})]})
    groups = {}
    for item in items:
        parsed = parse_timestamp(item["time"])
        day = parsed.date().isoformat() if parsed else "unknown"
        key = (item["key"], day)
        node = groups.setdefault(key, {"label": item["label"], "group": item["group"],
                                      "status": "observed", "times": [], "details": [], "refs": [], "count": 0})
        if parsed:
            node["times"].append(parsed)
        node["count"] += 1
        node["refs"].extend(item["refs"])
        if item["detail"] not in node["details"]:
            node["details"].append(item["detail"])
        if item["status"] == "suspicious":
            node["status"] = "suspicious"
    ordered = sorted(groups.values(), key=lambda n: min(n["times"]).isoformat() if n["times"] else "z")
    for index, node in enumerate(ordered):
        node.update({"id": "t" + str(index), "start": min(node["times"]).isoformat() if node["times"] else None,
                     "end": max(node["times"]).isoformat() if node["times"] else None,
                     "detail": "\n\n".join(node.pop("details"))})
        node.pop("times")
        node["caption"] = str(node["count"]) + " quan sát · " + node["group"]
    return ordered


def _timeline_svg(nodes, limit=12):
    shown = nodes[:limit]
    if not shown:
        return '<div class="empty">Chưa có mốc thời gian đủ căn cứ để dựng graph.</div>'
    width, columns = 1080, 4
    height = ((len(shown) + columns - 1) // columns) * 150 + 36
    result = [f'<svg role="img" aria-label="Timeline graph theo thứ tự quan sát, không phải liên kết nhân quả" viewBox="0 0 {width} {height}">']
    previous = None
    for index, node in enumerate(shown):
        row, column = divmod(index, columns)
        if row % 2:
            column = columns - 1 - column
        x, y = 16 + column * 267, 22 + row * 150
        if previous:
            px, py = previous
            if py == y:
                x1, x2 = (px + 242, x) if x > px else (px, x + 242)
                result.append(f'<path class="timeline-edge" d="M{x1},{y+55} L{x2},{y+55}"/>')
            else:
                result.append(f'<path class="timeline-edge" d="M{x+121},{py+110} L{x+121},{y}"/>')
        previous = (x, y)
        stamp = time_label(node["start"]) if node.get("start") else "Không có Event Time"
        if node.get("end") and node["end"] != node.get("start"):
            stamp += " – " + (parse_timestamp(node["end"]).strftime("%H:%M:%S"))
        color = "#fff7e7" if node.get("status") in ("suspicious", "FAIL") else "#f4fbfa"
        label = node["label"]
        words, lines, line = str(label).split(), [], ""
        for word in words:
            if len(line + " " + word) > 28 and line:
                lines.append(line); line = word
            else:
                line = (line + " " + word).strip()
        lines.append(line)
        title = "".join(f'<text x="{x+14}" y="{y+37+i*17}" class="node-label">{e(part[:32])}</text>' for i, part in enumerate(lines[:2]))
        result.append(f'<a class="graph-link" href="#timeline-{node["id"]}"><g><rect x="{x}" y="{y}" width="242" height="110" rx="12" fill="{color}" stroke="#c6dcd9"/><text x="{x+14}" y="{y+18}" class="node-note">{index+1:02d} / {e(node["group"])}</text>{title}<text x="{x+14}" y="{y+79}" class="node-note">{e(stamp[:47])}</text><text x="{x+14}" y="{y+97}" class="node-subtitle">{e(node["caption"][:40])}</text></g></a>')
    result.append('</svg>')
    return "".join(result)


def _benchmark_graph(results):
    root = {"id": "bench-root", "kind": "skill", "label": "Benchmark", "subtitle": "Các bộ dữ liệu độc lập",
            "time": None, "detail": "Không ghép thành một incident.", "refs": [], "suspicious": False}
    nodes, edges = [root], []
    for index, (name, value) in enumerate(results.items()):
        node = {"id": "bench" + str(index), "kind": "skill", "label": name.replace("_", " "),
                "subtitle": f"{value.get('status', '?')} · {value.get('time_sec', '?')} giây",
                "time": None, "detail": json.dumps(value, ensure_ascii=False, indent=2),
                "refs": [{"index": "local-result:BENCHMARK_SCORECARD.md", "id": name}],
                "suspicious": value.get("status") == "FAIL"}
        nodes.append(node)
        edges.append({"source": root["id"], "target": node["id"], "kind": "Skill độc lập"})
    return {"nodes": nodes, "edges": edges, "selected_processes": 0, "total_processes": 0}


def render_html_report(state, output_dir=None, llm_review=None):
    from orchestrator.report_data import assessment_from_results
    assessment = assessment_from_results(state)
    mode = state.get("mode") or "wazuh_live"
    benchmark = (state.get("benchmark_results") or {}) if mode == "benchmark" else None
    triage = state.get("triage_context") or {}
    hypothesis = state.get("initial_hypothesis") or {}
    ioc = str(state.get("ioc") or triage.get("ioc_investigated") or "unknown")
    findings = grouped_findings(assessment.get("findings", []))
    graph = _benchmark_graph(benchmark) if benchmark is not None else compact_attack_graph(build_attack_graph(assessment, ioc, limit=18))
    time_nodes = timeline_groups(assessment, ioc, benchmark)
    suspect = [f for f in findings if f.get("status") == "suspicious"]
    provider = hypothesis.get("llm_provider") or "unknown"
    provider_label = "LLM đã tạo giả thuyết" if provider == "LLMBrain" else "Python · LLM dự phòng" if provider == "rule_based_fallback" else "Chưa rõ nguồn giả thuyết"
    status = "Cần thẩm định" if assessment.get("requires_investigation") else "Chưa đủ bằng chứng"
    if state.get("status") == "closed_false_positive":
        status = "Đã đóng theo thẩm định"
    elif state.get("status") == "closed_noise":
        status = "Đã sàng lọc nhanh"
    elif benchmark is not None:
        status = "Hoàn tất benchmark"
    techniques = sorted({f["technique_id"] for f in findings if f.get("technique_id")})
    relevant_users = set()
    suspect_refs = {ref_key(ref) for f in suspect for ref in f.get("evidence_refs", [])}
    for proc in assessment.get("processes", []):
        if proc.get("user") and ref_key(proc.get("evidence_ref", {})) in suspect_refs:
            relevant_users.add(proc["user"])
    stage_counts = Counter(KINDS.get(f.get("kind"), (f.get("kind") or "Quan sát", "Khác"))[1] for f in findings)
    artifact_paths = set()
    for item in findings:
        if item.get("kind") == "powershell_execution":
            continue
        for path in re.findall(r'''["']([A-Za-z]:\\[^"'\r\n]+)["']''', item.get("detail") or ""):
            if ntpath.splitext(path)[1].lower() in (".hta", ".zip", ".rar", ".7z", ".txt", ".csv", ".ps1", ".js", ".vbs", ".docx", ".xlsx"):
                artifact_paths.add(path)
    peer_connections = Counter((c.get("destination_ip"), str(c.get("destination_port") or "?"))
                               for c in assessment.get("connections", []) if c.get("destination_ip") == ioc)
    stages = "".join(f'<div class="stage"><span class="stage-dot"></span><strong>{e(name)}</strong><span>{count} quan sát</span></div>'
                     for name, count in stage_counts.items()) or '<div class="empty">Chưa có quan sát hành vi.</div>'
    timeline = []
    for index, item in enumerate(findings):
        label, stage = KINDS.get(item.get("kind"), (item.get("kind") or "Quan sát", "Khác"))
        suspicious = item.get("status") == "suspicious"
        tech = item.get("technique_id")
        detail = str(item.get("detail") or "Chưa có chi tiết")
        timeline.append(f'<article class="finding searchable" data-status="{"suspicious" if suspicious else "observed"}" data-stage="{e(stage)}"><div class="finding-dot {"amber" if suspicious else "teal"}"></div><div class="finding-body"><div class="finding-meta"><time>{e(time_label(item.get("timestamp")))}</time><span class="badge {"amber" if suspicious else "teal"}">{"Cần xác minh" if suspicious else "Quan sát"}</span>{f"<span class=tech>{e(tech)}</span>" if tech else ""}</div><h3>{e(label)}</h3><p class="finding-preview">{e(detail[:210])}{"…" if len(detail)>210 else ""}</p><details><summary>Command và bằng chứng nguồn</summary><pre>{e(detail)}</pre><p class="muted">{item["record_count"]} bản ghi hiển thị gộp · Không đồng nghĩa số lần hành vi thành công.</p>{_refs(item.get("evidence_refs", []))}</details></div></article>')
    node_evidence = []
    for node in graph["nodes"]:
        node_evidence.append(f'<details id="evidence-{node["id"]}" class="evidence-card"><summary>{e(node["label"])} <span class="muted">{e(node.get("group_note") or time_label(node.get("time")))}</span></summary><p>{e(node["subtitle"])}</p><pre>{e(node["detail"])}</pre><dl class="mini-dl"><dt>Agent</dt><dd>{e(node.get("agent_id"))}</dd><dt>ProcessGuid</dt><dd>{e("Xem từng nguồn trong nhóm" if node.get("count", 1) > 1 else node.get("guid"))}</dd></dl>{_refs(node["refs"])}</details>')
    timeline_evidence = "".join(f'<details id="timeline-{item["id"]}" class="evidence-card"><summary>{e(item["label"])} · {e(item["caption"])}</summary><p class="muted">{e(time_label(item.get("start")))}{(" – " + e(time_label(item["end"]))) if item.get("end") != item.get("start") else ""}</p><pre>{e(item["detail"])}</pre>{_refs(item["refs"])}</details>' for item in time_nodes)
    processes = []
    for proc in assessment.get("processes", []):
        reference = proc.get("evidence_ref", {})
        processes.append(f'<tr class="process-row searchable"><td>{e(time_label(proc.get("time")))}</td><td><strong>{e(ntpath.basename(proc.get("image") or "?"))}</strong><small>{e(proc.get("user"))}</small></td><td>{e(ntpath.basename(proc.get("parent_image") or "?"))}</td><td><details><summary>Xem command và nguồn</summary><pre>{e(proc.get("command_line"))}</pre>{_refs([reference])}</details></td></tr>')
    search = state.get("wazuh_search") or triage.get("wazuh_search") or {}
    scope = search.get("time_range", {})
    gaps = assessment.get("telemetry_gaps", [])
    gap_html = "".join(f'<li>{e(readable_gap(gap, assessment))}</li>' for gap in gaps) or '<li>Chưa có thông tin đánh giá độ bao phủ. Không suy ra dữ liệu đã đầy đủ.</li>'
    query_history = state.get("queries_history") or triage.get("query_history") or []
    truncated = sum(bool(q.get("truncated")) for q in query_history)
    gap_count = len(assessment.get("clock_skew", []))
    case_entities = triage.get("inferred_entities", {})
    primary_name = ntpath.basename(state.get("final_report_path") or "IR_REPORT_" + re.sub(r"[^\w.-]", "_", ioc) + ".md")
    metrics = [(assessment.get("event_count", 0), "Sự kiện trong phạm vi", "Không đồng nghĩa sự kiện độc hại"),
               (len(assessment.get("processes", [])), "Quan sát tiến trình", "Chi tiết có thể mở rộng"),
               (len(assessment.get("connections", [])), "Quan sát kết nối", "Không tự xác nhận C2"),
               (len(time_nodes), "Mốc timeline đã gộp", "Gộp theo hành vi và ngày")]
    if assessment.get("from_summary"):
        metrics[0] = (assessment.get("event_count", 0), "Mục bằng chứng từ kết quả", "Không phải tổng log đầu vào")
    if benchmark is not None:
        metrics = [(len(benchmark), "Skill đã kiểm thử", "Các bộ dữ liệu độc lập"),
                   (sum(r.get("status") == "PASS" for r in benchmark.values()), "Skill đạt", "Theo tiêu chí benchmark"),
                   (sum(r.get("status") == "FAIL" for r in benchmark.values()), "Skill chưa đạt", "Mở từng nút để đối chiếu"),
                   (state.get("total_time_sec", "—"), "Tổng thời gian (giây)", "Thời gian kiểm thử được ghi nhận")]
    metrics_html = '<div class="summary-grid">' + "".join(f'<div class="stat"><div class="number">{e(number)}</div><div class="label">{e(label)}</div><small>{e(note)}</small></div>' for number, label, note in metrics) + '</div>'
    values = {
        "TITLE": e(f"SOC Case · {ioc}"), "IOC": e(ioc), "STATUS": e(status),
        "HEADING": e("Đánh giá kỹ năng SOC" if benchmark is not None else f"Điều tra IOC {ioc}"),
        "MODE": e({"wazuh_live": "Wazuh Live", "wazuh_offline": "Wazuh Offline", "botsv1_offline": "BOTSv1 Offline", "benchmark": "Skill Benchmark"}.get(mode, mode)),
        "CONTEXT_HIDDEN": "hidden" if benchmark is not None else "",
        "PATH_TITLE": "Luồng kiểm thử độc lập" if benchmark is not None else "Attack path trọng tâm",
        "PATH_NOTE": ("Mỗi nhánh là một skill trên bộ dữ liệu riêng; không biểu diễn một chuỗi tấn công." if benchmark is not None else
                      "Gộp các tiến trình cùng loại để dễ đọc. Một cạnh chỉ có nghĩa tồn tại liên kết GUID được đối chiếu; không áp dụng cho mọi bản ghi trong nhóm."),
        "TIMELINE_NOTE": ("Trình tự kiểm thử và thời lượng do benchmark ghi nhận; không phải Event Time của một sự cố." if benchmark is not None else
                          "Các mốc hành vi theo Event Time, gộp cùng ngày. Đường nét đứt chỉ hướng đọc thời gian, không chứng minh nhân quả; khoảng cách không theo tỉ lệ thời lượng."),
        "PATH_LEGEND": ("Các nhánh skill độc lập" if benchmark is not None else "Cạnh liền: có liên kết GUID · Cạnh đứt vàng: thời gian mâu thuẫn · Nút viền đứt: thiếu Process Create"),
        "METRICS": metrics_html,
        "PRIORITY": e(hypothesis.get("threat_level") or "Chưa xếp mức"),
        "PROVIDER": e(provider_label), "PROVIDER_RAW": e(provider),
        "SUMMARY": e(("Hành vi cần xem xét: " + ", ".join(dict.fromkeys(
                         KINDS.get(f.get("kind"), (f.get("kind") or "quan sát", "Khác"))[0].lower()
                         for f in suspect)) + ". " if suspect else "") +
                     f"Ghi nhận {len(suspect)} quan sát cần xác minh thuộc {len(stage_counts)} nhóm hành vi. "
                     "Mở từng bằng chứng để kiểm tra trước khi kết luận xâm nhập hoặc tác động." if findings else
                     "Chưa có đủ quan sát trong dữ liệu đã truy xuất để xác nhận hay phủ định xâm nhập."),
        "VICTIM": e(state.get("victim_ip") or case_entities.get("victim_ip") or "Chưa xác định"),
        "SOURCE_IPS": e(", ".join(case_entities.get("observed_host_source_ips", [])) or "Chưa xác định"),
        "USERS": e(", ".join(sorted(relevant_users)) or "Chưa xác định trong quan sát cần xác minh"),
        "ARTIFACTS": "".join(f'<div class="artifact-path">{e(path)}</div>' for path in sorted(artifact_paths)[:8]) or '<span class="muted">Chưa trích được đường dẫn tệp từ các quan sát.</span>',
        "PEERS": "".join(f'<div class="artifact-path">{e(peer)}:{e(port)} <span class="muted">· {count} quan sát kết nối</span></div>' for (peer, port), count in peer_connections.items()) or '<span class="muted">Chưa có đầu kết nối khớp trực tiếp IOC.</span>',
        "EVENT_COUNT": e(assessment.get("event_count", 0)), "PROCESS_COUNT": str(len(assessment.get("processes", []))),
        "CONNECTION_COUNT": str(len(assessment.get("connections", []))), "FINDING_COUNT": str(len(findings)),
        "STAGES": stages, "GRAPH": _graph_svg(graph), "GRAPH_COUNT": str(graph["selected_processes"]),
        "GRAPH_TOTAL": str(graph["total_processes"]), "GRAPH_EVIDENCE": "".join(node_evidence),
        "TIMELINE": "".join(timeline) or '<div class="empty">Chưa có finding để hiển thị.</div>',
        "TIMELINE_GRAPH": _timeline_svg(time_nodes), "TIMELINE_EVIDENCE": timeline_evidence,
        "TIMELINE_COUNT": str(len(time_nodes)),
        "STAGE_OPTIONS": "".join(f'<option value="{e(stage)}">{e(stage)}</option>' for stage in sorted(stage_counts)),
        "PROCESSES": "".join(processes), "GAPS": gap_html,
        "SKEW": str(gap_count), "TRUNCATED": str(truncated),
        "COVERAGE_NOTE": e(f"{gap_count} sự kiện lệch Event Time / Ingest Time hơn 5 phút. " if gap_count else "") +
                         e(f"{truncated} truy vấn chạm ngân sách. " if truncated else "") +
                         "Quan sát command hoặc kết nối không tự chứng minh tác động đã thành công.",
        "FROM": e(time_label(scope.get("gte"))), "TO": e(time_label(scope.get("lte"))),
        "GENERATED": e(datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")),
        "TECHNIQUES": "".join(f'<span class="tech">{e(t)}</span>' for t in techniques) or '<span class="muted">Chưa ánh xạ</span>',
        "MD_NAME": e(primary_name),
        "AI_REVIEW": e(llm_review or "Chưa có diễn giải tổng hợp từ LLM trong ca này. Các quan sát phía trên lấy từ phân tích bằng chứng Python."),
    }
    if benchmark is not None:
        values.update({"PROVIDER": "Benchmark bằng Python", "PROVIDER_RAW": "Python · không gọi LLM",
                       "PRIORITY": "Kiểm thử", "SUMMARY": "Kết quả các skill trên dữ liệu độc lập. Xem graph để biết skill đạt, chưa đạt và số liệu chính.",
                       "COVERAGE_NOTE": "Benchmark đánh giá công cụ; không dùng kết quả từ các bộ dữ liệu khác nhau để suy ra một cuộc tấn công chung."})
    elif state.get("status") in ("closed_false_positive", "closed_noise"):
        values["SUMMARY"] = e("Kết quả luồng điều tra: " + status + ". " + str(state.get("re_triage_reasoning") or "Đối chiếu báo cáo gốc để xem cơ sở kết luận.")[:240])
    template = Path(__file__).with_name("report_template.html").read_text(encoding="utf-8")
    content = re.sub(r"@@([A-Z_]+)@@", lambda match: values[match.group(1)], template)
    directory = Path(output_dir or state.get("output_dir") or "reports")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (re.sub(r"[^\w.-]", "_", Path(primary_name).stem) + ".html")
    path.write_text(content, encoding="utf-8")
    return str(path)


def render_case_folder(case_dir):
    """Render saved evidence without rerunning Wazuh, an attack, or the LLM."""
    directory = Path(case_dir)

    def read(name):
        path = directory / name
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    context = read("html_report_context.json")
    assessment = context.get("evidence_assessment") if context else read("evidence_assessment.json")
    if assessment is None or (not context and not (directory / "evidence_assessment.json").exists()):
        raise ValueError("Case folder needs evidence_assessment.json or html_report_context.json")
    triage, trace = read("triage_context.json"), read("llm_triage_trace.json")
    ioc = context.get("ioc") or triage.get("ioc_investigated") or trace.get("target_ioc")
    md_name = ntpath.basename(context.get("final_report_path") or "IR_REPORT_" + re.sub(r"[^\w.-]", "_", str(ioc or "unknown")) + ".md")
    md_path = directory / md_name
    review = None
    if md_path.exists():
        marker = "## Diễn giải bổ sung từ LLM cần analyst thẩm định"
        text = md_path.read_text(encoding="utf-8")
        if marker in text:
            review = text.split(marker, 1)[1].strip()
    return render_html_report({"ioc": ioc,
                               "victim_ip": triage.get("inferred_entities", {}).get("victim_ip"),
                               "triage_context": triage, "evidence_assessment": assessment,
                               "initial_hypothesis": trace.get("initial_hypothesis") or {}, **context}, directory, llm_review=review)
