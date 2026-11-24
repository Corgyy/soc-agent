"""Read-only Q&A over one case's saved artifacts (no SIEM access)."""
from __future__ import annotations

import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from orchestrator.case_store import _findings, _queries, _read_json
from orchestrator.wazuh_query_generator import build_wazuh_query

INDEX_PATTERN = "wazuh-alerts-*,wazuh-archives-*"
ENTITY_ORDER = ("auth", "network", "process", "file")

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
QUOTED_RE = re.compile(r'"([^"]{3,120})"|\'([^\']{3,120})\'')
KEYWORDS = {
    "auth": ("ssh", "login", "log in", "đăng nhập", "password", "mật khẩu", "brute", "auth"),
    "network": ("network", "connection", "port", "tcp", "c2", "kết nối", "cổng"),
    "process": ("process", "command", "powershell", "cmd", "whoami", "tiến trình", "lệnh"),
    "file": ("file", "tệp", "read", "đọc"),
    "query": ("query", "truy vấn", "search", "tìm"),
}
KIND_GROUPS = {
    "auth": {"auth", "auth_chain"},
    "network": {"connection", "scan"},
    "process": {"process", "finding"},
    "file": {"finding"},
    "query": {"query"},
}
CAPS = {"finding": 40, "process": 20, "connection": 20, "auth": 10,
        "auth_chain": 10, "scan": 10, "query": 20}


def _trim(value: Any, limit: int = 400) -> Any:
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, dict):
        return {key: _trim(item, limit) for key, item in value.items()}
    if isinstance(value, list):
        return [_trim(item, limit) for item in value[:20]]
    return value


def _ref(value: Any) -> Optional[str]:
    if not isinstance(value, dict):
        return None
    index, identifier = value.get("index"), value.get("id")
    if identifier and index:
        return f"{index}/{identifier}"
    return str(identifier) if identifier else None


def _refs(values: Iterable[Any]) -> List[str]:
    refs = []
    for value in values or []:
        ref = _ref(value)
        if ref:
            refs.append(ref)
    return refs


def build_bundle(directory: Path) -> Dict[str, Any]:
    directory = Path(directory)
    triage, _ = _read_json(directory / "triage_context.json")
    triage = triage if isinstance(triage, dict) else {}
    assessment, _ = _read_json(directory / "evidence_assessment.json")
    if not isinstance(assessment, dict):
        embedded = triage.get("evidence_assessment")
        assessment = embedded if isinstance(embedded, dict) else {}
    return {
        "findings": assessment.get("findings") or _findings(directory, triage),
        "processes": assessment.get("processes") or [],
        "connections": assessment.get("connections") or [],
        "authentication": assessment.get("authentication") or [],
        "auth_chains": assessment.get("auth_chains") or [],
        "scan_patterns": assessment.get("scan_patterns") or [],
        "queries": _queries(directory, triage),
        "coverage": {
            "hasTriage": (directory / "triage_context.json").is_file(),
            "hasAssessment": (directory / "evidence_assessment.json").is_file(),
            "hasQueries": bool(_queries(directory, triage)),
            "gaps": assessment.get("telemetry_gaps") or [],
        },
    }


def _rows(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for item in bundle["findings"]:
        refs = _refs(item.get("evidence_refs") or [])
        if not refs:
            continue
        rows.append({"kind": "finding", "data": item, "refs": refs,
                     "label": str(item.get("detail") or item.get("kind") or "")[:300],
                     "timestamp": item.get("timestamp")})
    for item in bundle["processes"]:
        refs = _refs([item.get("evidence_ref")])
        if not refs:
            continue
        label = f"{item.get('image') or ''}: {item.get('command_line') or ''}".strip(": ")
        rows.append({"kind": "process", "data": item, "refs": refs,
                     "label": label[:300], "timestamp": item.get("time") or item.get("timestamp")})
    for item in bundle["connections"]:
        refs = _refs([item.get("evidence_ref")])
        if not refs:
            continue
        label = f"{item.get('src_ip')} -> {item.get('destination_ip')}:{item.get('destination_port')}"
        rows.append({"kind": "connection", "data": item, "refs": refs,
                     "label": label, "timestamp": item.get("time") or item.get("timestamp")})
    for item in bundle["authentication"]:
        refs = _refs([item.get("evidence_ref")])
        if not refs:
            continue
        label = f"{item.get('user')} {item.get('outcome')} from {item.get('src_ip')}"
        rows.append({"kind": "auth", "data": item, "refs": refs,
                     "label": label, "timestamp": item.get("time") or item.get("timestamp")})
    for item in bundle["auth_chains"]:
        refs = _refs(item.get("evidence_refs") or [])
        if not refs:
            continue
        label = (f"{item.get('failed_count')} failures then success for "
                 f"{item.get('user')} from {item.get('src_ip')} on {item.get('host')}")
        rows.append({"kind": "auth_chain", "data": item, "refs": refs,
                     "label": label, "timestamp": item.get("success_time")})
    for item in bundle["scan_patterns"]:
        refs = _refs(item.get("evidence_refs") or [])
        if not refs:
            continue
        label = f"{item.get('src_ip')} -> {item.get('dest_ip')}: ports {item.get('ports')}"
        rows.append({"kind": "scan", "data": item, "refs": refs,
                     "label": label, "timestamp": item.get("timestamp")})
    for ordinal, item in enumerate(bundle["queries"]):
        rows.append({"kind": "query", "data": item, "refs": [f"query:{ordinal}"],
                     "label": f"{item.get('index_pattern')} returned {item.get('returned_count')}",
                     "timestamp": None})
    for row in rows:
        row["data"] = _trim(row["data"])
    return rows


def _hints(question: str) -> Dict[str, Any]:
    lowered = question.lower()
    ips = set(IP_RE.findall(question))
    quoted = {group for match in QUOTED_RE.findall(question) for group in match if group}
    wanted = {group for group, words in KEYWORDS.items() if any(word in lowered for word in words)}
    kinds = set().union(*(KIND_GROUPS[group] for group in wanted)) if wanted else set()
    return {"ips": ips, "quoted": quoted, "wanted": wanted, "kinds": kinds}


def retrieve(bundle: Dict[str, Any], question: str) -> Dict[str, Any]:
    hints = _hints(question)
    scored = []
    for row in _rows(bundle):
        text = json.dumps(row["data"], ensure_ascii=False, default=str).lower()
        score = 0
        for ip in hints["ips"]:
            if ip.lower() in text or ip in row["label"]:
                score += 4
        for quoted in hints["quoted"]:
            if quoted.lower() in text:
                score += 3
        if row["kind"] in hints["kinds"]:
            score += 2
        has_hints = bool(hints["ips"] or hints["quoted"] or hints["wanted"])
        if score:
            if row["data"].get("status") in ("suspicious", "critical"):
                score += 1
        elif not has_hints:
            score = 1
        if score:
            scored.append((score, row))
    scored.sort(key=lambda pair: (-pair[0], pair[1]["timestamp"] or ""))
    per_kind: Dict[str, int] = {}
    rows = []
    for _, row in scored:
        cap = CAPS.get(row["kind"], 10)
        if per_kind.get(row["kind"], 0) >= cap:
            continue
        per_kind[row["kind"]] = per_kind.get(row["kind"], 0) + 1
        rows.append(row)
    refs = sorted({ref for row in rows for ref in row["refs"]})
    return {"rows": rows, "refs": refs, "hints": hints, "coverage": bundle["coverage"]}


def _missing(coverage: Dict[str, Any]) -> List[str]:
    missing = []
    if not coverage.get("hasAssessment"):
        missing.append("Case không có evidence assessment đầy đủ.")
    if not coverage.get("hasQueries"):
        missing.append("Case không ghi lại query history.")
    return missing


def _citation(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"ref": row["refs"][0], "kind": row["kind"], "label": row["label"],
            "timestamp": row["timestamp"]}


def _search_answer(result: Dict[str, Any], mode: str = "search") -> Dict[str, Any]:
    rows = result["rows"]
    if not rows:
        return {"mode": mode, "answerable": False,
                "answer": "Case không có dữ liệu liên quan đến câu hỏi này.",
                "citations": [], "missing": _missing(result["coverage"]) or
                ["Không tìm thấy bằng chứng liên quan trong case."],
                "suggestedQuery": None}
    lines = [f"- [{row['refs'][0]}] {row['label']} ({row['timestamp'] or 'no timestamp'})"
             for row in rows[:10]]
    citations, seen = [], set()
    for row in rows:
        citation = _citation(row)
        if citation["ref"] not in seen:
            seen.add(citation["ref"])
            citations.append(citation)
        if len(citations) >= 20:
            break
    return {"mode": mode, "answerable": True,
            "answer": "Bằng chứng liên quan trong case:\n" + "\n".join(lines),
            "citations": citations, "missing": _missing(result["coverage"]),
            "suggestedQuery": None}


def _default_llm(prompt: str) -> Optional[str]:
    try:
        from orchestrator.llm import get_deepseek_llm
        llm = get_deepseek_llm(temperature=0)
        if llm is None:
            return None
        response = llm.invoke(prompt)
        content = getattr(response, "content", response)
        return content if isinstance(content, str) else None
    except Exception:
        return None


def _prompt(question: str, rows: List[Dict[str, Any]]) -> str:
    payload = [{"ref": row["refs"][0], "kind": row["kind"], "label": row["label"],
                "timestamp": row["timestamp"], "data": row["data"]}
               for row in rows[:60]]
    return (
        "You answer questions about one SOC incident case using ONLY the rows below.\n"
        "Never use outside knowledge. If the rows do not answer, set answerable=false.\n"
        "Cite refs exactly as given. Answer in the language of the question.\n"
        "Return JSON only: {\"answerable\": bool, \"answer\": string, "
        "\"citations\": [ref], \"missing\": [string]}.\n"
        f"QUESTION: {question}\nROWS: {json.dumps(payload, ensure_ascii=False, default=str)}"
    )


def _parse(raw: str) -> Optional[Dict[str, Any]]:
    text = str(raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[A-Za-z]*\s*", "", text)
        text = re.sub(r"```$", "", text).strip()
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _validate_citations(values: Any, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_ref = {}
    for row in rows:
        for ref in row["refs"]:
            by_ref.setdefault(ref, row)
    citations, seen = [], set()
    for value in values or []:
        ref = value.get("ref") if isinstance(value, dict) else value
        ref = str(ref or "")
        row = by_ref.get(ref)
        if row is None or ref in seen:
            continue
        seen.add(ref)
        citations.append(_citation(row))
    return citations


def _infer_entity(question: str) -> Optional[str]:
    lowered = str(question or "").lower()
    for entity in ENTITY_ORDER:
        if any(word in lowered for word in KEYWORDS[entity]):
            return entity
    return None


def _parse_iso(value: Any) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else None
    except (ValueError, TypeError):
        return None


def query_plan(directory: Path, entity_type: Optional[str] = None,
               params: Optional[Dict[str, Any]] = None,
               time_range: Optional[Dict[str, str]] = None,
               question: str = "") -> Dict[str, Any]:
    warnings = []
    entity = entity_type or _infer_entity(question)
    if entity not in ENTITY_ORDER:
        warnings.append("Không xác định được entity_type (process/network/auth/file).")
        entity = None
    values = dict(params or {})
    if not values:
        ips = sorted(IP_RE.findall(question))
        if len(ips) == 1 and entity in ("auth", "network", "process"):
            values = {"src_ip": ips[0]}
        else:
            warnings.append("Thiếu query params (ví dụ src_ip/image).")
    start = _parse_iso((time_range or {}).get("start"))
    end = _parse_iso((time_range or {}).get("end"))
    if start is None or end is None:
        warnings.append("Thiếu time_range hợp lệ (start/end ISO-8601).")
    elif end <= start:
        warnings.append("time_range end phải sau start.")
    if warnings:
        return {"entity_type": entity, "dsl": None, "index_pattern": None,
                "reason": "Chưa đủ slot an toàn để sinh query.", "warnings": warnings}
    minutes = max(1, math.ceil((end - start).total_seconds() / 60))
    dsl = build_wazuh_query(entity, values, time_anchor=start.isoformat(),
                            window_minutes_before=0, window_minutes_after=minutes)
    return {"entity_type": entity, "dsl": dsl, "index_pattern": INDEX_PATTERN,
            "reason": f"Truy vấn {entity} trong {start.isoformat()} → {end.isoformat()}.",
            "warnings": []}


def answer_question(directory: Path, question: str,
                    llm_call: Optional[Callable[[str], Optional[str]]] = None) -> Dict[str, Any]:
    text = str(question or "").strip()
    if not text or len(text) > 2000:
        raise ValueError("question must be 1..2000 characters")
    result = retrieve(build_bundle(directory), text)
    caller = llm_call if llm_call is not None else _default_llm
    if not result["rows"]:
        return _search_answer(result, mode="search")
    if caller is None:
        return _search_answer(result, mode="search")
    try:
        raw = caller(_prompt(text, result["rows"]))
    except Exception:
        raw = None
    payload = _parse(raw) if raw else None
    if payload is None:
        return _search_answer(result, mode="search")
    citations = _validate_citations(payload.get("citations"), result["rows"])
    missing = [str(item) for item in (payload.get("missing") or []) if str(item).strip()]
    answerable = bool(payload.get("answerable")) and bool(citations)
    if not answerable and not missing:
        missing = _missing(result["coverage"]) or ["Không đủ bằng chứng được trích dẫn trong case."]
    answer = str(payload.get("answer") or "").strip()
    if not answer:
        answer = "Case không có đủ bằng chứng được trích dẫn để trả lời."
    return {"mode": "llm", "answerable": answerable, "answer": answer,
            "citations": citations, "missing": missing, "suggestedQuery": None}
