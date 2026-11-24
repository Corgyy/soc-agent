"""Case Store read model over reports/ artifacts (no database)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPORTS = Path(__file__).resolve().parent.parent / "reports"
ANALYST_STATUSES = ("new", "investigating", "needs_review", "closed")
DISCOVERY_ARTIFACTS = ("triage_context.json", "evidence_assessment.json",
                       "html_report_context.json")
MAX_JSON_BYTES = 30_000_000
MAX_REPORT_BYTES = 2_000_000


class CaseNotFound(LookupError):
    """Case id does not resolve to a report directory."""


def _read_json(path: Path) -> Tuple[Optional[Any], Optional[str]]:
    try:
        if not path.is_file() or path.stat().st_size > MAX_JSON_BYTES:
            return None, None
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, ValueError, UnicodeError) as exc:
        return None, f"{path.name}: {type(exc).__name__}"


def _has_artifact(directory: Path) -> bool:
    if any((directory / name).is_file() for name in DISCOVERY_ARTIFACTS):
        return True
    return any(directory.glob("IR_REPORT_*.md"))


def case_id_for(path: Path, root: Path = REPORTS) -> str:
    relative = Path(path).resolve().relative_to(Path(root).resolve())
    return base64.urlsafe_b64encode(str(relative).encode()).decode().rstrip("=")


def case_path(case_id: str, root: Path = REPORTS) -> Path:
    identifier = str(case_id or "")
    if not identifier or "/" in identifier or "\\" in identifier or ".." in identifier:
        raise CaseNotFound(identifier)
    try:
        decoded = base64.urlsafe_b64decode(identifier + "=" * (-len(identifier) % 4)).decode()
    except (ValueError, UnicodeError):
        raise CaseNotFound(identifier) from None
    root = Path(root).resolve()
    path = (root / decoded).resolve()
    if not path.is_relative_to(root) or not path.is_dir():
        raise CaseNotFound(identifier)
    return path


def fingerprint(directory: Path) -> str:
    digest = hashlib.sha256()
    for name in ("evidence_assessment.json", "triage_context.json"):
        path = Path(directory) / name
        try:
            digest.update(path.read_bytes() if path.is_file() else b"")
        except OSError:
            digest.update(b"")
    return digest.hexdigest()


def _findings(directory: Path, triage: Dict[str, Any]) -> List[Dict[str, Any]]:
    standalone, _ = _read_json(directory / "evidence_assessment.json")
    if isinstance(standalone, dict) and isinstance(standalone.get("findings"), list):
        return standalone["findings"]
    embedded = triage.get("evidence_assessment")
    if isinstance(embedded, dict) and isinstance(embedded.get("findings"), list):
        return embedded["findings"]
    return []


def _queries(directory: Path, triage: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = triage.get("query_history")
    if not isinstance(raw, list) or not raw:
        trace, _ = _read_json(directory / "query_trace.json")
        raw = trace.get("queries") if isinstance(trace, dict) else []
    rows, seen = [], set()
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        key = (item.get("index_pattern"), json.dumps(item.get("query"), sort_keys=True, default=str))
        if key in seen:
            continue
        seen.add(key)
        row = {name: item.get(name) for name in
               ("index_pattern", "query", "pages", "returned_count", "truncated",
                "status", "total_candidates")}
        rows.append(row)
    return rows


def _range_in(node: Any) -> Optional[Tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "range" and isinstance(value, dict):
                for field, bounds in value.items():
                    if field in ("timestamp", "@timestamp") and isinstance(bounds, dict):
                        start = bounds.get("gte") or bounds.get("gt")
                        end = bounds.get("lte") or bounds.get("lt")
                        if start and end:
                            return str(start), str(end)
            found = _range_in(value)
            if found:
                return found
    elif isinstance(node, list):
        for value in node:
            found = _range_in(value)
            if found:
                return found
    return None


def _window(queries: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    for query in queries:
        found = _range_in(query.get("query"))
        if found:
            return {"start": found[0], "end": found[1]}
    stamps = sorted(str(item["timestamp"]) for item in findings if item.get("timestamp"))
    if stamps:
        return {"start": stamps[0], "end": stamps[-1]}
    return None


def _report(directory: Path, html: Dict[str, Any]) -> Dict[str, Optional[str]]:
    candidate = None
    configured = html.get("final_report_path")
    if configured:
        # Report paths may be relative, container-absolute or Windows-absolute.
        # Confine reads to the case folder by using only the basename.
        name = Path(str(configured).replace("\\", "/")).name
        candidate = directory / name
    if candidate is None or not candidate.is_file() or candidate.suffix != ".md":
        reports = sorted(directory.glob("IR_REPORT_*.md"))
        candidate = reports[0] if reports else None
    if candidate is None or not candidate.is_file():
        return {"name": None, "markdown": None}
    markdown = None
    try:
        if candidate.stat().st_size <= MAX_REPORT_BYTES:
            markdown = candidate.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        markdown = None
    return {"name": candidate.name, "markdown": markdown}


def _analyst(directory: Path) -> Tuple[Dict[str, Any], Optional[str]]:
    payload, error = _read_json(directory / "case.json")
    if not isinstance(payload, dict):
        return {"status": "new", "notes": []}, error
    analyst = payload.get("analyst") if isinstance(payload.get("analyst"), dict) else {}
    status = analyst.get("status") if analyst.get("status") in ANALYST_STATUSES else "new"
    notes = analyst.get("notes") if isinstance(analyst.get("notes"), list) else []
    return {"status": status, "notes": notes}, error


def _summary(directory: Path, root: Path = REPORTS) -> Dict[str, Any]:
    triage, _ = _read_json(directory / "triage_context.json")
    triage = triage if isinstance(triage, dict) else {}
    html, _ = _read_json(directory / "html_report_context.json")
    html = html if isinstance(html, dict) else {}

    findings = _findings(directory, triage)
    queries = _queries(directory, triage)
    analyst, case_error = _analyst(directory)
    entities = triage.get("inferred_entities") if isinstance(triage.get("inferred_entities"), dict) else {}
    triage_ioc = triage.get("ioc_investigated")

    report_mode = html.get("mode")
    if report_mode and (not html.get("ioc") or html.get("ioc") == triage_ioc):
        mode = report_mode
    elif report_mode or html.get("ioc"):
        mode = "mixed"
    else:
        mode = "unknown"

    files = [item for item in directory.iterdir() if item.is_file()]
    updated = max((item.stat().st_mtime for item in files), default=directory.stat().st_mtime)
    stored, stored_error = _read_json(directory / "case.json")
    stored_fp = stored.get("fingerprint") if isinstance(stored, dict) else None
    if not stored_fp:
        integrity = "unknown"
    elif stored_fp == fingerprint(directory):
        integrity = "ok"
    else:
        integrity = "changed"
    if case_error is None:
        case_error = stored_error

    return {
        "id": case_id_for(directory, root=root),
        "title": directory.name,
        "mode": mode,
        "reportMode": report_mode,
        "ioc": triage_ioc or html.get("ioc"),
        "victimIp": entities.get("victim_ip") or html.get("victim_ip"),
        "attackerIp": entities.get("attacker_ip") or html.get("attacker_ip"),
        "analystStatus": analyst["status"],
        "runStatus": html.get("status"),
        "updatedAt": datetime.fromtimestamp(updated, timezone.utc).isoformat(),
        "window": _window(queries, findings),
        "findingCount": len(findings),
        "queryCount": len(queries),
        "hasReport": bool(_report(directory, html)["name"]),
        "hasEvidence": (directory / "evidence_assessment.json").is_file()
                       or (directory / "live_case_evidence.json").is_file(),
        "hasHtml": bool(html),
        "integrity": integrity,
        "case_json_error": case_error,
    }


def list_cases(search: str = "", analyst_status: str = "",
               root: Path = REPORTS) -> List[Dict[str, Any]]:
    root = Path(root)
    if not root.is_dir():
        return []
    items = [_summary(directory, root) for directory in root.iterdir()
             if directory.is_dir() and _has_artifact(directory)]
    text = str(search or "").lower()
    if text:
        items = [item for item in items if text in " ".join(str(item.get(key) or "") for key in
                 ("id", "title", "ioc", "victimIp", "attackerIp", "mode", "runStatus")).lower()]
    if analyst_status:
        items = [item for item in items if item["analystStatus"] == analyst_status]
    return sorted(items, key=lambda item: item["updatedAt"], reverse=True)


def get_case(case_id: str, root: Path = REPORTS) -> Dict[str, Any]:
    directory = case_path(case_id, root=root)
    summary = _summary(directory, root)
    triage, _ = _read_json(directory / "triage_context.json")
    triage = triage if isinstance(triage, dict) else {}
    html, _ = _read_json(directory / "html_report_context.json")
    html = html if isinstance(html, dict) else {}
    analyst, case_error = _analyst(directory)
    queries = _queries(directory, triage)
    report = _report(directory, html)
    detail = dict(summary)
    detail["analyst"] = analyst
    detail["queries"] = queries
    detail["report"] = report
    detail["coverage"] = {
        "hasTriage": (directory / "triage_context.json").is_file(),
        "hasAssessment": (directory / "evidence_assessment.json").is_file(),
        "hasEvidence": (directory / "live_case_evidence.json").is_file(),
        "hasReport": bool(report["name"]),
        "hasHtml": bool(html),
        "rawEvents": (directory / "live_case_evidence.json").is_file(),
        "queries": len(queries),
    }
    detail["case_json_error"] = case_error
    return detail


def _write_json_atomic(path: Path, payload: Dict[str, Any]) -> None:
    handle, temp_name = tempfile.mkstemp(prefix=".case.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def update_case(case_id: str, analyst_status: Optional[str] = None,
                note: Optional[str] = None, root: Path = REPORTS) -> Dict[str, Any]:
    directory = case_path(case_id, root=root)
    analyst, _ = _analyst(directory)
    status = analyst["status"] if analyst_status is None else str(analyst_status)
    if status not in ANALYST_STATUSES:
        raise ValueError(f"invalid analyst status: {status}")
    notes = list(analyst["notes"])
    if note is not None:
        text = str(note).strip()
        if not text or len(text) > 4000:
            raise ValueError("note must be 1..4000 characters")
        notes.append({"at": datetime.now(timezone.utc).isoformat(),
                      "author": "analyst", "text": text})
    payload = {
        "schema_version": 1,
        "case_id": case_id,
        "title": directory.name,
        "analyst": {"status": status, "notes": notes},
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "fingerprint": fingerprint(directory),
    }
    _write_json_atomic(directory / "case.json", payload)
    return get_case(case_id, root=root)
