"""Case Store read model over reports/ artifacts (no database)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from itertools import islice
import tempfile
from functools import wraps
from threading import RLock
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPORTS = Path(__file__).resolve().parent.parent / "reports"
ANALYST_STATUSES = ("new", "investigating", "needs_review", "closed")
DISCOVERY_ARTIFACTS = ("triage_context.json", "evidence_assessment.json",
                       "html_report_context.json", "investigation.json", "invalid_input_summary.md")
MAX_REPORT_BYTES = 2_000_000
_STORE_LOCK = RLock()
_FILE_LOCKS = {}
_SUMMARY_CACHE = {}
_OVERVIEW_ASSESSMENT_CACHE = {}


def _serialized_file_access(fn=None, *, path_for=None):
    """Protect same-file read/replace without blocking unrelated Case artifacts."""
    if fn is None:
        return lambda actual: _serialized_file_access(actual, path_for=path_for)
    @wraps(fn)
    def locked(*args, **kwargs):
        path = path_for(*args, **kwargs) if path_for else (args[0] if args else kwargs["path"])
        key = str(Path(path).resolve())
        with _STORE_LOCK:
            lock = _FILE_LOCKS.setdefault(key, RLock())
        with lock:
            return fn(*args, **kwargs)
    return locked


class CaseNotFound(LookupError):
    """Case id does not resolve to a report directory."""


@_serialized_file_access
def _read_json(path: Path) -> Tuple[Optional[Any], Optional[str]]:
    try:
        if not path.is_file():
            return None, None
        return json.loads(path.read_text(encoding="utf-8-sig")), None
    except (OSError, ValueError, UnicodeError) as exc:
        return None, f"{path.name}: {type(exc).__name__}"


def _artifact_name(name):
    return (name in DISCOVERY_ARTIFACTS
            or name.startswith("query_execution_") and name.endswith(".json")
            or name.startswith("IR_REPORT_") and name.endswith(".md"))


def _has_artifact(directory: Path) -> bool:
    try:
        with os.scandir(directory) as entries:
            return any(_artifact_name(entry.name) and entry.is_file() for entry in entries)
    except (FileNotFoundError, NotADirectoryError):
        return False


def case_directories(directory: Path) -> List[Path]:
    """A canonical Case plus explicit continuation turn folders, legacy-safe."""
    turns = Path(directory) / "turns"
    children = [p for p in turns.iterdir() if p.is_dir() and _has_artifact(p)] if turns.is_dir() else []
    def turn_order(path):
        lifecycle, _ = _read_json(path / "investigation.json")
        try:
            created = datetime.fromisoformat(str((lifecycle or {}).get("created_at")).replace("Z", "+00:00"))
            return (created.replace(tzinfo=created.tzinfo or timezone.utc).timestamp(), path.name)
        except (ValueError, TypeError):
            return (path.stat().st_mtime, path.name)
    return [Path(directory)] + sorted(children, key=turn_order)


def case_id_for(path: Path, root: Path = REPORTS) -> str:
    relative = Path(path).resolve().relative_to(Path(root).resolve())
    return base64.urlsafe_b64encode(str(relative).encode()).decode().rstrip("=")


def recorded_run_directory(thread_id: str, run_id: str, root: Path = REPORTS) -> Optional[Path]:
    """Resolve only an exact persisted runtime identity, without loading evidence."""
    if not thread_id or not run_id:
        return None
    matches = []
    for directory, _, files in os.walk(root):
        if "investigation.json" not in files:
            continue
        path = Path(directory)
        identity, _ = _read_json(path / "investigation.json")
        if isinstance(identity, dict) and identity.get("thread_id") == thread_id and identity.get("run_id") == run_id:
            matches.append(path)
    # Ambiguous recorded identities must never silently select another snapshot.
    return matches[0] if len(matches) == 1 else None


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


def _execution_fields(path: Path, array_fields):
    """Stream selected top-level arrays; JSON layout/order/BOM are immaterial."""
    decoder = json.JSONDecoder()
    with path.open(encoding="utf-8-sig") as stream:
        buffer = ""
        def more():
            nonlocal buffer
            chunk = stream.read(65536)
            if not chunk:
                raise ValueError("Incomplete saved query execution")
            buffer += chunk
        def token():
            nonlocal buffer
            while not buffer.strip():
                more()
            buffer = buffer.lstrip()
            return buffer[0]
        def take(expected):
            nonlocal buffer
            if token() != expected:
                raise ValueError("Invalid saved query execution")
            buffer = buffer[1:]
        def value():
            nonlocal buffer
            token()
            while True:
                try:
                    result, end = decoder.raw_decode(buffer)
                    # A number can span a chunk; wait for its delimiter.
                    if end == len(buffer) and isinstance(result, (int, float)):
                        chunk = stream.read(65536)
                        if chunk:
                            buffer += chunk
                            continue
                    buffer = buffer[end:]
                    return result
                except json.JSONDecodeError:
                    more()
        take("{")
        if token() == "}":
            return
        while True:
            key = value()
            if not isinstance(key, str):
                raise ValueError("Invalid saved query key")
            take(":")
            if key in array_fields and token() == "[":
                take("[")
                if token() == "]":
                    yield key, [], False
                else:
                    while True:
                        yield key, value(), True
                        if token() == "]":
                            break
                        take(",")
                take("]")
            else:
                yield key, value(), False
            if token() == "}":
                return
            take(",")


def execution_metadata(path: Path, include_aggregations=False, include_refs=False):
    """Read all metadata regardless of position, without retaining result arrays."""
    arrays = {"requests", "results", "evidence_refs"} | (set() if include_aggregations else {"aggregations"})
    try:
        from orchestrator.evidence import source_provenance
        metadata, sources, refs, search_windows = {}, {}, [], []
        for key, value, item in _execution_fields(path, arrays):
            if key == "requests" and item and isinstance(value, dict) and str(value.get("path", "")).endswith("/_search"):
                ranges = []
                def time_ranges(node):
                    if isinstance(node, list):
                        for child in node: time_ranges(child)
                    elif isinstance(node, dict):
                        for field, bounds in (node.get("range") or {}).items():
                            if field in ("timestamp", "soc_time") and isinstance(bounds, dict):
                                ranges.append({"field": field, **bounds})
                        for name, child in node.items():
                            if name not in ("must_not", "should"): time_ranges(child)
                time_ranges((value.get("body") or {}).get("query"))
                if ranges: search_windows.append({"path": value["path"], "time_ranges": ranges})
            if include_refs and key == "evidence_refs" and item:
                refs.append(value)
            if key == "results" and item and isinstance(value, dict):
                record = value.get("_source", value)
                descriptor = source_provenance(record) if isinstance(record, dict) else {}
                identity = json.dumps(descriptor, sort_keys=True, ensure_ascii=False)
                if identity not in sources:
                    sources[identity] = {"source": descriptor, "saved_result_documents": 0}
                sources[identity]["saved_result_documents"] += 1
            if key not in arrays:
                metadata[key] = value
        metadata["result_sources"] = list(sources.values())
        if search_windows: metadata["search_windows"] = search_windows
        if include_refs:
            metadata["evidence_refs"] = refs
        return metadata
    except (OSError, ValueError, UnicodeError):
        return None


def iter_execution_results(path: Path, field="results"):
    """Read old/new execution arrays incrementally, independent of formatting."""
    for key, value, item in _execution_fields(path, {field, "requests", "results", "evidence_refs", "aggregations"}):
        if key == field:
            if item:
                yield value
            elif value not in (None, []):
                raise ValueError("Saved query result must be an array")


def execution_record(path: Path):
    """Full saved execution for existing Python/QA consumers, without size loss."""
    result = {}
    try:
        for key, value, item in _execution_fields(path, {"requests", "results", "evidence_refs", "aggregations"}):
            if item:
                result.setdefault(key, []).append(value)
            else:
                result[key] = value
        return result
    except (OSError, ValueError, UnicodeError):
        return None


def query_results(case_id: str, query_id: str, offset=0, limit=50, root=REPORTS):
    directory = case_path(case_id, root=root)
    offset, limit = max(0, int(offset)), max(1, int(limit))
    for turn in case_directories(directory):
        paths = sorted(turn.glob("query_execution_*.json"), key=lambda path: path.name != f"query_execution_{query_id}.json")
        for path in paths:
            metadata = execution_metadata(path)
            if not metadata or metadata.get("query_id") != query_id:
                continue
            page = list(islice(iter_execution_results(path), offset, offset + limit + 1))
            body = metadata.get("query") or {}
            aggregate = (execution_metadata(path, include_aggregations=True) or {}).get("aggregations") if "aggs" in body or "aggregations" in body else None
            return {"aggregations": aggregate, "total_candidates": metadata.get("total_candidates"), "query_id": query_id, "case_id": case_id, "turn_directory": str(turn.relative_to(directory)),
                    "events": page[:limit], "offset": offset, "total": metadata.get("agent_result_count"),
                    "nextOffset": offset + limit if len(page) > limit else None, "status": metadata.get("status"),
                    "partial": metadata.get("partial", False)}
    raise CaseNotFound("Saved query execution not found")


def _queries(directory: Path, triage: Dict[str, Any], metadata_only: bool = False, include_refs: bool = False) -> List[Dict[str, Any]]:
    executions = []
    for path in sorted(directory.glob("query_execution_*.json")):
        item = execution_metadata(path, include_refs=include_refs) if metadata_only else execution_record(path)
        if isinstance(item, dict) and item.get("query_id"):
            executions.append(item)
    raw = triage.get("query_history")
    if not isinstance(raw, list) or not raw:
        trace, _ = _read_json(directory / "query_trace.json")
        raw = trace.get("queries") if isinstance(trace, dict) else []
    rows, seen = [], set()
    for item in executions + (raw or []):
        if not isinstance(item, dict):
            continue
        key = item.get("query_id")
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        rows.append(dict(item))
    return sorted(rows, key=lambda row: str(row.get("executed_at") or ""))


def _range_in(node: Any) -> Optional[Tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "range" and isinstance(value, dict):
                for field, bounds in value.items():
                    if isinstance(bounds, dict):
                        start = bounds.get("gte") or bounds.get("gt")
                        end = bounds.get("lte") or bounds.get("lt")
                        if start and end:
                            try:
                                datetime.fromisoformat(str(start).replace("Z", "+00:00"))
                                datetime.fromisoformat(str(end).replace("Z", "+00:00"))
                            except ValueError:
                                continue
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


@_serialized_file_access
def _summary(directory: Path, root: Path = REPORTS) -> Dict[str, Any]:
    """Reuse small derived metadata while every saved artifact is unchanged."""
    from copy import deepcopy
    directories = case_directories(directory)
    signatures = []
    for turn in directories:
        with os.scandir(turn) as entries:
            signatures.append((str(turn), tuple(sorted(
                (entry.name, stat.st_mtime_ns, stat.st_size)
                for entry in entries if not entry.name.endswith(".tmp") and entry.is_file()
                for stat in [entry.stat()]))))
    signature = tuple(signatures)
    key = (str(Path(root).resolve()), str(Path(directory).resolve()))
    with _STORE_LOCK:
        cached = _SUMMARY_CACHE.get(key)
    if cached and cached[0] == signature:
        return deepcopy(cached[1])
    # Persist only derived summaries, never evidence. Source metadata invalidates
    # the cache after edits, while restarts avoid parsing large historical JSON.
    cache_path = Path(root) / ".case-summary-cache" / (hashlib.sha256(str(key).encode()).hexdigest() + ".json")
    signature_hash = hashlib.sha256(repr(signature).encode()).hexdigest()
    disk, _ = _read_json(cache_path)
    if (isinstance(disk, dict) and disk.get("version") in (3, 4)
            and disk.get("signature") == signature_hash and isinstance(disk.get("summary"), dict)):
        result = disk["summary"]
        with _STORE_LOCK:
            _SUMMARY_CACHE[key] = (signature, deepcopy(result))
        return result
    result = _build_summary(directory, root, directories)
    with _STORE_LOCK:
        _SUMMARY_CACHE[key] = (signature, deepcopy(result))
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        _write_json_atomic(cache_path, {"version": 3, "signature": signature_hash, "summary": result})
    except OSError:
        pass  # Read-only/full disks must not make saved evidence unavailable.
    return result


def display_title_info(lifecycle, findings, stored=None):
    """Neutral display metadata from saved claims, never a storage identity."""
    for field, title in (("investigation.title", lifecycle.get("title")), ("case.title", (stored or {}).get("title"))):
        if isinstance(title, str) and title.strip() and not re.fullmatch(r"(?:web_)?[\w.:-]{20,}|\d+(?:\.\d+){3}", title.strip()):
            return {"title": title.strip()[:120], "source": "saved-title", "field": field}
    kinds = []
    for finding in findings:
        kind = finding.get("kind")
        if (finding.get("origin") != "investigation_model" or not finding.get("evidence_refs")
                or not isinstance(kind, str) or any(word in kind.lower() for word in ("clock", "telemetry_gap", "skew", "note"))):
            continue
        label = kind.replace("_", " ").strip()
        if label and label not in kinds:
            kinds.append(label)
        if len(kinds) == 2:
            break
    if kinds:
        return {"title": ("Review · " + " / ".join(kinds))[:120], "source": "finding-labels", "kinds": kinds}
    return {"title": "Investigation review" if lifecycle.get("execution_status") == "completed" else "Unresolved investigation", "source": "placeholder"}


def display_title(lifecycle, findings, stored=None):
    return display_title_info(lifecycle, findings, stored)["title"]


def _build_summary(directory, root, directories):
    latest = directories[-1]
    lifecycle, _ = _read_json(latest / "investigation.json")
    lifecycle = lifecycle if isinstance(lifecycle, dict) else {}
    triage, _ = _read_json(latest / "triage_context.json")
    triage = triage if isinstance(triage, dict) else {}
    html, _ = _read_json(latest / "html_report_context.json")
    html = html if isinstance(html, dict) else {}

    assessment, _ = _read_json(latest / "evidence_assessment.json")
    findings = assessment.get("findings", []) if isinstance(assessment, dict) else _findings(latest, triage)
    queries = []
    for turn in directories:
        context, _ = _read_json(turn / "triage_context.json") if not any(turn.glob("query_execution_*.json")) else ({}, None)
        queries.extend(_queries(turn, context if isinstance(context, dict) else {}, metadata_only=True))
    analyst, case_error = _analyst(directory)
    entities = triage.get("inferred_entities") if isinstance(triage.get("inferred_entities"), dict) else {}
    triage_ioc = triage.get("ioc_investigated")

    report_mode = html.get("mode")
    if lifecycle.get("mode"):
        mode = lifecycle["mode"]
    elif report_mode and (not html.get("ioc") or html.get("ioc") == triage_ioc):
        mode = report_mode
    elif report_mode or html.get("ioc"):
        mode = "mixed"
    else:
        mode = "unknown"

    files = [item for turn in directories for item in turn.iterdir() if item.is_file()]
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

    from orchestrator.case_presentation import load as load_presentation
    presentation = load_presentation(latest, lifecycle, stored)
    title_info = display_title_info(lifecycle, findings, stored)
    provenance = {k: v for k, v in title_info.items() if k != "title"}
    if presentation.get("title"):
        provenance = {"source": "saved-presentation", **presentation.get("presentationProvenance", {})}
    provenance["generationStatus"] = presentation.get("presentationStatus")
    provenance["stalePresentation"] = bool(presentation.get("presentationStale"))
    return {
        "id": case_id_for(directory, root=root),
        "title": title_info["title"],
        "titleProvenance": provenance,
        "mode": mode,
        "reportMode": report_mode,
        "ioc": triage_ioc or html.get("ioc") or lifecycle.get("ioc"),
        "victimIp": entities.get("victim_ip") or html.get("victim_ip"),
        "attackerIp": entities.get("attacker_ip") or html.get("attacker_ip"),
        "analystStatus": analyst["status"],
        "runStatus": lifecycle.get("execution_status") or html.get("status"),
        "identity": {key: lifecycle.get(key) for key in ("thread_id", "run_id", "trace_id", "parent_run_id")},
        "resultStatus": lifecycle.get("status") or html.get("status"),
        "turnCount": len(directories),
        "model": lifecycle.get("model"), "provider": lifecycle.get("provider"),
        "updatedAt": datetime.fromtimestamp(updated, timezone.utc).isoformat(),
        "createdAt": (_read_json(directory / "investigation.json")[0] or {}).get("created_at"),
        "latestTurnAt": lifecycle.get("created_at"),
        "window": ({"start": lifecycle["start_time"], "end": lifecycle["end_time"]}
                   if lifecycle.get("start_time") and lifecycle.get("end_time") else _window(queries, findings)),
        "findingCount": len(findings),
        "observationCount": sum(f.get("occurrence_count", 1) for f in findings),
        "eventCount": (assessment or {}).get("event_count"),
        "modelObservationCount": sum(f.get("origin") == "investigation_model" for f in findings),
        "queryCount": len(queries),
        "hasReport": bool(_report(latest, html)["name"]),
        "hasEvidence": (directory / "evidence_assessment.json").is_file()
                       or (directory / "live_case_evidence.json").is_file(),
        "hasHtml": (latest / "html_report_context.json").is_file(),
        "integrity": integrity,
        "case_json_error": case_error,
        "assessmentSummary": {k:v for k,v in (assessment or {}).items() if k in ("event_count", "requires_investigation", "telemetry_gaps", "multi_stage", "techniques")},
        **presentation,
    }


def list_cases(search: str = "", analyst_status: str = "",
               root: Path = REPORTS) -> List[Dict[str, Any]]:
    root = Path(root)
    if not root.is_dir():
        return []
    items = []
    for folder, _, filenames in os.walk(root):
        directory = Path(folder)
        if directory == root or not any(_artifact_name(name) for name in filenames):
            continue
        if directory.parent.name == "turns" and _has_artifact(directory.parent.parent):
            continue
        items.append(_summary(directory, root))
    text = str(search or "").lower()
    if text:
        items = [item for item in items if text in " ".join(str(item.get(key) or "") for key in
                 ("id", "title", "ioc", "victimIp", "attackerIp", "mode", "runStatus")).lower()]
    if analyst_status:
        items = [item for item in items if item["analystStatus"] == analyst_status]
    return sorted(items, key=lambda item: item["updatedAt"], reverse=True)


def _source_descriptor(source):
    from orchestrator.evidence import source_provenance
    example = next(iter(source.get('examples') or []), {})
    return source_provenance(example.get('_source', example))


def get_case_section(case_id: str, section: str, root: Path = REPORTS):
    """Only load the selected screen; never bundle unrelated heavy modules."""
    directory = case_path(case_id, root=root)
    directories = case_directories(directory)
    latest = directories[-1]
    turns = [{"directory": str(turn.relative_to(directory)), "identity": _read_json(turn / 'investigation.json')[0]} for turn in directories]
    if section == 'turns':
        return {'id': case_id, 'turns': turns}
    if section == 'queries':
        queries = []
        for turn in directories:
            triage = _read_json(turn / 'triage_context.json')[0] if not any(turn.glob('query_execution_*.json')) else {}
            queries.extend({**q, 'turn_directory': str(turn.relative_to(directory))} for q in _queries(turn, triage or {}, metadata_only=True, include_refs=True))
        return {'queries': queries}
    if section == 'findings':
        assessment, _ = _read_json(latest / 'evidence_assessment.json')
        return {'findings': assessment.get('findings', []) if isinstance(assessment, dict) else _findings(latest, _read_json(latest / 'triage_context.json')[0] or {})}
    if section == 'report':
        context = {} if any(latest.glob('IR_REPORT_*.md')) else _read_json(latest / 'html_report_context.json')[0] or {}
        return {'report': _report(latest, context)}
    if section == 'leads':
        return {'leadTracking': _read_json(latest / 'investigation_leads.json')[0] or {}}
    if section != 'overview':
        raise ValueError('Unknown Case section')
    summary = _summary(directory, root)
    assessment_summary = summary.get('assessmentSummary')
    if assessment_summary is None:
        # Older valid summary indexes need no expensive full-Case rebuild.
        path = latest / 'evidence_assessment.json'
        signature = (path.stat().st_mtime_ns, path.stat().st_size) if path.is_file() else None
        cached = _OVERVIEW_ASSESSMENT_CACHE.get(str(path))
        if cached and cached[0] == signature:
            assessment_summary = cached[1]
        else:
            assessment = _read_json(path)[0] or {}
            assessment_summary = {k:v for k,v in assessment.items() if k in ('event_count','requires_investigation','telemetry_gaps','multi_stage','techniques')}
            _OVERVIEW_ASSESSMENT_CACHE[str(path)] = (signature, assessment_summary)
    source = _read_json(latest / 'source_discovery.json')[0] or {}
    source = {**{k:v for k,v in source.items() if k != 'field_caps'}, 'sources': [{**{k:v for k,v in s.items() if k != 'examples'}, 'source_descriptor': _source_descriptor(s)} for s in source.get('sources', [])]}
    return {**summary, 'assessment': assessment_summary, 'analyst': _analyst(directory)[0],
            'turns': turns, 'artifactId': case_id_for(latest, root=root), 'sourceDiscovery': source,
            'coverage': {'hasTriage': (latest/'triage_context.json').is_file(), 'hasAssessment': (latest/'evidence_assessment.json').is_file(), 'hasEvidence': summary['hasEvidence'], 'hasReport': summary['hasReport'], 'hasHtml': summary['hasHtml']}}


def get_case(case_id: str, root: Path = REPORTS, include_results: bool = True) -> Dict[str, Any]:
    directory = case_path(case_id, root=root)
    summary = _summary(directory, root)
    directories = case_directories(directory)
    latest = directories[-1]
    assessment, _ = _read_json(latest / "evidence_assessment.json")
    triage, _ = _read_json(latest / "triage_context.json") if not isinstance(assessment, dict) else ({}, None)
    triage = triage if isinstance(triage, dict) else {}
    html, _ = _read_json(latest / "html_report_context.json") if not any(latest.glob("IR_REPORT_*.md")) else ({}, None)
    html = html if isinstance(html, dict) else {}
    analyst, case_error = _analyst(directory)
    queries = []
    for turn in directories:
        context, _ = _read_json(turn / "triage_context.json") if not any(turn.glob("query_execution_*.json")) else ({}, None)
        queries.extend({**q, "turn_directory": str(turn.relative_to(directory))} for q in _queries(turn, context if isinstance(context, dict) else {}, metadata_only=not include_results, include_refs=not include_results))
    report = _report(latest, html)
    detail = dict(summary)
    detail["analyst"] = analyst
    detail["queries"] = queries
    detail["report"] = report
    detail["findings"] = assessment.get("findings", []) if isinstance(assessment, dict) else _findings(latest, triage)
    detail["assessment"] = assessment
    if not include_results and isinstance(detail["assessment"], dict):
        detail["assessment"] = {k:v for k,v in detail["assessment"].items() if k in ("event_count", "requires_investigation", "telemetry_gaps", "multi_stage", "techniques")}
    detail["lifecycle"], _ = _read_json(latest / "investigation.json")
    detail["turns"] = [{"directory": str(turn.relative_to(directory)),
                        "identity": _read_json(turn / "investigation.json")[0]} for turn in directories]
    detail["artifactId"] = case_id_for(latest, root=root)
    detail["leadTracking"], _ = _read_json(latest / "investigation_leads.json")
    detail["sourceDiscovery"], _ = _read_json(latest / "source_discovery.json")
    if not include_results and isinstance(detail["sourceDiscovery"], dict):
        detail["sourceDiscovery"] = {**{k:v for k,v in detail["sourceDiscovery"].items() if k != "field_caps"},
                                      "sources": [{**{k:v for k,v in source.items() if k != "examples"}, "source_descriptor": _source_descriptor(source)} for source in detail["sourceDiscovery"].get("sources", [])]}
    detail["coverage"] = {
        "hasTriage": (directory / "triage_context.json").is_file(),
        "hasAssessment": (directory / "evidence_assessment.json").is_file(),
        "hasEvidence": (directory / "live_case_evidence.json").is_file(),
        "hasReport": bool(report["name"]),
        "hasHtml": summary.get("hasHtml", False),
        "rawEvents": (directory / "live_case_evidence.json").is_file(),
        "queries": len(queries),
    }
    detail["case_json_error"] = case_error
    return detail


@_serialized_file_access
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


@_serialized_file_access(path_for=lambda state, *args, **kwargs: Path(state["output_dir"]) / "investigation.json")
def record_lifecycle(state: Dict[str, Any], phase: str, execution_status: str = "running") -> None:
    """Persist actual runtime identity; absent tracing stays explicitly unavailable."""
    directory = Path(state["output_dir"])
    prior, _ = _read_json(directory / "investigation.json")
    payload = dict(prior) if isinstance(prior, dict) else {}
    try:
        from langgraph.config import get_config
        config = get_config()
    except RuntimeError:
        config = {}
    metadata = config.get("metadata") or {}
    configurable = config.get("configurable") or {}
    for key in ("thread_id", "run_id"):
        value = metadata.get(key) or configurable.get(key)
        if value:
            payload[key] = str(value)
    try:
        from langsmith.run_helpers import get_current_run_tree
        run = get_current_run_tree()
        if run:
            payload["trace_id"] = str(run.trace_id)
            payload["node_run_id"] = str(run.id)
            payload["node_parent_run_id"] = str(run.parent_run_id) if run.parent_run_id else None
            root_run = run
            while root_run.parent_run:
                root_run = root_run.parent_run
            if root_run.id == root_run.trace_id:
                payload["root_run_id"] = str(root_run.id)
                payload["parent_run_id"] = str(root_run.parent_run_id) if root_run.parent_run_id else None
    except ImportError:
        pass
    for key in ("ioc", "mode", "start_time", "end_time", "target_timestamp", "status", "case_id", "thread_id", "turn_id", "objective"):
        if state.get(key) is not None:
            payload[key] = state[key]
    stamp = datetime.now(timezone.utc).isoformat()
    if os.getenv("DEEPSEEK_API_KEY"):
        payload.update(provider="DeepSeek", model=os.getenv("DEEPSEEK_MODEL", "deepseek-chat"))
    elif os.getenv("OPENAI_API_KEY"):
        payload.update(provider="OpenAI-compatible", model=os.getenv("OPENAI_MODEL_NAME", "gpt-4o-mini"))
    payload.setdefault("created_at", stamp)
    payload.update(updated_at=stamp, phase=phase, execution_status=execution_status)
    _write_json_atomic(directory / "investigation.json", payload)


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
    existing, _ = _read_json(directory / "case.json")
    existing = existing if isinstance(existing, dict) else {}
    payload = {**existing,
        "schema_version": 1,
        "case_id": case_id,
        "title": existing.get("title") or directory.name,
        "analyst": {"status": status, "notes": notes},
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "fingerprint": fingerprint(directory),
    }
    _write_json_atomic(directory / "case.json", payload)
    return get_case(case_id, root=root)
