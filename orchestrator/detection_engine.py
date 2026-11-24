"""Data-driven detection rule engine (feature-flagged).

Default is disabled. Enable with DETECTION_ENGINE=1 or
config.json.detection_engine.enabled=true. Rule packs are loaded from
resources/detections/ and evaluated against normalized events.
"""
from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "resources" / "detections"
ALLOWED_OPERATORS = ("contains", "equals", "in", "regex", "exists")
STATUS_ORDER = ("observed", "informational", "suspicious", "critical")
KNOWN_FIELDS = frozenset({
    "command_line", "decoded_command", "effective_command_line",
    "image", "parent_image", "full_log", "url", "http_text",
    "rule_id", "rule_groups", "rule_level", "event_id",
    "target_filename", "target_object", "user",
    "source_ip", "dest_ip", "dest_port", "protocol",
})


class DetectionPackError(RuntimeError):
    """Rule pack is missing, malformed, or unsafe."""


def _read_config() -> Dict[str, Any]:
    try:
        with open(REPO_ROOT / "config.json", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def engine_enabled() -> bool:
    value = os.getenv("DETECTION_ENGINE")
    if value is not None:
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool((_read_config().get("detection_engine") or {}).get("enabled", False))


def configured_packs() -> List[str]:
    value = os.getenv("DETECTION_PACKS")
    if value:
        return [item.strip() for item in value.split(",") if item.strip()]
    packs = (_read_config().get("detection_engine") or {}).get("packs")
    return list(packs) if packs else ["core"]


def _http_text(event: Dict[str, Any], data: Dict[str, Any]) -> str:
    """Mirror the legacy injection probe: http payload + uri + raw log."""
    http = data.get("http")
    parts = []
    if isinstance(http, dict):
        parts.append(json.dumps(http, sort_keys=True))
    parts.append(str(data.get("url") or data.get("uri") or event.get("url") or ""))
    parts.append(str(event.get("full_log") or ""))
    return " ".join(part for part in parts if part)


def _event_value(event: Dict[str, Any], field: str) -> Any:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    eventdata = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    rule = event.get("rule") if isinstance(event.get("rule"), dict) else {}

    mapping = {
        "command_line": data.get("CommandLine") or data.get("commandLine") or eventdata.get("CommandLine") or event.get("command_line"),
        "image": data.get("Image") or data.get("image") or eventdata.get("Image") or event.get("image"),
        "parent_image": data.get("ParentImage") or data.get("parent_image") or eventdata.get("ParentImage") or event.get("parent_image"),
        "full_log": event.get("full_log"),
        "url": data.get("url") or data.get("uri") or event.get("url"),
        "http_text": _http_text(event, data),
        "rule_id": rule.get("id") or event.get("rule_id"),
        "rule_groups": rule.get("groups") or event.get("rule_groups"),
        "rule_level": rule.get("level") if "level" in rule else event.get("rule_level"),
        "event_id": data.get("EventID") or system.get("eventID") or event.get("event_id"),
        "target_filename": data.get("TargetFilename") or eventdata.get("targetFilename") or event.get("target_filename"),
        "target_object": data.get("TargetObject") or eventdata.get("targetObject") or event.get("target_object"),
        "user": data.get("User") or data.get("dstuser") or data.get("srcuser") or eventdata.get("User") or event.get("user"),
        "source_ip": data.get("SourceIp") or data.get("srcip") or eventdata.get("SourceIp") or event.get("source_ip"),
        "dest_ip": data.get("DestinationIp") or data.get("dstip") or eventdata.get("DestinationIp") or event.get("dest_ip"),
        "dest_port": data.get("DestinationPort") or data.get("dstport") or eventdata.get("DestinationPort") or event.get("dest_port"),
        "protocol": data.get("protocol") or event.get("protocol"),
    }
    if field == "decoded_command":
        return _decode_encoded_command(mapping.get("command_line"))
    if field == "effective_command_line":
        return _decode_encoded_command(mapping.get("command_line")) or mapping.get("command_line")
    if field in mapping:
        return mapping[field]

    current: Any = event
    for part in field.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _source_for(event: Dict[str, Any]) -> str:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    rule = event.get("rule") if isinstance(event.get("rule"), dict) else {}
    event_id = str(data.get("EventID") or system.get("eventID") or event.get("event_id") or "")
    if data.get("TargetFilename") and event_id in ("", "11", "15", "23", "26"):
        return "file"
    if data.get("TargetObject"):
        return "file"
    if event_id in ("4624", "4625"):
        return "auth"
    if rule.get("groups") and any("auth" in str(group).lower() for group in rule.get("groups", [])):
        return "auth"
    if event.get("full_log") and "sshd" in str(event.get("full_log", "")).lower():
        return "auth"
    if data.get("url") or data.get("uri") or event.get("url"):
        return "network"
    if data.get("CommandLine") or event_id == "1":
        return "process"
    if data.get("SourceIp") and data.get("DestinationIp"):
        return "network"
    return "any"


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


_ENCODED_COMMAND = re.compile(r"-(?:enc|encodedcommand|e|ec)\s+([A-Za-z0-9+/=]+)", re.I)
_TEMPLATE_FIELD = re.compile(r"\{(\w+)\}")


def _decode_encoded_command(command_line: Any) -> Optional[str]:
    if not command_line:
        return None
    match = _ENCODED_COMMAND.search(str(command_line))
    if not match:
        return None
    try:
        return base64.b64decode(match.group(1), validate=True).decode("utf-16-le")
    except (ValueError, UnicodeError):
        return None


def _render_detail(template: str, event: Dict[str, Any]) -> str:
    def replace(match: "re.Match[str]") -> str:
        value = _event_value(event, match.group(1))
        return "" if value is None else str(value)

    return _TEMPLATE_FIELD.sub(replace, template)


def _condition_matches(condition: Dict[str, Any], event: Dict[str, Any]) -> bool:
    field = condition.get("field")
    if not field:
        return False
    value = _event_value(event, field)
    case_sensitive = bool(condition.get("case_sensitive", False))

    def norm(item: Any) -> str:
        text = str(item)
        return text if case_sensitive else text.lower()

    if "exists" in condition:
        return bool(value) is bool(condition["exists"])
    if "equals" in condition:
        return any(norm(item) == norm(condition["equals"]) for item in _as_list(value))
    if "in" in condition:
        values = {norm(item) for item in _as_list(condition["in"])}
        return any(norm(item) in values for item in _as_list(value))
    if "contains" in condition:
        needle = norm(condition["contains"])
        return any(needle in norm(item) for item in _as_list(value))
    if "regex" in condition:
        compiled = condition.get("_compiled")
        if compiled is None:
            flags = 0 if case_sensitive else re.IGNORECASE
            compiled = re.compile(condition["regex"], flags)
        return any(compiled.search(str(item)) for item in _as_list(value))
    return False


def _match(match: Dict[str, Any], event: Dict[str, Any]) -> bool:
    all_conditions = match.get("all") or []
    any_conditions = match.get("any") or []
    none_conditions = match.get("none") or []
    if all_conditions and not all(_condition_matches(item, event) for item in all_conditions):
        return False
    if any_conditions and not any(_condition_matches(item, event) for item in any_conditions):
        return False
    if none_conditions and any(_condition_matches(item, event) for item in none_conditions):
        return False
    return bool(all_conditions or any_conditions)


def _effective_status(rule: Dict[str, Any], event: Dict[str, Any]) -> str:
    status = str((rule.get("finding") or {}).get("status") or "observed")
    if not rule.get("respect_rule_level", True):
        return status
    rule_level = _event_value(event, "rule_level")
    if rule_level is None:
        return status
    try:
        level = int(rule_level)
    except (TypeError, ValueError):
        return status
    if level >= 10:
        return "critical"
    if level >= 7:
        return "suspicious"
    if level >= 5:
        return "informational"
    return "observed"


class RuleEngine:
    def __init__(self, pack_ids: Optional[Iterable[str]] = None):
        self.pack_ids = list(pack_ids or ["core"])
        self.rules: List[Dict[str, Any]] = []
        self.rules_by_source: Dict[str, List[Dict[str, Any]]] = {}
        self._load()

    def _load(self) -> None:
        manifest_path = DETECTIONS_DIR / "packs.yaml"
        if not manifest_path.exists():
            raise DetectionPackError(f"missing pack manifest: {manifest_path}")
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = yaml.safe_load(handle) or {}
        catalogue = {item.get("id"): item for item in manifest.get("packs", [])}

        seen_ids = set()
        for pack_id in self.pack_ids:
            pack = catalogue.get(pack_id)
            if not pack:
                raise DetectionPackError(f"unknown detection pack: {pack_id}")
            path = DETECTIONS_DIR / str(pack.get("path") or pack_id)
            files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
            for rule_file in files:
                with open(rule_file, encoding="utf-8") as handle:
                    document = yaml.safe_load(handle) or {}
                for rule in document.get("rules", []) or []:
                    self._validate_rule(rule, rule_file, seen_ids)
                    if rule.get("stateful") or not rule.get("match"):
                        continue
                    self._compile_rule(rule)
                    self.rules.append(rule)
                    self.rules_by_source.setdefault(rule["source"], []).append(rule)

    @staticmethod
    def _validate_rule(rule: Dict[str, Any], path: Path, seen_ids: set) -> None:
        for key in ("id", "version", "provenance", "enabled", "source", "description", "finding"):
            if key not in rule:
                raise DetectionPackError(f"{path}: rule missing {key}")
        if rule["id"] in seen_ids:
            raise DetectionPackError(f"duplicate rule id: {rule['id']}")
        seen_ids.add(rule["id"])
        if not rule.get("match") and not rule.get("stateful"):
            raise DetectionPackError(f"{rule['id']}: no match/stateful block")
        if rule.get("match"):
            for group in ("all", "any", "none"):
                for condition in rule["match"].get(group, []) or []:
                    field = str(condition.get("field") or "")
                    if field.split(".")[0] not in KNOWN_FIELDS:
                        raise DetectionPackError(
                            f"{rule['id']}: unknown condition field {field!r}")
                    operators = [key for key in condition if key in ALLOWED_OPERATORS]
                    if len(operators) != 1:
                        raise DetectionPackError(f"{rule['id']}: condition needs one operator")
                    if "regex" in condition:
                        if len(condition["regex"]) > 512:
                            raise DetectionPackError(f"{rule['id']}: regex too long")
                        try:
                            re.compile(condition["regex"])
                        except re.error as exc:
                            raise DetectionPackError(f"{rule['id']}: bad regex: {exc}") from None

    @staticmethod
    def _compile_rule(rule: Dict[str, Any]) -> None:
        for group in ("all", "any", "none"):
            for condition in rule["match"].get(group, []) or []:
                if "regex" in condition:
                    flags = 0 if condition.get("case_sensitive") else re.IGNORECASE
                    condition["_compiled"] = re.compile(condition["regex"], flags)

    def evaluate_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        source = _source_for(event)
        candidates = list(self.rules_by_source.get("any", []))
        if source != "any":
            candidates.extend(self.rules_by_source.get(source, []))
        results = []
        for rule in candidates:
            if not rule.get("enabled", True):
                continue
            if not _match(rule["match"], event):
                continue
            finding = rule["finding"]
            refs = event.get("_evidence_sources") or [event.get("_evidence") or {"id": event.get("id")}]
            template = finding.get("detail_template")
            detail = _render_detail(template, event) if template else finding.get("detail", "")
            results.append({
                "kind": finding.get("kind"),
                "technique_id": finding.get("technique"),
                "status": _effective_status(rule, event),
                "timestamp": event.get("timestamp"),
                "detail": detail,
                "evidence_refs": refs,
                "rule_id": rule["id"],
                "siem_rule_id": _event_value(event, "rule_id"),
                "provenance": rule.get("provenance"),
                "dual_use": bool(finding.get("dual_use", False)),
            })
        return results

    def evaluate_events(self, events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        results = []
        for event in events:
            results.extend(self.evaluate_event(event))
        return results


_ENGINE: Optional[RuleEngine] = None


def get_engine() -> RuleEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = RuleEngine(configured_packs())
    return _ENGINE


def reset_engine() -> None:
    global _ENGINE
    _ENGINE = None
