"""Data-driven suppression policies for dual-use / lab false positives.

A policy downgrades specific finding kinds produced by specific SIEM rules,
unless corroborating malicious behavior is present in the same case.
"""
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SUPPRESSIONS_PATH = REPO_ROOT / "resources" / "detections" / "suppressions.yaml"
ALLOWED_ACTIONS = ("downgrade_status",)
ALLOWED_STATUS = ("observed", "informational", "suspicious", "critical")
STRONG_STATUS = ("suspicious", "critical")


class SuppressionError(RuntimeError):
    """Suppression policy is malformed."""


def _validate(policy: Dict[str, Any], path: Path, seen: set) -> None:
    for key in ("id", "action", "downgrade_findings"):
        if key not in policy:
            raise SuppressionError(f"{path}: suppression missing {key}")
    if policy["id"] in seen:
        raise SuppressionError(f"{path}: duplicate suppression id {policy['id']}")
    seen.add(policy["id"])
    if policy["action"] not in ALLOWED_ACTIONS:
        raise SuppressionError(f"{policy['id']}: unsupported action {policy['action']!r}")
    if policy.get("status", "observed") not in ALLOWED_STATUS:
        raise SuppressionError(f"{policy['id']}: unsupported status {policy['status']!r}")
    kinds = policy["downgrade_findings"]
    if not isinstance(kinds, list) or not kinds or not all(isinstance(item, str) for item in kinds):
        raise SuppressionError(f"{policy['id']}: downgrade_findings must be a non-empty list")
    for key in ("when_rule_ids", "unless_any_kind"):
        values = policy.get(key) or []
        if not isinstance(values, list) or not all(isinstance(item, (str, int)) for item in values):
            raise SuppressionError(f"{policy['id']}: {key} must be a list")


def load_suppressions(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    path = Path(path or SUPPRESSIONS_PATH)
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as handle:
        document = yaml.safe_load(handle) or {}
    policies = document.get("suppressions", []) or []
    seen = set()
    for policy in policies:
        _validate(policy, path, seen)
    return policies


def apply_suppressions(findings: Iterable[Dict[str, Any]],
                       policies: List[Dict[str, Any]]) -> List[str]:
    """Downgrade matching findings in place; return applied policy ids."""
    if not policies or not findings:
        return []
    findings = list(findings)
    strong_kinds = {
        item.get("kind") for item in findings
        if item.get("status") in STRONG_STATUS
    }
    applied = []
    for finding in findings:
        if finding.get("status") not in STRONG_STATUS + ("informational",):
            continue
        for policy in policies:
            if not policy.get("enabled", True):
                continue
            if finding.get("kind") not in policy["downgrade_findings"]:
                continue
            rule_ids = {str(item) for item in policy.get("when_rule_ids") or []}
            if rule_ids and str(finding.get("siem_rule_id") or "") not in rule_ids:
                continue
            if any(kind in strong_kinds for kind in policy.get("unless_any_kind") or []):
                continue
            finding["status"] = policy.get("status") or "observed"
            finding["suppression_id"] = policy["id"]
            finding["suppression_reason"] = policy.get("reason") or policy.get("description") or ""
            applied.append(policy["id"])
            break
    return applied
