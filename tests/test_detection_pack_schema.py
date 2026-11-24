"""Validate detection rule packs and fixtures; no matching engine is exercised."""
import re
from pathlib import Path

import pytest
import yaml

from orchestrator.detection_engine import KNOWN_FIELDS

BASE = Path("resources/detections")
RULE_FILES = (
    sorted((BASE / "core").glob("*.yaml"))
    + sorted((BASE / "candidate").glob("*.yaml"))
    + sorted((BASE / "lab").glob("*.yaml"))
)
ALLOWED_OPERATORS = {"contains", "equals", "in", "regex", "exists"}
ALLOWED_STATUS = {"observed", "informational", "suspicious", "critical"}
ALLOWED_TEMPLATE_FIELDS = {
    "command_line", "decoded_command", "effective_command_line",
    "image", "parent_image", "url",
}


def _load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _conditions(match):
    for group in ("all", "any", "none"):
        for condition in match.get(group, []) or []:
            yield condition


def _all_rules():
    for path in RULE_FILES:
        document = _load(path)
        assert isinstance(document.get("rules"), list), f"{path} has no rules list"
        for rule in document["rules"]:
            yield path, rule


def test_pack_manifest_paths_exist():
    manifest = _load(BASE / "packs.yaml")
    assert manifest["status"] == "draft"
    for pack in manifest["packs"]:
        assert (BASE / pack["path"]).exists(), f"missing pack path {pack['path']}"


def test_rules_schema_and_unique_ids():
    seen = {}
    for path, rule in _all_rules():
        for key in ("id", "version", "provenance", "enabled", "source", "description", "finding"):
            assert key in rule, f"{path}: rule missing {key}"
        assert rule["id"] not in seen, f"duplicate rule id {rule['id']}"
        seen[rule["id"]] = path

        finding = rule["finding"]
        assert finding["kind"]
        assert finding["status"] in ALLOWED_STATUS

        has_match = isinstance(rule.get("match"), dict)
        has_stateful = isinstance(rule.get("stateful"), dict)
        assert has_match or has_stateful, f"{rule['id']} has neither match nor stateful"

        if has_match:
            assert any(rule["match"].get(group) for group in ("all", "any", "none"))
            for condition in _conditions(rule["match"]):
                assert condition.get("field")
                operators = [key for key in condition if key in ALLOWED_OPERATORS]
                assert len(operators) == 1, f"{rule['id']} condition must have one operator"
                if "regex" in condition:
                    assert len(condition["regex"]) <= 512
                    re.compile(condition["regex"])

        if has_stateful:
            assert rule["stateful"].get("detector")

    assert len(seen) >= 20


def test_condition_fields_are_known():
    for path, rule in _all_rules():
        for condition in _conditions(rule.get("match") or {}):
            assert condition["field"] in KNOWN_FIELDS, f"{rule['id']}: {condition['field']}"


def test_detail_templates_use_known_fields():
    for path, rule in _all_rules():
        template = rule["finding"].get("detail_template")
        if not template:
            continue
        fields = set(re.findall(r"\{(\w+)\}", template))
        assert fields, rule["id"]
        unknown = fields - ALLOWED_TEMPLATE_FIELDS
        assert not unknown, f"{rule['id']} uses unknown template fields {unknown}"


def test_fixtures_cover_every_enabled_rule():
    cases = {}
    for filename in ("core_cases.yaml", "candidate_cases.yaml", "lab_cases.yaml"):
        document = _load(BASE / "fixtures" / filename)
        for case in document["cases"]:
            assert case["rule_id"] not in cases, f"duplicate fixture {case['rule_id']}"
            cases[case["rule_id"]] = case

    for path, rule in _all_rules():
        if not rule["enabled"]:
            continue
        case = cases.get(rule["id"])
        assert case, f"missing fixture for {rule['id']}"
        assert ("positive" in case) or ("positive_events" in case), rule["id"]
        assert ("negative" in case) or ("negative_events" in case), rule["id"]


def test_core_pack_contains_no_real_evidence_values():
    forbidden = ("10.10.", "SecurityPatch_KB", "EPM21", "179506", "Thanh", "MySecretKey")
    for path in RULE_FILES + sorted((BASE / "fixtures").glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        for value in forbidden:
            assert value not in text, f"{path} contains real evidence value {value}"
