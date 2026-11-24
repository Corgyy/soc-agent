"""Compare legacy detectors against the data-driven detection engine.

Usage:
    python scripts/detection_parity.py --events reports/.../live_case_evidence.json
    python scripts/detection_parity.py --events export.json --packs core,candidate

Exit codes: 0 = exact match, 1 = mismatch, 2 = engine did not run (pack failure).
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orchestrator.detection_engine import reset_engine
from orchestrator.evidence import assess_evidence

EVENT_KEYS = ("events", "alerts", "hits", "items")


def signature(finding):
    refs = tuple(sorted(
        (str(ref.get("index")), str(ref.get("id")))
        for ref in (finding.get("evidence_refs") or [])
    ))
    return (
        finding.get("kind"),
        finding.get("status"),
        finding.get("timestamp"),
        refs,
        finding.get("detail"),
    )


def compare_findings(legacy_findings, engine_findings, max_samples=5):
    legacy = [signature(item) for item in legacy_findings]
    engine = [signature(item) for item in engine_findings]
    legacy_only = Counter(legacy) - Counter(engine)
    engine_only = Counter(engine) - Counter(legacy)
    return {
        "legacy_count": len(legacy),
        "engine_count": len(engine),
        "ordered_equal": legacy == engine,
        "legacy_only": sum(legacy_only.values()),
        "engine_only": sum(engine_only.values()),
        "legacy_samples": list(legacy_only.elements())[:max_samples],
        "engine_samples": list(engine_only.elements())[:max_samples],
    }


def load_events(path):
    text = Path(path).read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        # Wazuh exports are often JSON Lines, one alert per line.
        document = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        for key in EVENT_KEYS:
            if isinstance(document.get(key), list):
                return document[key]
    raise SystemExit(f"{path}: expected a JSON list of events")


def run(events, enabled, packs):
    os.environ["DETECTION_ENGINE"] = "1" if enabled else "0"
    os.environ["DETECTION_PACKS"] = packs
    reset_engine()
    return assess_evidence(events)["findings"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, help="JSON list of normalized events or raw Wazuh hits")
    parser.add_argument("--packs", default="core", help="Comma-separated detection pack ids")
    parser.add_argument("--max-samples", type=int, default=5, help="Mismatch samples to print")
    args = parser.parse_args(argv)

    events = load_events(args.events)
    legacy = run(events, False, args.packs)
    engine = run(events, True, args.packs)
    rule_findings = [item for item in engine if item.get("rule_id")]

    result = compare_findings(legacy, engine, args.max_samples)
    print(f"events: {len(events)}")
    print(f"legacy findings: {result['legacy_count']}")
    print(f"engine findings: {result['engine_count']} ({len(rule_findings)} from rule pack)")
    print(f"ordered equal: {result['ordered_equal']}")
    print(f"legacy-only: {result['legacy_only']} | engine-only: {result['engine_only']}")

    if not rule_findings:
        print("ERROR: engine produced no rule findings (pack failed or matched nothing).")
        return 2
    if result["ordered_equal"]:
        return 0

    for label, samples in (("legacy-only", result["legacy_samples"]),
                           ("engine-only", result["engine_samples"])):
        for sample in samples:
            print(f"  {label}: {sample}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
