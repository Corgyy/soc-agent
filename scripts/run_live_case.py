"""Run an auditable live investigation and save its outcome for evaluation."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrator.graph import graph
from orchestrator.analyst_debugger import debugger


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ioc", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    debugger.reset()
    started = datetime.now(timezone.utc)
    result = graph.invoke({"ioc": args.ioc, "mode": "wazuh_live", "output_dir": str(output),
                           "verification_chain": [], "queries_history": [], "errors": []})
    summary = {key: result.get(key) for key in (
        "status", "attacker_ip", "victim_ip", "initial_hypothesis", "wazuh_search",
        "queries_history", "verification_chain", "re_triage_history", "correlation_results",
        "final_report_path", "final_report_html_path", "errors")}
    summary["started_at"] = started.isoformat()
    summary["elapsed_seconds"] = (datetime.now(timezone.utc) - started).total_seconds()
    summary["evidence_summary"] = {key: (result.get("evidence_assessment") or {}).get(key)
                                   for key in ("event_count", "techniques", "telemetry_gaps")}
    (output / "run_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: summary[key] for key in ("status", "elapsed_seconds", "evidence_summary", "final_report_path")},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
