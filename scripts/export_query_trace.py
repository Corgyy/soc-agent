"""Export searches actually recorded by the agent for replay in Wazuh Dev Tools.

This is a local agent trace, not Wazuh server-side audit logging. A logical
search may have several scroll pages; only its original DSL is exported.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re


def export_query_trace(case_dir):
    directory = Path(case_dir)
    queries, source, ioc = [], None, None
    for name in ("run_summary.json", "triage_context.json"):
        path = directory / name
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        ioc = ioc or data.get("ioc") or data.get("ioc_investigated")
        found = data.get("queries_history") or data.get("query_history") or []
        if found and not queries:
            queries, source = found, name
    if not queries:
        raise ValueError("No recorded queries in run_summary.json or triage_context.json")
    requests = ["# Recorded agent searches. Read-only replay, not a Wazuh server audit log.",
                "# Time ranges are frozen from the original run; scroll HTTP requests are not reproduced.", ""]
    for index, query in enumerate(queries, 1):
        pattern = query.get("index_pattern") or ""
        if not re.fullmatch(r"[A-Za-z0-9_.*?,+\-]+", pattern):
            raise ValueError("Unsafe or missing index pattern in recorded query")
        if not isinstance(query.get("query"), dict):
            raise ValueError("Recorded query needs a DSL object")
        requests.extend([
            f"# Query {index}; pages={query.get('pages', '?')}; returned={query.get('returned_count', '?')}; truncated={bool(query.get('truncated'))}",
            f"GET /{pattern}/_search?ignore_unavailable=true",
            json.dumps(query["query"], ensure_ascii=False, indent=2), ""
        ])
    trace = {"exported_at": datetime.now(timezone.utc).isoformat(), "source_file": source,
             "ioc": ioc, "logical_query_count": len(queries),
             "note": "Actual logical searches recorded by the agent; not individual scroll requests or server-side Wazuh audit events.",
             "queries": queries}
    json_path, http_path = directory / "query_trace.json", directory / "wazuh_queries.http"
    json_path.write_text(json.dumps(trace, ensure_ascii=False, indent=2), encoding="utf-8")
    http_path.write_text("\n".join(requests), encoding="utf-8")
    return {"query_count": len(queries), "json": str(json_path), "dev_tools": str(http_path)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", required=True)
    args = parser.parse_args()
    print(json.dumps(export_query_trace(args.case_dir), ensure_ascii=False, indent=2))
