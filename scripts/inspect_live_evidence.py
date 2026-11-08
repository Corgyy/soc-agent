"""Read-only Wazuh inventory and evidence export for an independent evaluation."""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import requests
from orchestrator.wazuh_api_client import WazuhLiveClient


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ioc", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    client = WazuhLiveClient()

    def request(path, body=None):
        response = requests.request("POST" if body else "GET", client.indexer_url + path,
                                    auth=client.indexer_auth, verify=client.verify_ssl,
                                    timeout=30, json=body)
        response.raise_for_status()
        result = response.json()
        if isinstance(result, dict) and (result.get("timed_out") or result.get("_shards", {}).get("failed")):
            raise RuntimeError("Incomplete inventory search")
        return result

    anchor = datetime.now(timezone.utc)
    time_filter = {"range": {"timestamp": {
        "gte": (anchor - timedelta(days=14)).isoformat(), "lte": anchor.isoformat()
    }}}
    inventory = {"captured_at": anchor.isoformat(), "ioc": args.ioc,
                 "indices": request("/_cat/indices?format=json&h=index,docs.count,status")}
    inventory["summary"] = request("/wazuh-alerts-*/_search", {
        "size": 0, "track_total_hits": True, "query": {"bool": {"filter": [time_filter]}},
        "aggs": {"first": {"min": {"field": "timestamp"}},
                 "last": {"max": {"field": "timestamp"}},
                 "agents": {"terms": {"field": "agent.name", "size": 30}},
                 "rules": {"terms": {"field": "rule.description", "size": 40}},
                 "groups": {"terms": {"field": "rule.groups", "size": 40}},
                 "locations": {"terms": {"field": "location", "size": 30}}}
    })
    # Search all mapped fields independently from the agent's chosen field list.
    query = {"bool": {"filter": [time_filter], "must": [{
        "query_string": {"query": '"' + args.ioc.replace('"', '') + '"',
                         "fields": ["*"], "lenient": True}
    }]}}
    inventory["ioc_search"] = request("/wazuh-alerts-*,wazuh-archives-*/_search", {
        "size": 1000, "track_total_hits": True, "query": query,
        "sort": [{"timestamp": "asc"}]
    })
    inventory["latest_samples"] = request("/wazuh-alerts-*/_search", {
        "size": 5, "query": {"bool": {"filter": [time_filter]}},
        "sort": [{"timestamp": "desc"}]
    })
    # Independent reference corpus, including unalerted events. Preserve source IDs.
    inventory["corpus"] = []
    page = request("/wazuh-alerts-*,wazuh-archives-*/_search?scroll=1m", {
        "size": 1000, "query": {"bool": {"filter": [time_filter]}},
        "sort": ["_doc"]
    })
    scroll_id = page.get("_scroll_id")
    try:
        while page["hits"]["hits"]:
            inventory["corpus"].extend(page["hits"]["hits"])
            page = request("/_search/scroll", {"scroll": "1m", "scroll_id": scroll_id})
            scroll_id = page.get("_scroll_id", scroll_id)
    finally:
        if scroll_id:
            requests.delete(client.indexer_url + "/_search/scroll", json={"scroll_id": [scroll_id]},
                            auth=client.indexer_auth, verify=client.verify_ssl, timeout=30)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"indices": inventory["indices"],
                      "summary": inventory["summary"],
                      "ioc_matches": inventory["ioc_search"]["hits"]["total"],
                      "exported_events": len(inventory["corpus"])},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
