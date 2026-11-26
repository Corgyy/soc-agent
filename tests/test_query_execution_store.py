"""Execution records remain readable through errors, retries and parallel clients."""
import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from orchestrator import wazuh_api_client as module
from orchestrator.case_store import _queries, list_cases


class Response:
    status_code = 200
    def __init__(self, hits=None, scroll=None, total=0):
        self.payload = {"hits": {"hits": hits or [], "total": {"value": total}}}
        if scroll:
            self.payload["_scroll_id"] = scroll
    def json(self):
        return self.payload


def client_at(path):
    client = module.WazuhLiveClient({"max_events": 2})
    client.audit_directory = str(path)
    return client


def test_running_retry_empty_and_exact_request(monkeypatch, tmp_path):
    client = client_at(tmp_path)
    def post(*args, **kwargs):
        saved = _queries(tmp_path, {})
        assert saved[-1]["status"] == "searching"
        assert saved[-1]["query"] == kwargs["json"]
        assert saved[-1]["requests"][0]["body"] == kwargs["json"]
        return Response()
    monkeypatch.setattr(module.requests, "post", post)
    dsl = {"size": 100, "query": {"match_all": {}}}
    assert client._query_indexer(dsl) == []
    assert client._query_indexer(dsl) == []
    rows = _queries(tmp_path, {"query_history": client.query_audit})
    assert len(rows) == 2
    assert len({row["query_id"] for row in rows}) == 2
    assert all(row["returned_count"] == 0 and row["status"] == "completed" for row in rows)
    assert dsl["size"] == 100 and "track_total_hits" not in dsl
    assert list_cases(root=tmp_path.parent)  # discover while only query artifacts exist


def test_error_after_page_retains_partial_results(monkeypatch, tmp_path):
    client = client_at(tmp_path)
    calls = []
    def post(*args, **kwargs):
        calls.append(kwargs["json"])
        if len(calls) == 1:
            return Response([{"_index": "wazuh-archives-test", "_id": "event-a",
                              "_source": {"timestamp": "2026-11-01T00:00:00Z"}}], "scroll", 3)
        raise OSError("private connection details")
    monkeypatch.setattr(module.requests, "post", post)
    monkeypatch.setattr(module.requests, "delete", lambda *a, **k: None)
    with pytest.raises(module.WazuhQueryError):
        client._query_indexer({"size": 1, "query": {"match_all": {}}})
    row = _queries(tmp_path, {})[0]
    assert row["status"] == "error" and row["partial"]
    assert row["results"][0]["_evidence"]["id"] == "event-a"
    assert row["returned_count"] == 1 and len(row["requests"]) == 2
    assert "private connection" not in json.dumps(row)


def test_parallel_clients_do_not_overwrite_each_other(monkeypatch, tmp_path):
    monkeypatch.setattr(module.requests, "post", lambda *a, **k: Response())
    def run(_):
        return client_at(tmp_path)._query_indexer({"query": {"match_all": {}}})
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(run, range(8)))
    assert len(_queries(tmp_path, {})) == 8
    assert not list(tmp_path.glob(".case.*"))


def test_missing_requests_is_recorded(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "requests", None)
    with pytest.raises(module.WazuhQueryError):
        client_at(tmp_path)._query_indexer({"query": {"match_all": {}}})
    assert _queries(tmp_path, {})[0]["status"] == "error"


def test_audit_keeps_every_source_reference_after_normalization(monkeypatch, tmp_path):
    client = client_at(tmp_path)
    client.cfg['max_events'] = 10
    hits = [{'_index': 'wazuh-archives-test', '_id': str(i),
             '_source': {'timestamp': '2026-11-01T00:00:00Z', 'full_log': 'same event'}} for i in range(2)]
    monkeypatch.setattr(module.requests, 'post', lambda *a, **k: Response(hits, total=2))
    client._query_indexer({'size': 10, 'query': {'match_all': {}}})
    row = _queries(tmp_path, {})[0]
    assert {ref['id'] for ref in row['evidence_refs']} == {'0', '1'}
    assert row['agent_result_count'] == len(row['results'])


def test_absent_source_is_distinct_from_zero_hits(monkeypatch, tmp_path):
    response = Response()
    response.payload['_shards'] = {'total': 0, 'failed': 0}
    monkeypatch.setattr(module.requests, 'post', lambda *a, **k: response)
    with pytest.raises(module.WazuhQueryError, match='No available index'):
        client_at(tmp_path)._query_indexer({'query': {'match_all': {}}})
    row = _queries(tmp_path, {})[0]
    assert row['source_status'] == 'unavailable' and row['status'] == 'error'
    assert row['purpose']
