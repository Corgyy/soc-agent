"""Saved Case performance regressions without external calls."""
import asyncio
import json

from orchestrator import case_store, web_api


def test_metadata_collects_all_refs_in_one_pass(tmp_path, monkeypatch):
    path = tmp_path / 'query_execution_q.json'
    refs = [{'index': 'archive', 'id': str(i)} for i in range(150)]
    rows = [{'id': str(i), 'full_log': 'x' * 70000} for i in range(3)]
    path.write_text(json.dumps({'results': rows, 'query_id': 'q', 'evidence_refs': refs}), encoding='utf-8')
    original = case_store._execution_fields
    reads = []
    def counted(*args):
        reads.append(args[0])
        yield from original(*args)
    monkeypatch.setattr(case_store, '_execution_fields', counted)
    result = case_store._queries(tmp_path, {}, metadata_only=True, include_refs=True)
    assert result[0]['evidence_refs'] == refs
    assert 'results' not in result[0]
    assert reads == [path]
    assert list(case_store.iter_execution_results(path)) == rows


def test_terminal_case_does_not_depend_on_runtime_but_active_case_does(monkeypatch):
    calls = []
    async def runtime(path):
        calls.append(path)
        return {'status': 'running'}
    monkeypatch.setattr(web_api, 'graph_api', runtime)
    identity = {'thread_id': '00000000-0000-0000-0000-000000000001',
                'run_id': '00000000-0000-0000-0000-000000000002'}
    assert asyncio.run(web_api._recorded_runtime({**identity, 'execution_status': 'completed'})) == {}
    assert calls == []
    assert asyncio.run(web_api._recorded_runtime({**identity, 'execution_status': 'running'})) == {'runtime_status': 'running'}
    assert len(calls) == 1
