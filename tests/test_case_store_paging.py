import json
from pathlib import Path
from starlette.testclient import TestClient
from orchestrator import case_store, web_api, nodes

def test_metadata_and_streamed_pages_keep_actual_identity_without_result_arrays(tmp_path,monkeypatch):
    monkeypatch.setattr(case_store,'REPORTS',tmp_path)
    d=tmp_path/'case';d.mkdir()
    (d/'investigation.json').write_text(json.dumps({'execution_status':'running','thread_id':'actual-thread','mode':'wazuh_live'}))
    row={'query_id':'actual-query','query':{'query':{'match_all':{}}},'status':'error','returned_count':75,
         'agent_result_count':75,'requests':[],'results':[{'_evidence':{'index':'archive','id':str(i)},'full_log':'body '+str(i)} for i in range(75)],
         'evidence_refs':[{'index':'archive','id':str(i)} for i in range(75)],'run_id':'actual-run','partial':True}
    case_store._write_json_atomic(d/'query_execution_actual-query.json',row)
    meta=case_store.execution_metadata(d/'query_execution_actual-query.json')
    assert meta['run_id']=='actual-run' and 'results' not in meta and meta['partial']
    identifier=case_store.case_id_for(d,root=tmp_path)
    detail=case_store.get_case(identifier,root=tmp_path,include_results=False)
    assert detail['mode']=='wazuh_live'
    assert 'results' not in detail['queries'][0] and len(detail['queries'][0]['evidence_refs'])==75
    with TestClient(web_api.app) as client:
        page=client.get(f'/web/cases/{identifier}/queries/actual-query/results?offset=50&limit=25').json()
        assert len(page['events'])==25 and page['events'][0]['full_log']=='body 50' and page['nextOffset'] is None
        assert page['status']=='error' and page['partial']
        assert client.get(f'/web/cases/{identifier}/queries/absent/results').status_code==404

def test_citation_reads_earlier_turn_evidence_without_siem(tmp_path,monkeypatch):
    monkeypatch.setattr(case_store,'REPORTS',tmp_path)
    d=tmp_path/'case';d.mkdir();(d/'investigation.json').write_text('{}')
    (d/'live_case_evidence.json').write_text(json.dumps([{'_evidence':{'index':'archive','id':'old'},'full_log':'root body'}]))
    turn=d/'turns'/'second';turn.mkdir(parents=True);(turn/'investigation.json').write_text('{}')
    identifier=case_store.case_id_for(d,root=tmp_path)
    with TestClient(web_api.app) as client:
        value=client.get(f'/web/cases/{identifier}/citation?ref=archive/old').json()
    assert value['items'][0]['data']['full_log']=='root body'

def test_early_report_path_refreshes_both_branch_artifacts(tmp_path):
    record=lambda identifier,host:{'_evidence':{'index':'archive','id':identifier},'agent':{'id':host},'full_log':identifier}
    (tmp_path/'live_case_evidence.json').write_text(json.dumps([record('host-event','a')]))
    (tmp_path/'live_wazuh_network.json').write_text(json.dumps([record('network-event','b')]))
    current=nodes._current_case_assessment({'output_dir':str(tmp_path),'evidence_assessment':{'event_count':0}})
    assert current['event_count']==2
    assert {e['value'] for e in current['entities'] if e['field']=='agent.id'}=={'a','b'}


def test_execution_readers_are_format_order_and_bom_independent(tmp_path, monkeypatch):
    import pytest
    rows = [{"text": "brackets [ ] and braces { } and escaped \" quote", "unicode": "Tiếng Việt", "number": i} for i in range(4)]
    # Metadata following arrays includes nested DSL, not merely trailing scalars.
    expected = {"query_id": "q", "query": {"query": {"range": {"soc_time": {"gte": "2026-10-30T18:20:00Z"}}}}, "run_id": "actual", "partial": True}
    record = {"results": rows, "evidence_refs": [], **expected, "requests": [{"body": "not metadata"}]}
    for indent in (None, 2, 4):
        for bom in (False, True):
            path = tmp_path / f"query_execution_{indent}_{bom}.json"
            path.write_text(json.dumps(record, indent=indent, ensure_ascii=False), encoding="utf-8-sig" if bom else "utf-8")
            assert case_store.execution_metadata(path) == {**expected, "result_sources": [{"source": {}, "saved_result_documents": len(rows)}]}
            assert list(case_store.iter_execution_results(path)) == rows
            assert list(case_store.iter_execution_results(path, "evidence_refs")) == []
    empty = tmp_path / "empty.json"
    empty.write_text('{"results":[],"query_id":"empty"}')
    assert list(case_store.iter_execution_results(empty)) == []
    assert case_store.execution_metadata(empty) == {"query_id": "empty", "result_sources": []}
    # Streaming remains independent of JSON formatting and record size.
    assert list(case_store.iter_execution_results(path)) == rows
    broken = tmp_path / "broken.json"
    broken.write_text('{"results":[{"unfinished":')
    assert case_store.execution_metadata(broken) is None
    with pytest.raises(ValueError):
        list(case_store.iter_execution_results(broken))


def test_saved_pages_resolve_own_turn_with_empty_root_and_large_chunk_value(tmp_path):
    d = tmp_path / "case"; d.mkdir()
    (d / "investigation.json").write_text('{}')
    case_store._write_json_atomic(d / "query_execution_root.json", {"query_id": "root", "results": []})
    turn = d / "turns" / "second"; turn.mkdir(parents=True)
    (turn / "investigation.json").write_text('{}')
    rows = [{"full_log": "x" * 70000, "id": i} for i in range(3)]
    case_store._write_json_atomic(turn / "query_execution_turn.json", {"results": rows, "query_id": "turn", "agent_result_count": 3, "status": "completed"})
    identifier = case_store.case_id_for(d, root=tmp_path)
    page = case_store.query_results(identifier, "turn", offset=1, limit=1, root=tmp_path)
    assert page["events"] == rows[1:2] and page["nextOffset"] == 2
    assert page["turn_directory"].replace("\\", "/") == "turns/second"
    assert case_store.query_results(identifier, "root", root=tmp_path)["events"] == []


def test_full_qa_execution_reader_does_not_inherit_generic_json_size_ceiling(tmp_path,monkeypatch):
    record={"query_id":"q","results":[{"_evidence":{"index":"archive","id":"raw"},"full_log":"preserved"}],"requests":[],"evidence_refs":[],"aggregations":{"count":{"value":1}}}
    case_store._write_json_atomic(tmp_path/'query_execution_q.json',record)
    assert case_store.execution_record(tmp_path/'query_execution_q.json')==record
    assert case_store._queries(tmp_path,{})==[record]
    from orchestrator.case_qa import build_bundle,_rows
    rows=_rows(build_bundle(tmp_path))
    assert any(row['kind']=='event' and row['data']['full_log']=='preserved' for row in rows)


def test_saved_aggregate_result_is_not_presented_as_empty_event_search(tmp_path,monkeypatch):
    monkeypatch.setattr(case_store,'REPORTS',tmp_path)
    d=tmp_path/'case';d.mkdir();(d/'investigation.json').write_text('{}')
    row={"query_id":"aggregate","query":{"size":0,"aggs":{"observed":{"terms":{"field":"agent.id"}}}},"results":[],"agent_result_count":0,"total_candidates":13,"status":"completed","aggregations":{"observed":{"buckets":[{"key":"actual-owner","doc_count":13}]}}}
    case_store._write_json_atomic(d/'query_execution_aggregate.json',row)
    identifier=case_store.case_id_for(d,root=tmp_path)
    with TestClient(web_api.app) as client:
        page=client.get(f'/web/cases/{identifier}/queries/aggregate/results').json()
    assert page['events']==[] and page['total_candidates']==13
    assert page['aggregations']==row['aggregations'] and page['status']=='completed'
    assert 'aggregations' not in case_store.execution_metadata(d/'query_execution_aggregate.json')
