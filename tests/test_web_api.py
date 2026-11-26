"""Integration boundary checks, independent of live Wazuh/LLM."""
import asyncio
import json
from pathlib import Path
from starlette.testclient import TestClient
from orchestrator import web_api as web


def test_query_reuses_client_and_bounds_scope(monkeypatch):
    recorded = {}
    class Client:
        def __init__(self, cfg):
            recorded['config'] = cfg
            self.query_audit = []
        _time_range = staticmethod(web.WazuhLiveClient._time_range)
        def _query_indexer(self, query):
            recorded['dsl'] = query
            return []
    monkeypatch.setattr(web, 'WazuhLiveClient', Client)
    with TestClient(web.app) as client:
        r = client.post('/web/query', json={'operation':'structured','entityType':'process','params':{'image':'powershell.exe'},'start':'2026-11-13T00:00:00Z','end':'2026-11-14T00:00:00Z','limit':12})
        assert r.status_code == 200
        assert r.json()['events'] == []
        assert recorded['config']['max_events'] == 12
        clauses = recorded['dsl']['query']['bool']['filter']
        assert any('range' in c for c in clauses)
        assert any(c.get('match_phrase', {}).get('data.win.eventdata.image') == 'powershell.exe' for c in clauses)
        bad = client.post('/web/query', json={'operation':'structured','params':{'unknown_field':'value'}})
        assert bad.status_code == 400
        assert client.post('/web/query',json={'limit':9999}).status_code == 400


def test_partial_errors_do_not_remove_other_routes(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    def unavailable(body):
        raise RuntimeError('not connected')
    monkeypatch.setattr(web, 'retrieve', unavailable)
    with TestClient(web.app) as client:
        assert client.post('/web/query',json={}).status_code == 503
        assert client.get('/web/artifacts').json()['items'] == []
        assert client.post('/web/sessions/start',json={}).status_code == 400


def test_artifacts_are_read_only_and_confined(monkeypatch,tmp_path):
    monkeypatch.setattr(web,'REPORTS',tmp_path)
    case=tmp_path/'existing';case.mkdir()
    (case/'html_report_context.json').write_text(json.dumps({'ioc':'example','mode':'wazuh_live','evidence_assessment':{'findings':[]}}))
    (case/'live_case_evidence.json').write_text('[]')
    with TestClient(web.app) as client:
        listing=client.get('/web/artifacts').json()['items']
        assert len(listing)==1
        detail=client.get('/web/artifacts/'+listing[0]['id']).json()
        assert detail['snapshotType']=='artifact'
        assert detail['state']['ioc']=='example'
        assert detail.get('runId') is None
    try:
        web.safe_file(tmp_path.parent/'outside')
        assert False, 'outside reports must be rejected'
    except ValueError:
        pass


def test_session_run_filter_does_not_mix_checkpoints(monkeypatch):
    thread='00000000-0000-0000-0000-000000000001'
    async def fake(path,method='GET',payload=None):
        if '/runs' in path:
            return [{'run_id':'run-new','status':'success'},{'run_id':'run-old','status':'success'}]
        return [{'metadata':{'run_id':'run-new','step':2},'values':{'ioc':'new','status':'NEW'}},
                {'metadata':{'run_id':'run-old','step':1},'values':{'ioc':'old','status':'OLD'}}]
    monkeypatch.setattr(web,'graph_api',fake)
    with TestClient(web.app) as client:
        old=client.get(f'/web/sessions/{thread}?run_id=run-old').json()
        assert old['state']['ioc']=='old'
        assert len(old['execution'])==1
        assert old['runId']=='run-old'
        assert client.get(f'/web/sessions/{thread}?run_id=missing').status_code==404


def test_public_output_redacts_credential_fields():
    result=web.public({'api_key':'sensitive','nested':{'password':'sensitive','timestamp':'original'},'evidence':[{'access_token':'sensitive','id':'source-id'}]})
    assert 'sensitive' not in json.dumps(result)
    assert result['nested']['timestamp']=='original'
    assert result['evidence'][0]['id']=='source-id'


def test_source_projection_covers_unloaded_raw_without_mutating_history(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    directory = tmp_path / 'saved'; directory.mkdir()
    context = directory / 'html_report_context.json'
    raw = directory / 'live_case_evidence.json'
    context.write_text(json.dumps({'evidence_assessment': {'connections': [{'evidence_ref': {'index': 'i', 'id': 'sensor'}}]}}))
    events = [{'_evidence': {'index': 'i', 'id': str(i)}, 'event': {'dataset': 'windows.windows_eventchannel'}} for i in range(500)]
    events.append({'_evidence': {'index': 'i', 'id': 'sensor'}, 'event': {'dataset': 'zeek.conn'}, 'full_log': 'original'})
    events.append({'_evidence': {'index': 'i', 'id': 'firewall'}, 'decoder': {}, 'location': 'receiver', 'full_log': 'Nov 22 13:26:33 filterlog[12]: original'})
    raw.write_text(json.dumps(events))
    originals = {p: p.read_bytes() for p in (context, raw)}
    with TestClient(web.app) as client:
        identifier = web.artifact_id(directory)
        result = client.get('/web/artifacts/' + identifier).json()
    assert len(result['events']) == 500
    assert result['coverage']['totalRaw'] == 502
    assert result['evidenceSources']['i/sensor']['event']['dataset'] == 'zeek.conn'
    assert result['evidenceSources']['i/firewall']['format'] == 'filterlog'
    assert 'full_log' not in result['evidenceSources']['i/firewall']
    assert all(p.read_bytes() == data for p, data in originals.items())


def test_historical_session_never_uses_a_different_runs_source_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    cache = tmp_path / 'live_case_evidence.json'
    cache.write_text(json.dumps([{'_evidence': {'index': 'i', 'id': 'new-event'}, 'event': {'dataset': 'zeek.conn'}}]))
    (tmp_path / 'investigation.json').write_text(json.dumps({'run_id': 'new-run'}))
    async def fake(path, method='GET', payload=None):
        if '/runs' in path:
            return [{'run_id': 'old-run', 'status': 'success'}]
        return [{'metadata': {'run_id': 'old-run'}, 'values': {'wazuh_case_file': str(cache)}}]
    monkeypatch.setattr(web, 'graph_api', fake)
    with TestClient(web.app) as client:
        result = client.get('/web/sessions/00000000-0000-0000-0000-000000000001?run_id=old-run').json()
    assert result['evidenceSources'] == {}


def test_web_reader_preserves_large_existing_report_context(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    path = tmp_path / 'html_report_context.json'
    # Historical contexts legitimately contain full large evidence assessments.
    path.write_text('{"ioc":"original","padding":"' + 'x' * 30_000_001 + '"}')
    result = web.read_json(path)
    assert result['ioc'] == 'original'
    assert len(result['padding']) == 30_000_001


def test_session_saved_provenance_and_serialization_run_off_event_loop(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    cache = tmp_path / 'live_case_evidence.json'
    ref = {'index': 'archive', 'id': 'saved'}
    cache.write_text(json.dumps([{'_evidence': ref, 'event': {'dataset': 'custom.sensor'}}]))
    (tmp_path / 'investigation.json').write_text(json.dumps({'run_id': 'recorded-run'}))
    original = web.safe_file
    calls = []
    def checked(path):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            calls.append(str(path))
        else:
            raise AssertionError('blocking saved file operation on event loop')
        return original(path)
    monkeypatch.setattr(web, 'safe_file', checked)
    async def graph(path, method='GET', payload=None):
        if '/runs' in path:
            return [{'run_id': 'recorded-run', 'status': 'success'}]
        return [{'metadata': {'run_id': 'recorded-run'}, 'values': {'wazuh_case_file': str(cache), 'evidence_assessment': {'findings': [{'detail': 'saved observation', 'evidence_refs': [ref]}]}}}]
    monkeypatch.setattr(web, 'graph_api', graph)
    with TestClient(web.app) as client:
        result = client.get('/web/sessions/00000000-0000-0000-0000-000000000001?run_id=recorded-run')
    assert result.status_code == 200
    assert result.json()['evidenceSources']['archive/saved']['event']['dataset'] == 'custom.sensor'
    assert len(result.json()['assessment']['findings']) == 1
    assert calls


def test_exact_saved_turn_survives_missing_runtime_and_corrupt_context(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    thread = '00000000-0000-0000-0000-000000000001'
    root = tmp_path / 'case'; root.mkdir()
    turn = root / 'turns' / 'second'; turn.mkdir(parents=True)
    for directory, run, status in [(root, 'old', 'completed'), (turn, 'new', 'interrupted')]:
        (directory / 'investigation.json').write_text(json.dumps({'case_id': 'canonical', 'thread_id': thread, 'run_id': run, 'turn_id': run, 'execution_status': status}))
        (directory / 'evidence_assessment.json').write_text(json.dumps({'findings': [{'detail': run}], 'event_count': 1}))
        (directory / 'html_report_context.json').write_text('{broken')
    async def unavailable(*args, **kwargs):
        raise RuntimeError('offline')
    monkeypatch.setattr(web, 'graph_api', unavailable)
    with TestClient(web.app) as client:
        for run, status in [('old', 'completed'), ('new', 'interrupted')]:
            response = client.get(f'/web/sessions/{thread}?run_id={run}')
            assert response.status_code == 200
            result = response.json()
            assert result['identity']['run_id'] == run
            assert result['assessment']['findings'][0]['detail'] == run
            assert result['runStatus'] == status
            assert result['dataOrigin'] == 'saved'
            assert result['availability']['html_report_context.json'] == 'error'
        assert client.get(f'/web/sessions/{thread}?run_id=unknown').status_code == 503


def test_initial_snapshot_uses_metadata_and_one_assessment(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    directory = tmp_path / 'case'; directory.mkdir()
    (directory / 'html_report_context.json').write_text(json.dumps({'ioc': 'original', 'evidence_assessment': {'event_count': 1}, 'triage_context': {'results': ['duplicated']}}))
    (directory / 'evidence_assessment.json').write_text(json.dumps({'event_count': 2, 'findings': []}))
    (directory / 'query_execution_q.json').write_text(json.dumps({'query_id': 'q', 'results': [{'event': {'dataset': 'actual.sensor'}}], 'returned_count': 1}))
    with TestClient(web.app) as client:
        result = client.get('/web/artifacts/' + web.artifact_id(directory)).json()
    assert result['assessment']['event_count'] == 2
    assert 'evidence_assessment' not in result['state']
    assert 'triage_context' not in result['state']
    assert 'results' not in result['queries'][0]
    assert result['queries'][0]['result_sources'][0]['source']['event']['dataset'] == 'actual.sensor'


def test_saved_snapshot_does_not_fetch_checkpoints_until_requested(monkeypatch, tmp_path):
    monkeypatch.setattr(web, 'REPORTS', tmp_path)
    directory=tmp_path/'case';directory.mkdir()
    thread='00000000-0000-0000-0000-000000000001'
    (directory/'investigation.json').write_text(json.dumps({'thread_id':thread,'run_id':'run','execution_status':'completed'}))
    calls=[]
    async def graph(path, method='GET', payload=None):
        calls.append(path)
        if '/runs' in path:return [{'run_id':'run','status':'success'}]
        return [{'metadata':{'run_id':'run','step':2},'values':{'ioc':'runtime'}}]
    monkeypatch.setattr(web,'graph_api',graph)
    with TestClient(web.app) as client:
        base=client.get(f'/web/sessions/{thread}?run_id=run').json()
        assert base['execution']==[] and not any('/history' in p for p in calls)
        trace=client.get(f'/web/sessions/{thread}?run_id=run&include_execution=1').json()
        assert len(trace['execution'])==1 and trace['execution'][0]['step']==2
        assert trace['identity']==base['identity'] and trace['runStatus']=='completed'
