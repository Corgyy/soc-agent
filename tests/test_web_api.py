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
