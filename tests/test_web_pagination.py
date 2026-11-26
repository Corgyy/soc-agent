import json
from datetime import datetime
from starlette.testclient import TestClient
from orchestrator import web_api as web
from orchestrator import web_query as query


def test_direct_search_reuses_existing_replay_exclusion_and_records_actual_dsl(monkeypatch):
    from orchestrator.wazuh_api_client import WazuhLiveClient
    client = WazuhLiveClient({'replay_location_prefix': 'soc-replay/', 'include_replay': False})
    monkeypatch.delenv('WAZUH_INCLUDE_REPLAY', raising=False)
    calls = []
    class Response:
        status_code = 200
        def json(self):
            return {'hits': {'hits': []}}
    monkeypatch.setattr(query.requests, 'request', lambda *a, **k: calls.append(k['json']) or Response())
    dsl = {'size': 0, 'query': {'bool': {'filter': []}}}
    query.indexer(client, '/wazuh-alerts-*/_search', dsl)
    assert 'soc-replay/' in json.dumps(calls[0])
    assert dsl == calls[0]  # same actual request is displayed in the query trace
    scroll = {'scroll': '5m', 'scroll_id': 'actual-scroll'}
    query.indexer(client, '/_search/scroll', scroll)
    assert calls[-1] == scroll and 'query' not in scroll


def test_windows_are_half_open_and_never_exceed_14_days():
    spans = query.windows('2026-10-01T00:00:00Z', '2026-11-01T00:00:00Z')
    assert len(spans) == 3
    assert [s[2] for s in spans] == [False, False, True]
    for i, (start, end, _) in enumerate(spans):
        assert (datetime.fromisoformat(end)-datetime.fromisoformat(start)).days <= 14
        if i:
            assert spans[i-1][1] == start


def test_scroll_continuation_preserves_source_ids_and_scope(monkeypatch):
    monkeypatch.setattr(query, 'summary', lambda body: {'start':'2026-11-01T00:00:00Z','end':'2026-11-02T00:00:00Z','totalMatching':3,'totalAvailable':3})
    calls = []
    def indexer(client, path, body, method='POST'):
        if method == 'DELETE':
            return {}
        calls.append((path,body))
        hits = [1,2] if len(calls)==1 else [3] if len(calls)==2 else []
        return {'_scroll_id':'snapshot', 'hits':{'hits':[{'_index':'wazuh-alerts-real','_id':str(i),'_source':{'timestamp':'2026-11-01T00:00:00Z'}} for i in hits]}}
    monkeypatch.setattr(query,'indexer',indexer)
    body={'range':'all','source':'alerts','limit':2}
    first=query.page(body)
    assert first['coverage']['loaded']==2 and first['nextCursor']
    second=query.page({**body,'cursor':first['nextCursor']})
    assert second['coverage']['loaded']==3 and second['nextCursor']
    last=query.page({**body,'cursor':second['nextCursor']})
    assert last['coverage']['complete'] and last['nextCursor'] is None
    ids=[event['_evidence']['id'] for event in first['events']+second['events']]
    assert ids==['1','2','3']
    try:
        query.page({**body,'source':'archives','cursor':first['nextCursor']})
        assert False
    except ValueError:
        pass


def test_full_artifact_search_and_export_beyond_old_preview(monkeypatch,tmp_path):
    monkeypatch.setattr(web,'REPORTS',tmp_path)
    directory=tmp_path/'large';directory.mkdir()
    (directory/'html_report_context.json').write_text('{}')
    events=[{'_evidence':{'index':'real','id':str(i)},'message':'last-match' if i==1002 else 'other'} for i in range(1003)]
    (directory/'live_case_evidence.json').write_text(json.dumps(events))
    identifier=web.artifact_id(directory)
    with TestClient(web.app) as client:
        snapshot=client.get('/web/artifacts/'+identifier).json()
        assert snapshot['coverage']['totalRaw']==1003
        assert len(snapshot['events'])==500
        batch=client.get(f'/web/artifacts/{identifier}/events?offset=1000&limit=10').json()
        assert len(batch['events'])==3 and batch['nextOffset'] is None
        match=client.get(f'/web/artifacts/{identifier}/events?search=last-match').json()
        assert match['totalMatching']==1 and match['events'][0]['_evidence']['id']=='1002'
        lines=client.get(f'/web/artifacts/{identifier}/export').text.strip().splitlines()
        assert len(lines)==1004 and json.loads(lines[-1])['_export']['complete']


def test_public_hides_private_prompts_and_reasoning():
    assert 'sensitive' not in json.dumps(web.public({'system_prompt':'sensitive','private_reasoning':'sensitive','chain_of_thought':'sensitive'}))


def test_nl_provider_failure_leaves_structured_engine_available(monkeypatch):
    from orchestrator import web_query_agent as agent
    monkeypatch.setattr(agent,'get_deepseek_llm',lambda:None)
    monkeypatch.setattr(query,'page',lambda body:{'events':[],'coverage':{'complete':True}})
    with TestClient(web.app) as client:
        assert client.post('/web/query/natural',json={'question':'Find alerts'}).status_code==503
        assert client.post('/web/query/page',json={}).status_code==200


def test_lists_and_run_history_continue_past_former_caps(monkeypatch):
    thread='00000000-0000-0000-0000-000000000001'
    async def graph(path,method='GET',payload=None):
        if path=='/threads/search':
            return [{'thread_id':str(i),'values':{'ioc':f'host-{i}'}} for i in range(payload['offset'],min(payload['offset']+100,121))]
        if '/runs?' in path:
            offset=int(path.split('offset=')[1])
            return [{'run_id':f'run-{i}','status':'success'} for i in range(offset,min(offset+100,131))]
        offset=int((payload.get('before') or {}).get('checkpoint_id','0'))
        return [{'metadata':{'run_id':'run-130','step':i},'checkpoint':{'checkpoint_id':str(i+1)},'values':{'ioc':'correct-run'}} for i in range(offset,min(offset+100,205))]
    monkeypatch.setattr(web,'graph_api',graph)
    with TestClient(web.app) as client:
        assert len(client.get('/web/sessions').json()['items'])==121
        detail=client.get(f'/web/sessions/{thread}?run_id=run-130').json()
        assert len(detail['runs'])==131
        assert len(detail['execution'])==205
        assert detail['state']['ioc']=='correct-run'
        assert detail['runId']=='run-130'


def test_nl_reuses_slots_and_only_cites_returned_references(monkeypatch):
    from orchestrator import web_query_agent as agent
    class Model:
        request_timeout=0
        max_retries=0
    monkeypatch.setattr(agent,'get_deepseek_llm',lambda:Model())
    responses=iter([{'entityType':'network','params':{},'filters':{},'intent':'count'}, {'answer':'Observed [wazuh-alerts-real/id-1]; wrong [wazuh-alerts-fake/made-up]','followUps':[]}])
    monkeypatch.setattr(agent,'model_json',lambda *args:next(responses))
    monkeypatch.setattr(agent,'page',lambda spec:{'events':[{'_evidence':{'index':'wazuh-alerts-real','id':'id-1'}}], 'coverage':{'totalMatching':1,'complete':True}})
    result=agent.natural_query({'question':'Count alerts','range':'all','source':'alerts'})
    assert result['querySpec']['params']=={}
    assert 'wazuh-alerts-real/id-1' in result['answer']
    assert 'made-up' not in result['answer']
    assert len(result['answerReferences'])==1


def test_group_coverage_is_independent_of_loaded_record_pages(monkeypatch):
    def indexer(client,path,body,method='POST'):
        aggs={'first':{'value_as_string':'2026-11-01T00:00:00Z'},'last':{'value_as_string':'2026-11-02T00:00:00Z'}}
        if 'groups' in body.get('aggs',{}):
            aggs['groups']={'buckets':[{'key':{'value':'192.0.2.1'},'doc_count':1026}], 'after_key':{'value':'192.0.2.1'}}
        return {'hits':{'total':{'value':1026,'relation':'eq'}},'aggregations':aggs}
    monkeypatch.setattr(query,'indexer',indexer)
    result=query.summary({'source':'all','range':'all','groupBy':'source_ip'})
    assert result['groupsComplete'] and result['groupCount']==1
    assert result['groupCursor'] is None
    assert result['groups'][0]['count']==result['totalMatching']==1026


def test_provider_json_mode_is_explicit_and_rejects_non_objects():
    from orchestrator import web_query_agent as agent
    from types import SimpleNamespace
    class Model:
        content='{"answer":"source-backed text"}'
        def bind(self,**kwargs):
            assert kwargs=={'response_format':{'type':'json_object'}}
            return self
        def invoke(self,messages):
            return SimpleNamespace(content=self.content)
    model=Model()
    assert agent.model_json(model,'Return JSON',{})['answer']=='source-backed text'
    model.content='[]'
    try:
        agent.model_json(model,'Return JSON',{})
        assert False
    except ValueError:
        pass
