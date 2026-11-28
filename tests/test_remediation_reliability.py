"""P02 acceptance: mock providers/transports only, no live operations."""
import json
import pytest
from orchestrator import case_qa, nodes, llm, wazuh_api_client as api
from orchestrator.evidence import normalize_event, assess_evidence


def event(identifier='one'):
    return normalize_event({'_index':'archive', '_id':identifier, '_source':{
        'timestamp':'2026-11-01T00:00:00Z', 'agent':{'id':'007','ip':'192.0.2.8'},
        'data':{'srcip':'198.51.100.5','dstip':'192.0.2.8'}, 'full_log':'received body'}})


@pytest.mark.parametrize('refs', [['archive/one'], [{'index':'archive','id':'one'}],
    [None, {'bad':'ref'}, 'archive/one', {'index':'other','id':'one'}]])
def test_reader_normalizes_without_cross_source_match(refs):
    rows = [{'kind':'event','refs':[r], 'data':r} for r in ['archive/one','other/one','archive/two']]
    page = case_qa.read_saved_rows(rows, {'refs':refs})
    assert page['total'] == (2 if len(refs) == 4 else 1)
    assert all(r['data'] in ['archive/one','other/one'] for r in page['rows'])


@pytest.mark.parametrize('refs', [[None], [{}], [7], 'archive/one'])
def test_invalid_refs_fail_explicitly(refs):
    with pytest.raises(ValueError, match='refs'):
        case_qa.read_saved_rows([], {'refs':refs})


def test_null_refs_and_planner_object_integration():
    assert case_qa.read_saved_rows([], {'refs':None})['total'] == 0
    page = nodes._read_planner_evidence([event()], [], {'refs':[{'index':'archive','id':'one'}]})
    assert page['rows'][0]['data']['full_log'] == 'received body'


@pytest.mark.parametrize('error_kind', ['json','truncated'])
def test_always_invalid_provider_stops_preserving_prior_findings(monkeypatch, tmp_path, error_kind):
    monkeypatch.setattr(api.WazuhLiveClient, 'discover_sources', lambda *a: {'sources':[]})
    calls=[]
    class LengthFinishReasonError(Exception):
        pass
    def provider(context):
        calls.append(context)
        if len(calls) == 1:
            return {'findings':[{'id':'F1','detail':'observed body','evidence_refs':[{'index':'archive','id':'one'}]}],
                    'read_saved':{'refs':['archive/one']}}
        if error_kind == 'json':
            raise json.JSONDecodeError('invalid','bad',0)
        raise LengthFinishReasonError('truncated')
    monkeypatch.setattr(llm,'generate_investigation_followup',provider)
    records=[event()]
    _,_,_,findings = nodes._investigate_evidence_leads({'output_dir':str(tmp_path)},records,assess_evidence(records))
    assert len(calls) == 4 and findings[0]['id']=='F1'
    saved=json.loads((tmp_path/'investigation_leads.json').read_text())
    assert saved['stop_reason'] and saved['agent_findings'][0]['id']=='F1'


def test_planner_repeated_read_is_bounded(monkeypatch,tmp_path):
    monkeypatch.setattr(api.WazuhLiveClient,'discover_sources',lambda *a: {'sources':[]})
    calls=[]
    def provider(context):
        calls.append(context)
        return {'read_saved':{'refs':[{'index':'archive','id':'one'}]}}
    monkeypatch.setattr(llm,'generate_investigation_followup',provider)
    nodes._investigate_evidence_leads({'output_dir':str(tmp_path)},[event()],{})
    assert len(calls)==3
    assert 'without progress' in json.loads((tmp_path/'investigation_leads.json').read_text())['stop_reason']


def test_qa_repeated_page_retains_saved_evidence(tmp_path):
    (tmp_path/'live_case_evidence.json').write_text(json.dumps([event()]))
    calls=[]
    def provider(prompt):
        calls.append(prompt)
        return json.dumps({'read':[{'kinds':['event'],'refs':['archive/one']}]})
    response=case_qa.answer_question(tmp_path,'Explain saved body',llm_call=provider)
    assert len(calls)==2
    assert response['citations'] and any('without progress' in item for item in response['missing'])


@pytest.mark.parametrize('method', ['search_alerts_by_ioc','enrich_endpoint_telemetry','search_network_events'])
def test_partial_collectors_keep_received_docs_and_error_audit(monkeypatch,tmp_path,method):
    client=api.WazuhLiveClient({'max_events':10})
    client.audit_directory=str(tmp_path)
    calls=[]
    class Response:
        status_code=200
        def json(self):
            return {'_scroll_id':'saved-scroll','hits':{'total':{'value':2},'hits':[
                {'_index':'archive','_id':'one','_source':event()}]}}
    def post(*args,**kwargs):
        calls.append(1)
        if len(calls)==1:
            return Response()
        raise TimeoutError('private connection detail')
    monkeypatch.setattr(api.requests,'post',post)
    monkeypatch.setattr(api.requests,'delete',lambda *a,**k:None)
    rows=nodes._live_search(client,method,'198.51.100.5')
    assert rows and rows[0]['full_log']=='received body'
    assert client.last_query['partial'] and client.last_query['status']=='error'
    assert client.last_search['status']=='error'
    assert 'private connection' not in json.dumps(client.last_query)


def test_timeout_payload_preserves_same_page_hits(monkeypatch,tmp_path):
    client=api.WazuhLiveClient()
    client.audit_directory=str(tmp_path)
    class Response:
        status_code=200
        def json(self):
            return {'timed_out':True,'hits':{'total':1,'hits':[
                {'_index':'archive','_id':'one','_source':{'full_log':'retained'}}]}}
    monkeypatch.setattr(api.requests,'post',lambda *a,**k:Response())
    with pytest.raises(api.WazuhQueryError):
        client._query_indexer({'query':{'match_all':{}}})
    assert client.last_query['partial']
    assert client.last_query['results'][0]['full_log']=='retained'


@pytest.mark.parametrize('node,method', [('triage_node','search_alerts_by_time_window'),
    ('host_node','enrich_endpoint_telemetry'), ('network_node','search_network_events')])
def test_partial_reaches_each_analysis_path(monkeypatch,tmp_path,node,method):
    client=api.WazuhLiveClient()
    client.audit_directory=str(tmp_path)
    monkeypatch.setattr(api,'WazuhLiveClient',lambda:client)
    def failed(*a,**k):
        client.last_query={'query_id':'partial-query','status':'error','partial':True,
                           'results':[event()], 'error':'TimeoutError'}
        client.query_audit.append(client.last_query)
        client._save_query(client.last_query)
        raise api.WazuhQueryError('timeout')
    monkeypatch.setattr(client,method,failed)
    monkeypatch.setattr(nodes,'generate_initial_hypothesis_with_llm',lambda **k:{})
    monkeypatch.setattr(nodes,'run_alert_triage',lambda **k:{'timeline':{}})
    monkeypatch.setattr(nodes,'run_log_collector',lambda **k:{})
    monkeypatch.setattr(nodes,'run_network_analyzer',lambda **k:{})
    state={'ioc':'198.51.100.5','attacker_ip':'198.51.100.5','victim_ip':'192.0.2.8',
           'mode':'wazuh_live','output_dir':str(tmp_path),
           'start_time':'2026-11-01T00:00:00Z','end_time':'2026-11-01T01:00:00Z'}
    result=getattr(nodes,node)(state)
    artifact={'triage_node':'live_case_evidence.json','host_node':'live_wazuh_sysmon.json',
              'network_node':'live_wazuh_network.json'}[node]
    assert json.loads((tmp_path/artifact).read_text())[0]['full_log']=='received body'
    assert nodes._current_case_assessment({'output_dir':str(tmp_path)}) is not None
    if node=='triage_node':
        assert result['wazuh_search']['status']=='error'
        assert result['wazuh_search']['partial']


def test_raw_fallback_failure_cannot_be_reported_as_zero_matches(monkeypatch,tmp_path):
    client=api.WazuhLiveClient()
    monkeypatch.setattr(api,'WazuhLiveClient',lambda:client)
    monkeypatch.setattr(client,'search_alerts_by_time_window',lambda *a,**k:[])
    def failed(*a,**k):
        client.last_query={'query_id':'fallback-error','status':'error','results':[]}
        client.query_audit.append(client.last_query)
        raise api.WazuhQueryError('unavailable')
    monkeypatch.setattr(client,'search_network_events',failed)
    monkeypatch.setattr(nodes,'generate_initial_hypothesis_with_llm',lambda **k:{})
    result=nodes.triage_node({'ioc':'198.51.100.5','mode':'wazuh_live','output_dir':str(tmp_path),
        'start_time':'2026-11-01T00:00:00Z','end_time':'2026-11-01T01:00:00Z'})
    assert result['wazuh_search']['status']=='error'
    assert result['wazuh_search']['failed_query_ids']==['fallback-error']
