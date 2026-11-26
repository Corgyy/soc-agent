import json
from orchestrator import wazuh_api_client as module, nodes, llm
from orchestrator.evidence import normalize_event, assess_evidence, aggregate_findings

def test_aggregate_preserves_every_observation_and_separate_owner():
    events = [normalize_event({'_index':'archive','_id':str(i),'_source':{
        'timestamp':f'2026-01-01T00:00:0{i}Z','agent':{'id':host,'ip':host},
        'rule':{'id':'rule','level':7,'mitre':{'id':['T0001']},'description':'Repeated observation'},'data':{}}})
        for i,host in enumerate(['host-a','host-a','host-b'])]
    result=assess_evidence(events)
    findings=[f for f in result['findings'] if f['kind']=='siem_mitre_detection']
    assert len(findings)==2
    assert sum(f['occurrence_count'] for f in findings)==3
    assert {r['id'] for f in findings for r in f['evidence_refs']}=={'0','1','2'}
    assert sum(len(f['observations']) for f in findings)==3
    assert aggregate_findings(findings)==findings

def test_aggregate_response_is_saved_without_scroll(monkeypatch,tmp_path):
    client=module.WazuhLiveClient();client.audit_directory=str(tmp_path)
    class Response:
        status_code=200
        def json(self):return {'hits':{'total':{'value':100},'hits':[]},'aggregations':{'count':{'value':100}}}
    requests=[]
    monkeypatch.setattr(module.requests,'post',lambda url,**kw: requests.append((url,kw)) or Response())
    client._query_indexer({'size':0,'aggs':{'count':{'value_count':{'field':'agent.id'}}}})
    assert 'scroll=' not in requests[0][0]
    assert client.last_query['aggregations']['count']['value']==100
    assert json.loads(next(tmp_path.glob('query_execution_*.json')).read_text())['aggregations']

def test_source_catalog_paginates_all_buckets(monkeypatch):
    client=module.WazuhLiveClient()
    class Response:
        def raise_for_status(self):pass
        def json(self):return {'fields':{'event.dataset':{'keyword':{'searchable':True,'aggregatable':True}}}}
    monkeypatch.setattr(module.requests,'get',lambda *a,**k:Response())
    calls=[]
    def search(query,index_pattern=None):
        calls.append(query)
        client.last_query={'query_id':str(len(calls)),'aggregations':{'sources':{'buckets':[
            {'key':{'event.dataset':str(len(calls))},'doc_count':1}],**({'after_key':{'event.dataset':'1'}} if len(calls)==1 else {})}}}
        return []
    monkeypatch.setattr(client,'_query_indexer',search)
    result=client.discover_sources({'gte':'2026-01-01T00:00:00Z','lte':'2026-01-02T00:00:00Z'})
    assert len(result['sources'])==2 and result['status']=='completed'
    assert calls[1]['aggs']['sources']['composite']['after']=={'event.dataset':'1'}

def test_fresh_same_source_results_and_aggregations_reach_model(monkeypatch,tmp_path):
    client=module.WazuhLiveClient()
    monkeypatch.setattr(module,'WazuhLiveClient',lambda:client)
    monkeypatch.setattr(client,'discover_sources',lambda scope:{'sources':[],'status':'completed'})
    seed=normalize_event({'_index':'archive','_id':'seed','_source':{'data':{},'agent':{'id':'a'}}})
    new=normalize_event({'_index':'archive','_id':'new','_source':{'data':{'user':'new-user'},'agent':{'id':'b'}}})
    contexts=[]
    def planner(context):
        contexts.append(context)
        return {'leads':[{'id':'L','status':'open'}], 'next_query':{'query':{'query':{'match_all':{}}},'lead_id':'L'} if len(contexts)==1 else None}
    monkeypatch.setattr(llm,'generate_investigation_followup',planner)
    def search(*a,**k):
        client.last_query={'query_id':'new-query','results':[new],'aggregations':{'x':{'value':3}}}
        return [new]
    monkeypatch.setattr(client,'_query_indexer',search)
    _,_,leads,_=nodes._investigate_evidence_leads({'output_dir':str(tmp_path)},[seed],assess_evidence([seed]))
    assert contexts[-1]['last_outcome']['result_records'][0]['_evidence']['id']=='new'
    assert contexts[-1]['last_outcome']['aggregations']['x']['value']==3
    assert any(e['value']=='new-user' for e in contexts[-1]['entities'])
    assert leads[0]['query_ids']==['new-query']



def test_adjacent_json_updates_preserve_leads_findings_and_next_query():
    value=llm._parse_investigation_update('{"leads":[{"id":"L1"}],"findings":[]}\n{"leads":[{"id":"L2"}],"next_query":{"query":{"size":0}}}')
    assert [lead['id'] for lead in value['leads']]==['L1','L2']
    assert value['next_query']['query']['size']==0
    assert value['response_format_note']


def test_reused_wazuh_id_cannot_merge_distinct_log_bodies_or_hosts():
    from orchestrator.evidence import deduplicate
    def record(index,doc,host,body):
        return {'_index':index,'_id':doc,'_source':{'id':'shared-batch-id',
            'timestamp':'2026-01-01T00:00:00Z','agent':{'id':host},'full_log':body}}
    records=[record('alerts','a','host-a','queue Q: client=peer'),
             record('archives','b','host-a','queue Q: client=peer'),
             record('archives','c','host-a','queue Q: status=sent'),
             record('archives','d','host-b','queue Q: client=peer')]
    events=deduplicate(records)
    assert len(events)==3
    client=next(e for e in events if e['agent']['id']=='host-a' and 'client' in e['full_log'])
    assert {r['id'] for r in client['_evidence_sources']}=={'a','b'}
    delivery=next(e for e in events if 'sent' in e['full_log'])
    assert [r['id'] for r in delivery['_evidence_sources']]==['c']


def test_same_source_raw_lifecycle_shapes_are_not_hidden_by_sampling():
    records=[normalize_event({'_index':'archive','_id':str(i),'_source':{
        'timestamp':f'2026-01-01T00:00:0{i}Z','agent':{'id':'a'},
        'predecoder':{'program_name':'service/worker'},'full_log':body}})
        for i,body in enumerate(['connect', 'Q1: client=peer', 'disconnect'])]
    groups=nodes._source_result_samples(records)
    assert any('client=peer' in group['first']['full_log'] for group in groups)


def test_planner_compaction_retains_unknown_json_windows_system_and_invalid_json():
    from orchestrator.nodes import _planner_record
    original = {"_index": "arbitrary", "_id": "event", "full_log": json.dumps({"opaque": {"session": "new-value"}, "win": {"system": {"computer": "observed-host", "channel": "provider-channel", "message": "details absent from eventdata"}, "eventdata": {"customEvidence": "keep"}, "userData": {"providerField": "also keep"}}})}
    compact = _planner_record(original)
    assert compact["data"]["opaque"]["session"] == "new-value"
    assert compact["data"]["windows_system"]["computer"] == "observed-host"
    assert compact["data"]["windows_system"]["message"] == "details absent from eventdata"
    assert compact["data"]["windows_extra"]["customEvidence"] == "keep"
    assert compact["data"]["windows_userData"]["providerField"] == "also keep"
    assert compact["evidence_ref"] == {"index": "arbitrary", "id": "event"}
    assert _planner_record({"full_log": "{malformed but useful payload"})["full_log"] == "{malformed but useful payload"


def test_planner_can_read_middle_unsampled_entity_and_full_raw_without_siem(monkeypatch,tmp_path):
    client=module.WazuhLiveClient()
    monkeypatch.setattr(module,'WazuhLiveClient',lambda:client)
    monkeypatch.setattr(client,'discover_sources',lambda scope:{'sources':[],'status':'completed'})
    monkeypatch.setattr(client,'_query_indexer',lambda *a,**k: (_ for _ in ()).throw(AssertionError('Saved read must not query SIEM')))
    records=[normalize_event({'_index':'archive','_id':str(i),'data':{'CommandLine':command},'full_log':'x'*2000}) for i,command in enumerate(['first','middle evidence','last'])]
    contexts=[]
    def planner(context):
        contexts.append(context)
        if len(contexts)==1:
            return {'read_saved':{'collection':'entities','field':'data.CommandLine','offset':1,'page_size':1}}
        if len(contexts)==2:
            assert context['last_outcome']['rows'][0]['data']['value']=='middle evidence'
            return {'read_saved':{'collection':'records','refs':['archive/1']}}
        assert context['last_outcome']['rows'][0]['data']['full_log']=='x'*2000
        return {'next_query':None,'stop_reason':'Saved reads resolved context gap'}
    monkeypatch.setattr(llm,'generate_investigation_followup',planner)
    nodes._investigate_evidence_leads({'output_dir':str(tmp_path)},records,assess_evidence(records))
    previews=[e for e in contexts[0]['entities'] if e['field']=='data.CommandLine']
    assert {e['value'] for e in previews}=={'first','last'} and previews[0]['value_count']==3
    assert len(contexts)==3


def test_keyword_diagnostics_expose_saved_fragment_matches_without_rewriting_query():
    from copy import deepcopy
    from orchestrator.wazuh_api_client import query_field_diagnostics
    query={"query":{"bool":{"should":[{"match_phrase":{"data.path":"binary.bin"}},{"term":{"unknown.field":"value"}}]}}}
    original=deepcopy(query)
    records=[{"data":{"path":"C:/observed/binary.bin"},"_evidence":{"index":"archive","id":"proof"}}]
    rows=query_field_diagnostics(query,{"data.path":{"keyword":{"searchable":True}}},records)
    assert rows[0]["mapped_types"]==["keyword"] and rows[0]["saved_substring_match_count"]==1
    assert rows[0]["saved_value_examples"][0]["value"]=="C:/observed/binary.bin"
    assert "whole indexed value" in rows[0]["semantics"]
    assert rows[1]["mapping_status"]=="not_in_discovered_mapping"
    assert query==original


def test_planner_time_provenance_retains_ingest_and_source_clock_skew():
    record=normalize_event({"timestamp":"2026-01-03T00:00:00Z","data":{"win":{"system":{"systemTime":"2026-01-01T00:00:00Z"}}}})
    compact=nodes._planner_preview(record)
    assert compact["timestamp"]=="2026-01-03T00:00:00+00:00"
    assert compact["event_time"]=="2026-01-01T00:00:00+00:00"
    assert compact["clock_skew_seconds"]==-172800
