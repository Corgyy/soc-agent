import json
from orchestrator import case_qa
from orchestrator.case_store import case_id_for

def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value),encoding='utf-8')


def test_final_answer_rechecks_raw_record_when_finding_reuses_its_ref(tmp_path):
    save(tmp_path/'evidence_assessment.json', {'findings': [{'kind':'process', 'detail':'Derived claim says success', 'evidence_refs':[{'index':'a','id':'one'}]}]})
    save(tmp_path/'live_case_evidence.json', [{'_evidence':{'index':'a','id':'one'}, 'full_log':'RAW: configuration command only; no exit status'}])
    prompts = []
    def model(prompt):
        prompts.append(prompt)
        return json.dumps({'answerable': True, 'answer': 'Configuration only' if 'RAW: configuration' in prompt else 'Derived claim says success', 'citations':['a/one']})
    answer = case_qa.answer_question(tmp_path, 'Did it succeed?', llm_call=model)
    assert 'RAW: configuration' not in prompts[0]
    assert 'RAW: configuration' in prompts[-1]
    assert answer['answer'] == 'Configuration only'
    assert answer['citations'][0]['kind'] == 'event'
    assert answer['retrieval']['reads'][0]['total'] == 1


def test_same_evidence_in_two_turns_keeps_identity_and_exact_selectors(tmp_path):
    for directory, turn_id, run_id in [(tmp_path, 'first', 'run-first'), (tmp_path/'turns'/'second', 'second', 'run-second')]:
        save(directory/'investigation.json', {'turn_id':turn_id, 'run_id':run_id})
        save(directory/'live_case_evidence.json', [{'_evidence':{'index':'a','id':'same'},'full_log':turn_id}])
        save(directory/'evidence_assessment.json', {'event_count':1,'processes':[{'image':turn_id,'evidence_ref':{'index':'a','id':'same'}}]})
    rows=case_qa._rows(case_qa.build_bundle(tmp_path))
    events=[r for r in rows if r['kind']=='event']
    assert len(events)==2 and len({r['refs'][0] for r in events})==2
    page=case_qa.read_saved_rows(rows,{'kinds':['event','process','assessment'],'turn_ids':['second']})
    assert {r['kind'] for r in page['rows']}=={'event','process','assessment'}
    assert all(r['run_id']=='run-second' for r in page['rows'])
    assert all(r['turn_directory'].endswith('second') for r in page['rows'])
    assert case_qa.read_saved_rows(rows,{'run_ids':['unknown']})['total']==0


def test_mixed_kind_pages_cover_requested_turns_without_losing_remaining_rows():
    rows=[{'kind':'finding','turn_directory':'.','data':{},'refs':[str(i)]} for i in range(100)]
    rows += [{'kind':kind,'turn_directory':turn,'data':{},'refs':[turn+kind]} for turn in ['.','turns/second'] for kind in ['query','report']]
    request={'kinds':['finding','query','report'],'page_size':5}
    first=case_qa.read_saved_rows(rows,request)
    assert {r['kind'] for r in first['rows']}=={'finding','query','report'}
    assert len({r['turn_directory'] for r in first['rows']})==2
    collected=list(first['rows'])
    while first['next_offset'] is not None:
        first=case_qa.read_saved_rows(rows,{**request,'offset':first['next_offset']})
        collected.extend(first['rows'])
    assert len(collected)==len(rows)
    assert {tuple(r['refs']) for r in collected}=={tuple(r['refs']) for r in rows}

def test_model_reads_late_evidence_without_language_keyword_gate(tmp_path):
    events=[{'_evidence':{'index':'archive','id':str(i)},'full_log':'unique-'+str(i)} for i in range(70)]
    save(tmp_path/'live_case_evidence.json',events)
    prompts=[]
    def model(prompt):
        prompts.append(prompt)
        if len(prompts)==1:
            return json.dumps({'read':[{'kinds':['event'],'refs':['archive/69']}]})
        return json.dumps({'answerable':True,'answer':'Saved evidence','citations':['archive/69']})
    result=case_qa.answer_question(tmp_path,'この調査を詳しく説明してください',llm_call=model)
    assert 'unique-69' not in prompts[0]
    assert 'unique-69' in prompts[1]
    assert result['citations'][0]['ref']=='archive/69'

def test_case_read_cannot_escape_to_other_case(tmp_path):
    save(tmp_path/'one'/'live_case_evidence.json',[{'_evidence':{'index':'archive','id':'inside'}}])
    save(tmp_path/'two'/'live_case_evidence.json',[{'_evidence':{'index':'archive','id':'outside'}}])
    prompts=[]
    def model(prompt):
        prompts.append(prompt)
        return json.dumps({'read':[{'refs':['archive/outside']}]}) if len(prompts)==1 else json.dumps({'answerable':True,'answer':'bad','citations':['archive/outside']})
    response=case_qa.answer_question(tmp_path/'one','Explain',llm_call=model)
    assert not response['answerable'] and not response['citations']
    assert '"data": {"_evidence": {"index": "archive", "id": "outside"}' not in prompts[1]

def test_all_turn_leads_source_catalog_and_query_links_are_readable(tmp_path):
    for directory in [tmp_path,tmp_path/'turns'/'followup']:
        save(directory/'investigation.json',{'execution_status':'completed'})
        save(directory/'investigation_leads.json',{'leads':[{'id':'L1','description':str(directory.name),'status':'unresolved'}]})
    save(tmp_path/'query_execution_q.json',{'query_id':'q','results':[{'_evidence':{'index':'a','id':'event'},'full_log':'actual'}]})
    save(tmp_path/'evidence_assessment.json',{'findings':[{'kind':'behavior','detail':'Observed','evidence_refs':[{'index':'a','id':'event'}]}]})
    save(tmp_path/'source_discovery.json',{'sources':[{'identity':{'agent.id':'source'}}]})
    bundle=case_qa.build_bundle(tmp_path)
    rows=case_qa._rows(bundle)
    assert len([r for r in rows if r['kind']=='lead'])==2
    assert len({r['refs'][0] for r in rows if r['kind']=='lead'})==2
    finding=next(r for r in rows if r['kind']=='finding')
    assert finding['data']['source_query_ids']==['q']
    assert case_qa.read_saved_rows(rows,{'kinds':['source']})['total']==1

def test_global_read_pages_all_cases_and_rejects_unknown_case(tmp_path):
    for name in ['a','b']:
        save(tmp_path/name/'investigation.json',{'execution_status':'running'})
        save(tmp_path/name/'query_execution_q.json',{'query_id':'query-'+name,'query':{'size':1}})
    prompts=[]
    def model(prompt):
        prompts.append(prompt)
        if len(prompts)==1:return json.dumps({'read':[{'kinds':['query'],'offset':1,'page_size':1}]})
        if len(prompts)==2:
            page=json.loads(prompt.split('ROWS: ',1)[1].split('\nSAVED INVENTORY:',1)[0])
            assert len([r for r in page if r['kind']=='query'])==1 and len([r for r in page if r['kind']=='case'])==2
            return json.dumps({'read':[{'case_ids':['unknown'],'kinds':['query']}]})
        return json.dumps({'answerable':False,'answer':'Unknown Case','citations':[]})
    response=case_qa.answer_global('Compare',root=tmp_path,llm_call=model)
    assert response['caseCount']==2 and not response['answerable']


def test_case_reader_keeps_earlier_pages_and_accepts_own_recorded_case_id(tmp_path):
    save(tmp_path/'investigation.json',{'case_id':'actual-case','execution_status':'completed'})
    save(tmp_path/'live_case_evidence.json',[{'_evidence':{'index':'archive','id':str(i)},'full_log':('first body' if i==0 else 'last body')+'-'+str(i)} for i in range(80)])
    prompts=[]
    def model(prompt):
        prompts.append(prompt)
        if len(prompts)==1:return json.dumps({'read':[{'case_ids':['actual-case'],'refs':['archive/60']}]})
        if len(prompts)==2:return json.dumps({'read':[{'refs':['archive/79']}]})
        assert 'last body-60' in prompt and 'last body-79' in prompt
        return json.dumps({'answerable':True,'answer':'Both read pages','citations':['archive/60','archive/79']})
    result=case_qa.answer_question(tmp_path,'Explain both',llm_call=model)
    assert result['answerable'] and len(result['citations'])==2


def test_global_selected_case_read_keeps_runtime_projection_authoritative(tmp_path):
    from orchestrator.case_store import list_cases
    save(tmp_path/'one'/'investigation.json',{'execution_status':'running'})
    catalog=list_cases(root=tmp_path)
    catalog[0].update(runtimeStatus='interrupted',runStatus='interrupted',savedRunStatus='running')
    prompts=[]
    def model(prompt):
        prompts.append(prompt)
        if len(prompts)==1:return json.dumps({'read':[{'case_ids':[catalog[0]['id']],'kinds':['case']}]})
        assert '"execution_status": "interrupted"' in prompt and '"saved_execution_status": "running"' in prompt
        return json.dumps({'answerable':True,'answer':'Interrupted','citations':[f"case:{catalog[0]['id']}/case:metadata"]})
    assert case_qa.answer_global('Status',root=tmp_path,llm_call=model,catalog=catalog)['answerable']


def test_saved_structured_relationship_roles_have_query_and_evidence_provenance(tmp_path):
    save(tmp_path/'investigation.json',{'execution_status':'completed'})
    save(tmp_path/'query_execution_q.json',{'query_id':'q','results':[{'_evidence':{'index':'archive','id':'proof'}}]})
    save(tmp_path/'pivot_manifest.json',{'correlation':{'portproxy_links':[{'pivot_host':'host-a','connect_address':'target-b','listen_port':1234,'connect_port':22,'evidence_ref':{'index':'archive','id':'proof'}}]}})
    rows=case_qa._rows(case_qa.build_bundle(tmp_path))
    relationship=next(r for r in rows if r['kind']=='relationship.portproxy_links')
    assert relationship['data']['connect_address']=='target-b' and relationship['data']['source_query_ids']==['q']
    assert relationship['refs']==['correlation:.:portproxy_links:0','archive/proof']


def test_grouped_finding_citations_keep_each_requested_event_reference(tmp_path):
    save(tmp_path / "evidence_assessment.json", {"findings": [{"kind": "group", "detail": "Two saved observations", "evidence_refs": [{"index": "archive", "id": "first"}, {"index": "archive", "id": "second"}]}]})
    answer = case_qa.answer_question(tmp_path, "Explain the saved observations", llm_call=lambda prompt: json.dumps({"answerable": True, "answer": "Source observations", "citations": ["archive/second", "archive/first", "archive/second", "archive/absent"]}))
    assert [item["ref"] for item in answer["citations"]] == ["archive/second", "archive/first"]


def test_query_explanation_reuses_metadata_reader_without_loading_raw_results(tmp_path, monkeypatch):
    save(tmp_path / 'investigation.json', {'created_at': '2026-11-01T00:00:00Z'})
    save(tmp_path / 'query_execution_q.json', {'query_id': 'q', 'query': {'size': 7}, 'returned_count': 1, 'results': [{'_evidence': {'index': 'archive', 'id': 'raw'}}]})
    save(tmp_path / 'live_case_evidence.json', [{'_evidence': {'index': 'archive', 'id': 'raw'}}])
    original = case_qa._read_json
    def reader(path):
        assert path.name not in ('live_case_evidence.json', 'html_report_context.json', 'evidence_assessment.json')
        return original(path)
    monkeypatch.setattr(case_qa, '_read_json', reader)
    bundle = case_qa.build_bundle(tmp_path, kinds=['query'])
    query = next(row for row in case_qa._rows(bundle) if row['kind'] == 'query')
    assert query['data']['query'] == {'size': 7}
    assert query['data']['returned_count'] == 1
    assert query['data']['saved_evidence_count'] is None
    assert bundle['raw_events'] == []


def test_report_only_read_does_not_claim_zero_queries(tmp_path):
    save(tmp_path / 'investigation.json', {'created_at': '2026-11-01T00:00:00Z'})
    save(tmp_path / 'query_execution_q.json', {'query_id': 'existing'})
    (tmp_path / 'IR_REPORT_x.md').write_text('# Original report')
    bundle = case_qa.build_bundle(tmp_path, kinds=['report'])
    assert bundle['lifecycle']['query_count'] is None
    assert bundle['reports'][0]['markdown'] == '# Original report'


def test_query_metadata_retains_actual_sensor_provenance_without_loading_raw(tmp_path):
    from orchestrator.case_store import execution_metadata
    path = tmp_path / 'query_execution_q.json'
    save(path, {'query_id': 'q', 'purpose': 'Check network sensor coverage', 'results': [
        {'_evidence': {'index': 'archive', 'id': 'windows'}, 'event': {'dataset': 'windows.windows_eventchannel'}, 'agent': {'id': 'endpoint'}},
        {'_evidence': {'index': 'archive', 'id': 'sensor'}, 'event': {'dataset': 'suricata.flow'}, 'agent': {'id': 'sensor'}},
        {'_evidence': {'index': 'archive', 'id': 'fw'}, 'location': 'receiver', 'full_log': 'Nov 22 13:26:33 filterlog[12]: actual'}]})
    original = path.read_bytes()
    metadata = execution_metadata(path)
    sources = metadata['result_sources']
    assert sum(source['saved_result_documents'] for source in sources) == 3
    assert {source['source'].get('event', {}).get('dataset') for source in sources} >= {'windows.windows_eventchannel', 'suricata.flow'}
    assert any(source['source'].get('format') == 'filterlog' for source in sources)
    assert 'results' not in metadata
    assert path.read_bytes() == original
