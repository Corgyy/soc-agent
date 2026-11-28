"""P03 mapping/empty-result and body-reference fidelity acceptance."""
import hashlib
import pytest
from orchestrator import nodes, llm, wazuh_api_client as api
from orchestrator.evidence import normalize_event, deduplicate


@pytest.mark.parametrize('operator',['match','term','match_phrase'])
def test_keyword_basename_is_not_a_full_path_match(operator):
    raw=normalize_event({'_index':'archive','_id':'doc','_source':{
        'data':{'win':{'eventdata':{'image':r'C:\Apps\worker.exe'}}}}})
    diagnostics=api.query_field_diagnostics({operator:{'data.win.eventdata.image':'worker.exe'}},
        {'data.win.eventdata.image':{'keyword':{'searchable':True}}},[raw])
    assert diagnostics[0]['saved_substring_match_count']==1
    assert 'whole indexed value' in diagnostics[0]['semantics']
    assert api.query_coverage_uncertain(diagnostics)


def test_unmapped_alias_and_text_mapping_are_distinct():
    assert api.query_coverage_uncertain(api.query_field_diagnostics(
        {'term':{'data.id.orig_h':'192.0.2.9'}}, {'data.zeek_id.orig_h':{'ip':{}}}, []))
    assert not api.query_coverage_uncertain(api.query_field_diagnostics(
        {'match_phrase':{'full_log':'worker.exe'}}, {'full_log':{'text':{}}}, []))


def test_saved_positive_query_zero_reaches_planner_as_uncertain(monkeypatch,tmp_path):
    client=api.WazuhLiveClient()
    monkeypatch.setattr(api,'WazuhLiveClient',lambda:client)
    monkeypatch.setattr(client,'discover_sources',lambda *a: {'sources':[],
        'field_caps':{'data.win.eventdata.image':{'keyword':{'searchable':True}}}})
    contexts=[]
    def planner(context):
        contexts.append(context)
        return {'next_query':{'query':{'query':{'match_phrase':{'data.win.eventdata.image':'worker.exe'}}}}} if len(contexts)==1 else {}
    monkeypatch.setattr(llm,'generate_investigation_followup',planner)
    def search(*a,**k):
        client.last_query={'query_id':'zero','status':'completed','results':[]}
        return []
    monkeypatch.setattr(client,'_query_indexer',search)
    record=normalize_event({'_index':'archive','_id':'positive','_source':{
        'data':{'win':{'eventdata':{'image':r'C:\Apps\worker.exe'}}}}})
    nodes._investigate_evidence_leads({'output_dir':str(tmp_path)},[record],{})
    assert contexts[-1]['last_outcome']['status']=='coverage_uncertain'
    assert 'does not establish absence' in contexts[-1]['last_outcome']['reason']


def test_each_different_body_retains_its_original_source_hash():
    def raw(index,identifier,host,body):
        return {'_index':index,'_id':identifier,'_source':{'id':'batch',
            'agent':{'id':host},'timestamp':'2026-01-01T00:00:00Z','full_log':body}}
    originals=[raw('alerts','one','a','body A'),raw('archives','copy','a','body A'),
               raw('archives','two','a','body B'),raw('archives','three','b','body A')]
    expected={(r['_index'],r['_id']):hashlib.sha256(r['_source']['full_log'].encode()).hexdigest() for r in originals}
    rows=deduplicate(originals)
    assert len(rows)==3
    actual={(ref['index'],ref['id']):hashlib.sha256(row['full_log'].encode()).hexdigest()
            for row in rows for ref in row['_evidence_sources']}
    assert actual==expected
