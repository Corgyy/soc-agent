import json
from types import SimpleNamespace
from pathlib import Path
import pytest
from starlette.testclient import TestClient
from orchestrator import case_presentation as p, case_store, web_api
from orchestrator.report_data import attach_html_output

VALUE={"title":"Administrative process review", "case_summary":"Commands were observed. Authorization remains unverified.",
       "investigation_summary":"The saved records describe administrative commands on host A. No relation to host B or successful compromise is established.", "category":"Review"}

def setup(directory,run="one"):
    directory.mkdir(parents=True,exist_ok=True)
    identity={"thread_id":"00000000-0000-0000-0000-000000000001", "turn_id":run,"run_id":run,"execution_status":"completed", "ioc":"192.0.2.1"}
    (directory/'investigation.json').write_text(json.dumps(identity))
    (directory/'evidence_assessment.json').write_text(json.dumps({"findings":[],"event_count":0}))
    return identity

def test_run_scope_stale_invalid_and_analyst_preservation(tmp_path):
    root=tmp_path/'case'; identity=setup(root)
    (root/'case.json').write_text(json.dumps({"analyst":{"notes":[{"text":"keep"}]},"other":"keep"}))
    p.persist(root,VALUE,method="fixture",reviewed=True)
    turn=root/'turns'/'two'; second=setup(turn,'two')
    p.persist(turn,{**VALUE,"title":"Other activity"},method="fixture")
    assert p.load(root,identity)['title']==VALUE['title']
    assert p.load(turn,second)['title']=='Other activity'
    assert p.load(turn,identity)=={}
    stored=json.loads((root/'case.json').read_text())
    assert stored['other']=='keep' and stored['analyst']['notes'][0]['text']=='keep'
    assert len(stored['presentation']['runs'])==2
    (root/'evidence_assessment.json').write_text('{"findings":[],"changed":true}')
    assert p.load(root,identity)=={'presentationStale':True}
    stored['presentation']['runs']['two']['title']=None
    assert p.load(turn,second,stored)=={}

def test_get_never_infers_and_projects_exact_run(tmp_path,monkeypatch):
    root=tmp_path/'case'; identity=setup(root)
    p.persist(root,VALUE,method="fixture")
    monkeypatch.setattr(web_api,'REPORTS',tmp_path)
    monkeypatch.setattr(case_store,'REPORTS',tmp_path)
    import orchestrator.case_qa as qa
    monkeypatch.setattr(qa,'invoke_saved_model',lambda *a,**k:pytest.fail('GET invoked model'))
    async def no_runtime(*a,**k):pytest.fail('saved GET used runtime')
    monkeypatch.setattr(web_api,'graph_api',no_runtime)
    identifier=case_store.case_id_for(root,root=tmp_path)
    with TestClient(web_api.app) as client:
        for url in ['/web/cases','/web/cases/'+identifier,'/web/sessions/00000000-0000-0000-0000-000000000001?run_id=one']:
            response=client.get(url)
            assert response.status_code==200
            body=response.json()
            entry=body['items'][0] if 'items' in body else body
            assert entry['caseSummary']==VALUE['case_summary']
            assert entry['investigationSummary']==VALUE['investigation_summary']
            assert entry['titleProvenance']['source']=='saved-presentation'
            assert entry['titleProvenance']['method']=='fixture'
    assert p.load(root,{**identity,'run_id':'other'})=={}


def test_fallback_title_provenance_is_explicit_and_not_scenario_lookup():
    assert case_store.display_title_info({}, []) == {'title': 'Unresolved investigation', 'source': 'placeholder'}
    assert case_store.display_title_info({'title': 'An arbitrary saved title'}, [])['source'] == 'saved-title'
    for kind in ('custom_unknown_behavior', 'another_unseen_behavior'):
        value = case_store.display_title_info({}, [{'origin': 'investigation_model', 'kind': kind, 'evidence_refs': [{'id': 'a'}]}])
        assert value['source'] == 'finding-labels'
        assert value['title'] == 'Review · ' + kind.replace('_', ' ')


def test_title_cannot_copy_seed_ip_or_storage_identity(tmp_path):
    identity = setup(tmp_path, 'a-long-runtime-identifier')
    for title in ('Review of ' + identity['ioc'], 'Review ' + identity['run_id'], 'Unresolved investigation'):
        with pytest.raises(ValueError):
            p.persist(tmp_path, {**VALUE, 'title': title}, method='report-synthesis')
    p.persist(tmp_path, VALUE, method='report-synthesis')
    assert p.load(tmp_path, identity)['title'] == VALUE['title']


def test_verbose_optional_category_does_not_discard_generated_title(tmp_path):
    identity = setup(tmp_path)
    value = p.parse(json.dumps({**VALUE, 'category': 'Display classification ' * 20}))
    assert len(value['category']) == 120
    p.persist(tmp_path, value, method='saved-investigation-synthesis')
    assert p.load(tmp_path, identity)['title'] == VALUE['title']

def test_existing_report_response_persists_without_second_call(tmp_path,monkeypatch):
    identity=setup(tmp_path)
    response=SimpleNamespace(content='## Investigation summary\nSaved narrative.\n<case-presentation>'+json.dumps(VALUE)+'</case-presentation>',response_metadata={'model_name':'mock'})
    import orchestrator.llm as llm
    calls=[]
    class Model:
        def invoke(self,messages):
            calls.append(messages)
            assert '<case-presentation>' in messages[-1].content
            return response
    monkeypatch.setattr(llm,'get_deepseek_llm',lambda **kwargs:Model())
    analysis=llm.generate_ai_analysis('192.0.2.1','Unknown','Unknown','Unknown',{}, {}, {}, {}, {}, {})
    assert '<case-presentation>' not in analysis
    report=tmp_path/'IR_REPORT_fixture.md';report.write_text(str(analysis))
    def render(state,out,llm_review=None):
        path=tmp_path/'report.html';path.write_text('<html>fixture</html>');return str(path)
    result=attach_html_output({'output_dir':str(tmp_path),'mode':'wazuh_live'}, {'final_report_path':str(report)},llm_review=analysis,renderer=render)
    assert result['final_report_html_path']
    assert p.load(tmp_path,identity)['title']==VALUE['title']
    assert case_store.get_case(case_store.case_id_for(tmp_path,root=tmp_path.parent),root=tmp_path.parent)['caseSummary']==VALUE['case_summary']
    assert len(calls)==1
    assert p.report_analysis(SimpleNamespace(content='old report',response_metadata={})).presentation is None

def test_invalid_metadata_and_report_failure_are_nonfatal(tmp_path):
    setup(tmp_path)
    assert p.report_analysis(SimpleNamespace(content='<case-presentation>{bad}</case-presentation>report',response_metadata={})).presentation is None
    with pytest.raises(ValueError):p.validate({})
    (tmp_path/'case.json').write_text('{bad}')
    assert p.load(tmp_path,{'run_id':'one'})=={}
    with pytest.raises(ValueError):p.persist(tmp_path,VALUE,method='fixture')

def test_saved_context_excludes_nested_raw_and_bounds_context(tmp_path):
    setup(tmp_path)
    findings=[{'kind':'observation','detail':'x'*2000,'evidence_refs':[{'index':'a','id':str(i)}],
               'observations':[{'full_log':'DO NOT SEND RAW'*10000}]} for i in range(60)]
    (tmp_path/'evidence_assessment.json').write_text(json.dumps({'findings':findings}))
    (tmp_path/'investigation_leads.json').write_text(json.dumps({'leads':[{'description':'y'*2000} for _ in range(20)],'last_outcome':{'raw':'DO NOT SEND'}}))
    payload=p.saved_input(tmp_path)
    assert 'DO NOT SEND' not in json.dumps(payload)
    assert len(json.dumps(payload,ensure_ascii=False))<=50100
    assert payload['findings_total']==60

def test_model_adapter_constructs_zero_retry_client(monkeypatch):
    import orchestrator.llm as llm
    from orchestrator.case_qa import invoke_saved_model
    seen={}
    class Root:
        def with_options(self,**kwargs):
            seen['sdk']=kwargs
            return SimpleNamespace(chat=SimpleNamespace(completions='no-retry-client'))
    class Model:
        root_client=Root()
        def invoke(self,prompt):
            assert self.client=='no-retry-client'
            return 'response'
    def factory(**kwargs):seen['factory']=kwargs;return Model()
    monkeypatch.setattr(llm,'get_deepseek_llm',factory)
    assert invoke_saved_model('fixture',no_retry=True)=='response'
    assert seen=={'factory':{'temperature':0,'max_retries':0},'sdk':{'max_retries':0}}


def test_completion_names_arbitrary_runs_from_their_own_saved_content(tmp_path):
    seen = []
    for label in ('Unexpected scheduled job on cedar', 'DNS changes on birch'):
        directory = tmp_path / str(len(seen))
        identity = setup(directory, 'unseen-run-' + str(len(seen)))
        (directory / 'IR_REPORT_result.md').write_text(label, encoding='utf-8')
        (directory / 'query_execution_one.json').write_text(json.dumps({
            'query_id': label, 'status': 'completed', 'query': {'query': {'match_all': {}}},
            'returned_count': 1, 'results': []}), encoding='utf-8')
        def model(request):
            payload = json.loads(request.split('\n', 1)[1])
            seen.append(payload)
            assert payload['identity']['run_id'] == identity['run_id']
            assert payload['report_excerpt'] == label
            assert payload['queries'][0]['query_id'] == label
            return json.dumps({**VALUE, 'title': label})
        assert p.ensure_run_presentation(directory, model)['status'] == 'ready'
        assert p.load(directory, identity)['title'] == label
        assert p.load(directory, identity)['presentationProvenance']['method'] == 'saved-investigation-synthesis'
        # A second completion/read reuses existing metadata, without a new call.
        p.ensure_run_presentation(directory, lambda _: pytest.fail('duplicate naming call'))
    assert len(seen) == 2 and seen[0]['report_excerpt'] != seen[1]['report_excerpt']


def test_missing_or_malformed_naming_is_explicit_nonfatal_and_not_retried(tmp_path):
    identity = setup(tmp_path)
    (tmp_path / 'IR_REPORT_result.md').write_text('Saved investigation facts.', encoding='utf-8')
    assert p.ensure_run_presentation(tmp_path, lambda _: '{malformed')['status'] == 'failed'
    assert p.load(tmp_path, identity)['presentationStatus'] == 'failed'
    p.ensure_run_presentation(tmp_path, lambda _: pytest.fail('automatic retry'))
    assert (tmp_path / 'IR_REPORT_result.md').read_text() == 'Saved investigation facts.'


def test_no_data_and_changed_sources_do_not_produce_an_invented_name(tmp_path):
    identity = setup(tmp_path)
    assert p.ensure_run_presentation(tmp_path, lambda _: pytest.fail('no saved content'))['status'] == 'no-data'
    report = tmp_path / 'IR_REPORT_result.md'
    report.write_text('Original content')
    def model(_):
        report.write_text('Changed content after model input')
        return json.dumps(VALUE)
    assert p.ensure_run_presentation(tmp_path, model)['status'] == 'failed'
    assert not p.load(tmp_path, identity).get('title')


@pytest.mark.parametrize('node_name', ['report_node', 'close_benign_node'])
def test_graph_terminal_routes_share_the_general_naming_hook(tmp_path, monkeypatch, node_name):
    from orchestrator.graph import _with_debugger
    setup(tmp_path)
    calls = []
    monkeypatch.setattr(p, 'ensure_run_presentation', lambda directory: calls.append(Path(directory)))
    def terminal(state):
        return {'status': 'INCONCLUSIVE'}
    terminal.__name__ = node_name
    _with_debugger(terminal)({'output_dir': str(tmp_path), 'mode': 'wazuh_live'})
    assert calls == [tmp_path]
