import json
from starlette.testclient import TestClient
from orchestrator import web_api


def test_terminal_exact_saved_run_never_waits_for_runtime(monkeypatch,tmp_path):
    monkeypatch.setattr(web_api,'REPORTS',tmp_path)
    thread='00000000-0000-0000-0000-000000000001'
    directory=tmp_path/'case';directory.mkdir()
    identity={'thread_id':thread,'run_id':'saved','execution_status':'completed','turn_id':'root'}
    (directory/'investigation.json').write_text(json.dumps(identity))
    (directory/'evidence_assessment.json').write_text(json.dumps({'event_count':1,'findings':[{'detail':'original'}]}))
    async def unavailable(*args,**kwargs):raise AssertionError('terminal saved run must not call runtime')
    monkeypatch.setattr(web_api,'graph_api',unavailable)
    with TestClient(web_api.app) as client:
        result=client.get(f'/web/sessions/{thread}?run_id=saved')
    assert result.status_code==200
    assert result.json()['identity']==identity
    assert result.json()['assessment']['findings']==[{'detail':'original'}]
    assert result.json()['runStatus']=='completed'
    assert result.json()['runs'][0]['run_id']=='saved'
    assert 'runtimeStatus' not in result.json()


def test_running_saved_run_still_checks_runtime(monkeypatch,tmp_path):
    monkeypatch.setattr(web_api,'REPORTS',tmp_path)
    thread='00000000-0000-0000-0000-000000000001'
    directory=tmp_path/'case';directory.mkdir()
    (directory/'investigation.json').write_text(json.dumps({'thread_id':thread,'run_id':'active','execution_status':'running'}))
    calls=[]
    async def runtime(path,*args,**kwargs):
        calls.append(path);return [{'run_id':'active','status':'running'}]
    monkeypatch.setattr(web_api,'graph_api',runtime)
    with TestClient(web_api.app) as client:
        result=client.get(f'/web/sessions/{thread}?run_id=active')
    assert result.status_code==200 and result.json()['runtimeStatus']=='running'
    assert len(calls)==1


def test_display_titles_use_saved_referenced_behavior_without_ioc_mapping():
    from orchestrator.case_store import display_title
    findings=[{'origin':'investigation_model','kind':'hta_execution_chain','evidence_refs':[{'index':'a','id':'1'}]},
              {'origin':'investigation_model','kind':'clock_skew_note','evidence_refs':[{'index':'a','id':'2'}]}]
    assert display_title({'ioc':'192.0.2.1'},findings)==display_title({'ioc':'203.0.113.4'},findings)=='Review · hta execution chain'
    assert display_title({},[{**findings[0],'evidence_refs':[]}])=='Unresolved investigation'
    assert display_title({'title':'Analyst review of administrative work'},findings)=='Analyst review of administrative work'
    assert display_title({'title':'10.10.50.25'},[])=='Unresolved investigation'
    assert display_title({'execution_status':'completed'},[])=='Investigation review'
