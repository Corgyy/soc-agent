import asyncio
import json
from starlette.testclient import TestClient
from orchestrator import case_store, web_api, web_listing_cache as cache


def test_sections_do_not_load_unrelated_modules_and_keep_originals(tmp_path, monkeypatch):
    directory=tmp_path/'one';directory.mkdir()
    (directory/'investigation.json').write_text(json.dumps({'execution_status':'completed'}))
    findings=[{'kind':'test','detail':'x'*100000,'evidence_refs':[{'index':'a','id':'1'}]}]
    (directory/'evidence_assessment.json').write_text(json.dumps({'findings':findings,'requires_investigation':True}))
    (directory/'IR_REPORT_one.md').write_text('Report '+'y'*100000)
    case_id=case_store.case_id_for(directory,root=tmp_path)
    case_store._summary(directory,tmp_path)  # Generate the small persistent summary.
    read=case_store._read_json
    reads=[]
    def checked(path):
        reads.append(path.name)
        return read(path)
    monkeypatch.setattr(case_store,'_read_json',checked)
    overview=case_store.get_case_section(case_id,'overview',tmp_path)
    assert 'findings' not in overview and 'report' not in overview and 'queries' not in overview
    assert overview['assessment']['requires_investigation'] is True
    assert 'evidence_assessment.json' not in reads
    turns=case_store.get_case_section(case_id,'turns',tmp_path)
    assert set(turns)=={'id','turns'}
    assert 'evidence_assessment.json' not in reads
    assert case_store.get_case_section(case_id,'findings',tmp_path)['findings']==findings
    assert case_store.get_case_section(case_id,'report',tmp_path)['report']['markdown']==('Report '+'y'*100000)


def test_list_cache_coalesces_cold_read_persists_and_refreshes_in_background(tmp_path,monkeypatch):
    now=[1000.0]; monkeypatch.setattr(cache.time,'time',lambda:now[0])
    calls=[]
    async def scenario():
        gate=asyncio.Event()
        async def loader():
            calls.append(True)
            if len(calls)>1: await gate.wait()
            return [{'revision':len(calls)}]
        results=await asyncio.gather(*(cache.listing(tmp_path,'test',loader) for _ in range(8)))
        assert len(calls)==1 and all(v==[{'revision':1}] for v in results)
        cache._entries.clear()  # A process restart can read one small index.
        assert await cache.listing(tmp_path,'test',loader)==[{'revision':1}]
        assert len(calls)==1
        now[0]+=31
        assert await cache.listing(tmp_path,'test',loader)==[{'revision':1}]
        await asyncio.sleep(0)
        assert len(calls)==2
        gate.set()
        await cache._tasks[(str(tmp_path.resolve()),'test')]
        assert await cache.listing(tmp_path,'test',loader)==[{'revision':2}]
        assert await cache.listing(tmp_path,'test',loader,force=True)==[{'revision':3}]
    asyncio.run(scenario())


def test_section_routes_keep_full_api_compatible(tmp_path,monkeypatch):
    directory=tmp_path/'one';directory.mkdir()
    (directory/'investigation.json').write_text(json.dumps({'execution_status':'completed'}))
    (directory/'evidence_assessment.json').write_text(json.dumps({'findings':[{'detail':'kept'}]}))
    monkeypatch.setattr(case_store,'REPORTS',tmp_path)
    case_id=case_store.case_id_for(directory,root=tmp_path)
    with TestClient(web_api.app) as client:
        assert client.get(f'/web/cases/{case_id}?section=turns').json()['turns']
        assert client.get(f'/web/cases/{case_id}?section=overview').json()['findingCount']==1
        assert client.get(f'/web/cases/{case_id}?section=findings').json()['findings']==[{'detail':'kept'}]
        assert client.get(f'/web/cases/{case_id}').json()['findings']==[{'detail':'kept'}]
        assert client.get(f'/web/cases/{case_id}?section=invalid').status_code==400


def test_existing_summary_index_needs_no_full_rebuild_for_overview(tmp_path,monkeypatch):
    directory=tmp_path/'old';directory.mkdir()
    (directory/'investigation.json').write_text('{}')
    (directory/'evidence_assessment.json').write_text(json.dumps({'requires_investigation':True}))
    case_store._summary(directory,tmp_path)
    path=next((tmp_path/'.case-summary-cache').glob('*.json'))
    value=json.loads(path.read_text());value['version']=3;value['summary'].pop('assessmentSummary',None)
    path.write_text(json.dumps(value));case_store._SUMMARY_CACHE.clear()
    def forbidden(*args): raise AssertionError('Do not rebuild old valid summary')
    monkeypatch.setattr(case_store,'_build_summary',forbidden)
    result=case_store.get_case_section(case_store.case_id_for(directory,root=tmp_path),'overview',tmp_path)
    assert result['assessment']['requires_investigation'] is True


def test_session_inventory_selects_small_values_without_loading_graph_state(tmp_path,monkeypatch):
    monkeypatch.setattr(web_api,'REPORTS',tmp_path)
    async def graph(path,method,payload):
        assert 'values' not in payload['select']
        assert payload['extract']=={'ioc':'values.ioc','result_status':'values.status','mode':'values.mode'}
        return [{'thread_id':'one','status':'idle','extracted':{'ioc':'192.0.2.1','result_status':'REQUIRES_REVIEW','mode':'wazuh_live'}}]
    monkeypatch.setattr(web_api,'graph_api',graph)
    with TestClient(web_api.app) as client:
        item=client.get('/web/sessions').json()['items'][0]
        assert item['ioc']=='192.0.2.1' and item['resultStatus']=='REQUIRES_REVIEW'


def test_report_inventory_skips_nonreport_file_stats(tmp_path,monkeypatch):
    directory=tmp_path/'one';directory.mkdir()
    (directory/'IR_REPORT_one.md').write_text('Saved report')
    (directory/'not-a-report.json').write_text('{}')
    monkeypatch.setattr(web_api,'REPORTS',tmp_path)
    from pathlib import Path
    stat=Path.stat
    def guarded(path,*args,**kwargs):
        assert path.name!='not-a-report.json'
        return stat(path,*args,**kwargs)
    monkeypatch.setattr(Path,'stat',guarded)
    assert [r['title'] for r in web_api.reports_sync()]==['IR_REPORT_one.md']
