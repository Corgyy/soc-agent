import json
from uuid import UUID
from starlette.testclient import TestClient
from orchestrator import case_store, case_qa, web_api

THREAD = '00000000-0000-0000-0000-000000000055'


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding='utf-8')


def test_continue_uses_actual_thread_without_creating_new_case(monkeypatch, tmp_path):
    directory = tmp_path / 'original'
    write(directory / 'investigation.json', {'thread_id': THREAD, 'execution_status': 'completed'})
    identifier = case_store.case_id_for(directory, root=tmp_path)
    calls = []
    async def graph(path, method='GET', payload=None):
        calls.append((path, payload))
        return {'run_id': 'sdk-run-next', 'status': 'pending'}
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    monkeypatch.setattr(web_api, 'graph_api', graph)
    with TestClient(web_api.app) as client:
        response = client.post('/web/sessions/start', json={'caseId': identifier, 'ioc': '192.0.2.9',
            'start': '2026-11-01T00:00:00Z', 'end': '2026-11-02T00:00:00Z', 'objective': 'Resolve earlier lead'})
    assert response.status_code == 202
    assert len(calls) == 1 and calls[0][0] == f'/threads/{THREAD}/runs'
    inputs = calls[0][1]['input']
    assert inputs['case_id'] == identifier
    assert inputs['host_evidence'] is None and inputs['network_evidence'] is None
    assert inputs['final_report_md'] is None
    assert inputs['leads']==[] and inputs['agent_findings']==[]
    assert inputs['continuation_context']['case_id'] == identifier
    assert inputs['objective'] == 'Resolve earlier lead'
    assert inputs['output_dir'].startswith(str(directory / 'turns'))
    UUID(response.json()['turnId'])
    assert response.json()['runId'] == 'sdk-run-next'


def test_legacy_missing_thread_is_explicit(monkeypatch, tmp_path):
    directory = tmp_path / 'old'
    write(directory / 'triage_context.json', {})
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    with TestClient(web_api.app) as client:
        response = client.post('/web/sessions/start', json={
            'caseId': case_store.case_id_for(directory, root=tmp_path), 'ioc': '192.0.2.9'})
    assert response.status_code == 400
    assert 'no recorded thread ID' in response.json()['error']


def test_turns_are_one_case_and_qa_can_read_both(tmp_path):
    directory = tmp_path / 'case'
    turn = directory / 'turns' / 'next'
    write(directory / 'investigation.json', {'thread_id': THREAD, 'execution_status': 'completed'})
    write(directory / 'query_execution_a.json', {'query_id': 'first-query', 'query': {'query': {'match_all': {}}}})
    write(turn / 'investigation.json', {'thread_id': THREAD, 'execution_status': 'running'})
    write(turn / 'query_execution_b.json', {'query_id': 'next-query', 'query': {'query': {'match_all': {}}}})
    catalog = case_store.list_cases(root=tmp_path)
    assert len(catalog) == 1
    assert catalog[0]['turnCount'] == 2 and catalog[0]['runStatus'] == 'running'
    detail = case_store.get_case(catalog[0]['id'], root=tmp_path)
    assert len(detail['queries']) == 2 and len(detail['turns']) == 2
    prompts = []
    case_qa.answer_question(directory, 'List query', llm_call=lambda p: prompts.append(p))
    assert 'first-query' in prompts[0] and 'next-query' in prompts[0]


def test_turn_order_uses_recorded_creation_not_regenerated_folder_mtime(tmp_path):
    import os
    root=tmp_path/'case';older=root/'turns'/'older';newer=root/'turns'/'newer'
    write(root/'investigation.json',{'execution_status':'completed'})
    write(older/'investigation.json',{'created_at':'2026-01-01T00:00:00Z','execution_status':'completed'})
    write(newer/'investigation.json',{'created_at':'2026-01-02T00:00:00Z','execution_status':'running'})
    os.utime(older,(2000000000,2000000000))
    assert case_store.case_directories(root)==[root,older,newer]
    assert case_store.list_cases(root=tmp_path)[0]['runStatus']=='running'
