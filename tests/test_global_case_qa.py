import json
from starlette.testclient import TestClient
from orchestrator import case_qa, web_api
from orchestrator.case_store import case_id_for


def make_case(root, name, query_id):
    directory = root / name
    directory.mkdir(parents=True)
    (directory / 'query_execution_a.json').write_text(json.dumps({
        'query_id': query_id, 'index_pattern': 'wazuh-archives-*', 'status': 'error',
        'query': {'query': {'term': {'user': query_id}}}, 'returned_count': 0,
        'results': [], 'executed_at': '2026-11-01T00:00:00Z'}))
    return directory


def test_global_reads_all_nested_cases_and_complete_query_not_recent_subset(tmp_path):
    for index in range(65):
        make_case(tmp_path, f'archive/case-{index}', f'query-{index}')
    prompts = []
    def llm(prompt):
        prompts.append(prompt)
        return json.dumps({"read":[{"kinds":["query"],"page_size":100}]}) if len(prompts) == 1 else None
    result = case_qa.answer_global('List every query', root=tmp_path, llm_call=llm)
    assert result['caseCount'] == 65
    assert 'query-0' in prompts[1] and 'query-64' in prompts[1]
    assert 'wazuh-archives-*' in prompts[1]


def test_case_scope_cannot_read_other_case_queries(tmp_path):
    a = make_case(tmp_path, 'a', 'unique-a')
    make_case(tmp_path, 'b', 'unique-b')
    prompts = []
    case_qa.answer_question(a, 'List query', llm_call=lambda p: prompts.append(p))
    assert 'unique-a' in prompts[0]
    assert 'unique-b' not in prompts[0]


def test_historical_answer_does_not_replace_reloaded_query_or_validate_old_refs(tmp_path):
    directory = make_case(tmp_path, 'a', 'current-query')
    recorded = directory / 'query_execution_a.json'
    history = [{'question': 'What happened?', 'answer': 'Old success conclusion',
                'citations': [{'ref': 'query:deleted-query'}]}]
    prompts = []
    def model(prompt):
        prompts.append(prompt)
        return json.dumps({'answerable': True, 'answer': 'Old success conclusion',
                           'citations': ['query:deleted-query']})
    result = case_qa.answer_question(directory, 'Explain query', llm_call=model, history=history)
    assert 'current-query' in prompts[0] and 'Old success conclusion' in prompts[0]
    assert result['answerable'] is False and result['citations'] == []
    assert result['answer'] != 'Old success conclusion'
    payload = json.loads(recorded.read_text())
    payload['query_id'] = 'changed-query'
    payload['query'] = {'query': {'term': {'user': 'changed-query'}}}
    recorded.write_text(json.dumps(payload))
    prompts.clear()
    case_qa.answer_question(directory, 'Explain query', llm_call=model, history=history)
    assert 'changed-query' in prompts[0] and 'current-query' not in prompts[0]


def test_global_api_uses_store_not_graph_or_siem(tmp_path, monkeypatch):
    make_case(tmp_path, 'a', 'a')
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    monkeypatch.setattr(case_qa, '_default_llm', lambda p: None)
    async def unexpected(*a, **k):
        raise AssertionError('Q&A must not create investigation')
    monkeypatch.setattr(web_api, 'graph_api', unexpected)
    with TestClient(web_api.app) as client:
        response = client.post('/web/cases/ask', json={'question': 'List query'})
    assert response.status_code == 200
    assert response.json()['caseCount'] == 1
    assert response.json()['citations'][0]['ref'].startswith('case:')


def test_bundle_reports_exact_counts_across_turns(tmp_path):
    directory = make_case(tmp_path, 'canonical', 'root-query')
    (directory / 'investigation.json').write_text(json.dumps({'execution_status': 'completed'}))
    turn = make_case(directory, 'turns/next', 'next-query')
    (turn / 'investigation.json').write_text(json.dumps({'execution_status': 'completed'}))
    lifecycle = case_qa.build_bundle(directory)['lifecycle']
    assert lifecycle['turn_count'] == 2
    assert lifecycle['query_count'] == 2


def test_global_can_read_specific_case_without_loading_other_evidence(tmp_path):
    directory = make_case(tmp_path, 'first', 'private-query-first')
    make_case(tmp_path, 'second', 'private-query-second')
    identifier = case_id_for(directory, root=tmp_path)
    prompts = []
    def model(prompt):
        prompts.append(prompt)
        return json.dumps({'read':[{'case_ids':[identifier], 'kinds':['query']}]}) if len(prompts)==1 else None
    case_qa.answer_global('Explain this investigation', root=tmp_path, llm_call=model)
    assert 'private-query-first' in prompts[1]
    assert 'private-query-second' not in prompts[1]
    assert case_id_for(tmp_path / 'second', root=tmp_path) in prompts[0]  # complete catalog before model-directed reads


def test_plural_queries_retrieves_executions_with_lifecycle(tmp_path):
    directory = make_case(tmp_path, 'running', 'running-query-dsl')
    (directory / 'investigation.json').write_text(json.dumps({'execution_status': 'running'}))
    prompts = []
    case_qa.answer_question(directory, 'Describe queries already recorded and current lifecycle status',
                            llm_call=lambda prompt: prompts.append(prompt))
    assert 'running-query-dsl' in prompts[0]
    assert 'execution_status' in prompts[0]


def test_premature_metadata_answer_falls_back_to_actual_saved_content(tmp_path):
    make_case(tmp_path, 'case', 'original-query')
    prompts = []
    def model(prompt):
        prompts.append(prompt)
        if len(prompts) == 1:
            assert 'SAVED DATA RETRIEVAL PHASE' in prompt
            return json.dumps({'answerable': False, 'answer': 'Only metadata'})
        assert 'original-query' in prompt
        ref = 'case:' + case_id_for(tmp_path / 'case', root=tmp_path) + '/query:original-query'
        return json.dumps({'answerable': True, 'answer': 'Actual saved query', 'citations': [ref]})
    result = case_qa.answer_global('Explain the investigation', root=tmp_path, llm_call=model)
    assert result['answerable']
    assert result['retrieval']['reads'][0]['total'] > 0


def test_latest_uses_investigation_chronology_with_followup_context(tmp_path):
    old = make_case(tmp_path, 'old', 'older-query')
    new = make_case(tmp_path, 'new', 'newer-query')
    for directory, created in [(old, '2026-11-01T00:00:00Z'), (new, '2026-11-02T00:00:00Z')]:
        (directory / 'investigation.json').write_text(json.dumps({'created_at': created, 'execution_status': 'completed'}))
    # A later note/edit in the old case must not make it the latest investigation.
    (old / 'analyst_note.txt').write_text('changed later')
    prompts = []
    history = [{'question': 'Explain the previous IOC', 'retrieval': {'case_ids': [case_id_for(new, root=tmp_path)]}}]
    def model(prompt):
        prompts.append(prompt)
        if len(prompts) == 1:
            assert 'EARLIER CONVERSATION' in prompt and 'latestTurnAt' in prompt
            return json.dumps({'read': [{'latest': True, 'kinds': ['query']}]})
        assert 'newer-query' in prompt and 'older-query' not in prompt
        return json.dumps({'answerable': True, 'answer': 'Newest', 'citations': ['case:' + case_id_for(new, root=tmp_path) + '/query:newer-query']})
    assert case_qa.answer_global('Explain its latest queries', root=tmp_path, llm_call=model, history=history)['answerable']


def test_topic_search_and_multi_case_pages_retain_each_case(tmp_path):
    for name in ['a', 'b']:
        directory = make_case(tmp_path, name, 'query-' + name)
        (directory / 'IR_REPORT_x.md').write_text('# Saved heading\n\nObserved custom-topic behavior')
    prompts = []
    def model(prompt):
        prompts.append(prompt)
        if len(prompts) == 1:
            return json.dumps({'read': [{'kinds': ['report'], 'text_any': ['custom-topic'], 'per_case': True, 'page_size': 1}]})
        assert 'case:' + case_id_for(tmp_path / 'a', root=tmp_path) + '/report:' in prompt
        assert 'case:' + case_id_for(tmp_path / 'b', root=tmp_path) + '/report:' in prompt
        assert '"pages"' in prompt
        return None
    case_qa.answer_global('Explain a topic not in case titles', root=tmp_path, llm_call=model)


def test_semantic_latest_scope_resolves_actual_case_despite_wrong_read_id(tmp_path):
    old = make_case(tmp_path, 'old', 'old-q')
    new = make_case(tmp_path, 'new', 'new-q')
    for directory, created in [(old, '2026-11-01T00:00:00Z'), (new, '2026-11-02T00:00:00Z')]:
        (directory / 'investigation.json').write_text(json.dumps({'ioc': '192.0.2.8', 'created_at': created}))
    prompts = []
    def model(prompt):
        prompts.append(prompt)
        if len(prompts) == 1:
            return json.dumps({'scope': {'ioc': '192.0.2.8', 'recency': 'latest', 'case_ids': []}, 'read': [{'case_ids': [case_id_for(old, root=tmp_path)], 'kinds': ['query'], 'latest': False}]})
        assert 'new-q' in prompt and 'old-q' not in prompt
        return json.dumps({'answerable': True, 'answer': 'Latest actual investigation', 'citations': ['case:' + case_id_for(new, root=tmp_path) + '/query:new-q']})
    result = case_qa.answer_global('Explain latest queries in the active scope', root=tmp_path, llm_call=model)
    assert result['answerable']
    assert result['retrieval']['case_ids'] == [case_id_for(new, root=tmp_path)]
