import json
from concurrent.futures import ThreadPoolExecutor
from starlette.testclient import TestClient
from orchestrator import case_store, web_api


def test_lifecycle_keeps_runtime_identity_and_event_range(monkeypatch, tmp_path):
    import langgraph.config
    monkeypatch.setattr(langgraph.config, 'get_config', lambda: {
        'metadata': {'thread_id': 'runtime-thread', 'run_id': 'runtime-run'},
        'configurable': {}})
    state = {'output_dir': str(tmp_path), 'ioc': '192.0.2.4',
             'start_time': '2026-01-01T00:00:00+07:00', 'end_time': '2026-01-02T00:00:00+07:00'}
    case_store.record_lifecycle(state, 'triage')
    first = json.loads((tmp_path / 'investigation.json').read_text())
    case_store.record_lifecycle({**state, 'status': 'INCONCLUSIVE'}, 'report_node', 'completed')
    final = json.loads((tmp_path / 'investigation.json').read_text())
    assert final['created_at'] == first['created_at']
    assert final['thread_id'] == 'runtime-thread' and final['run_id'] == 'runtime-run'
    assert final.get('trace_id') is None
    assert final['execution_status'] == 'completed'


def test_parallel_lifecycle_snapshots_are_atomic(tmp_path):
    state = {'output_dir': str(tmp_path), 'ioc': '192.0.2.5'}
    def save(index):
        case_store.record_lifecycle(state, f'phase-{index}')
        assert case_store._read_json(tmp_path / 'investigation.json')[0]['ioc'] == '192.0.2.5'
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(save, range(30)))
    assert not list(tmp_path.glob('.case.*'))


def test_reports_only_list_real_files_and_download_original(monkeypatch, tmp_path):
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    case = tmp_path / 'case'
    case.mkdir()
    (case / 'html_report_context.json').write_text(json.dumps({'final_report_path': '/app/reports/case/IR_REPORT_x.md'}))
    (case / 'IR_REPORT_x.md').write_text('# Original report\nactual evidence', encoding='utf-8')
    (case / 'ANALYST_EXECUTION_TRACE.md').write_text('technical trace')
    with TestClient(web_api.app) as client:
        items = client.get('/web/reports').json()['items']
        assert len(items) == 1
        identifier = items[0]['id']
        content = client.get(f'/web/reports/{identifier}').json()['content']
        download = client.get(f'/web/reports/{identifier}?download=1')
        assert download.text == content
        assert 'attachment' in download.headers['content-disposition']
        legacy = client.get(f'/web/artifacts/{web_api.artifact_id(case)}/export?original=1')
        assert legacy.text == content
        assert client.post('/web/cases/ask', json={'question': ''}).status_code == 400


def test_context_without_report_is_not_report_catalog(monkeypatch, tmp_path):
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    (tmp_path / 'html_report_context.json').write_text('{}')
    assert web_api.reports_sync() == []


def test_saved_artifact_exposes_recorded_runtime_identity(monkeypatch, tmp_path):
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    directory = tmp_path / 'case'
    directory.mkdir()
    (directory / 'html_report_context.json').write_text('{}')
    (directory / 'investigation.json').write_text(json.dumps({
        'thread_id': 'actual-thread', 'run_id': 'actual-run', 'execution_status': 'completed'}))
    with TestClient(web_api.app) as client:
        body = client.get('/web/artifacts/' + web_api.artifact_id(directory)).json()
    assert body['runId'] == 'actual-run'
    assert body['threadId'] == 'actual-thread'
    assert body['runStatus'] == 'completed'
