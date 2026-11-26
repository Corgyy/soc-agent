from starlette.testclient import TestClient
from orchestrator import web_api as web


def test_exact_event_range_is_forwarded(monkeypatch):
    calls = []
    async def graph(path, method='GET', payload=None):
        calls.append((path, payload))
        return {'run_id': 'actual-sdk-run', 'status': 'pending'}
    monkeypatch.setattr(web, 'graph_api', graph)
    with TestClient(web.app) as client:
        response = client.post('/web/sessions/start', json={
            'ioc': '192.0.2.55', 'start': '2026-10-30T00:00:00+07:00',
            'end': '2026-11-02T23:59:59+07:00'})
    assert response.status_code == 202
    inputs = calls[-1][1]['input']
    assert inputs['start_time'] == '2026-10-30T00:00:00+07:00'
    assert inputs['end_time'] == '2026-11-02T23:59:59+07:00'
    assert response.json()['runId'] == 'actual-sdk-run'


def test_invalid_ranges_never_create_thread(monkeypatch):
    async def graph(*args, **kwargs):
        raise AssertionError('must validate before mutation')
    monkeypatch.setattr(web, 'graph_api', graph)
    with TestClient(web.app) as client:
        for window in [
            {'start': '2026-01-01T00:00:00Z'},
            {'start': '2026-01-01T00:00:00', 'end': '2026-01-02T00:00:00'},
            {'start': '2026-01-02T00:00:00Z', 'end': '2026-01-01T00:00:00Z'},
            {'start': '2026-01-01T00:00:00Z', 'end': '2026-01-01T00:00:00Z'},
        ]:
            assert client.post('/web/sessions/start', json={'ioc': '192.0.2.55', **window}).status_code == 400


def test_range_only_hunt_uses_existing_schema(monkeypatch):
    calls = []
    async def graph(path, method='GET', payload=None):
        calls.append(payload)
        return {'run_id': 'actual-sdk-run'}
    monkeypatch.setattr(web, 'graph_api', graph)
    with TestClient(web.app) as client:
        response = client.post('/web/sessions/start', json={
            'start': '2026-01-01T00:00:00Z', 'end': '2026-01-02T00:00:00Z'})
    assert response.status_code == 202
    assert calls[-1]['input']['start_time'] == '2026-01-01T00:00:00Z'
