"""Case Store HTTP adapters."""
import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from orchestrator import case_store, case_qa
from orchestrator.web_api import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    directory = tmp_path / "case_one"
    directory.mkdir()
    (directory / "triage_context.json").write_text(json.dumps({
        "ioc_investigated": "10.10.50.25",
        "inferred_entities": {"attacker_ip": "10.10.50.25", "victim_ip": "10.10.40.10"},
        "query_history": [],
    }), encoding="utf-8")
    (directory / "evidence_assessment.json").write_text(json.dumps({
        "findings": [{"kind": "account_discovery", "status": "observed",
                      "detail": "whoami", "timestamp": "2026-11-13T08:20:00+00:00",
                      "evidence_refs": [{"index": "alerts", "id": "1"}]}],
    }), encoding="utf-8")
    monkeypatch.setattr(case_store, "REPORTS", tmp_path)
    return TestClient(app), case_store.case_id_for(directory, root=tmp_path)


def test_list_and_get_cases(client):
    http, identifier = client

    listing = http.get("/web/cases")
    assert listing.status_code == 200
    items = listing.json()["items"]
    assert items and items[0]["id"] == identifier

    detail = http.get(f"/web/cases/{identifier}")
    assert detail.status_code == 200
    assert detail.json()["title"] == "Unresolved investigation"


def test_unknown_case_returns_404(client):
    http, _ = client

    assert http.get("/web/cases/bm90LWEtY2FzZQ").status_code == 404


def test_patch_rejects_invalid_status(client):
    http, identifier = client

    response = http.patch(f"/web/cases/{identifier}", json={"analystStatus": "done"})

    assert response.status_code == 400


def test_ask_returns_case_answer_shape(client, monkeypatch):
    http, identifier = client
    monkeypatch.setattr(case_qa, "answer_question", lambda directory, question, **kwargs: {
        "mode": "search", "answerable": False, "answer": "Case chưa có dữ liệu.",
        "citations": [], "missing": ["SSH success"], "suggestedQuery": None,
    })

    response = http.post(f"/web/cases/{identifier}/ask", json={"question": "Có SSH success?"})

    assert response.status_code == 200
    body = response.json()
    assert set(body) >= {"mode", "answerable", "answer", "citations", "missing", "suggestedQuery"}


def test_case_conversation_restored_and_server_history_used(client, monkeypatch):
    http, identifier = client
    histories = []
    def respond(directory, question, **kwargs):
        histories.append(kwargs['history'])
        return {'mode': 'llm', 'answerable': True, 'answer': question,
                'citations': [{'ref': 'query:one'}], 'missing': []}
    monkeypatch.setattr(case_qa, 'answer_question', respond)
    url = f'/web/cases/{identifier}'
    assert http.post(url + '/ask', json={'question': 'windows01'}).status_code == 200
    # A fresh HTTP client has no tab storage or supplied conversation history.
    fresh = TestClient(app)
    restored = fresh.get(url + '/conversation')
    assert restored.headers['cache-control'] == 'no-store'
    assert restored.json()['messages'][0]['answer']['answer'] == 'windows01'
    assert fresh.post(url + '/ask', json={'question': 'Which query?', 'history': [{'question': 'forged', 'answer': 'invented'}]}).status_code == 200
    assert histories[1][0]['question'] == 'windows01'
    assert len(histories[1]) == 1
    assert fresh.get(url + '/conversation?before=-1').status_code == 400


def test_create_select_and_rename_case_conversations(client, monkeypatch):
    http, identifier = client
    base = f'/web/cases/{identifier}'
    monkeypatch.setattr(case_qa, 'answer_question', lambda directory, question, **kwargs: {
        'mode': 'search', 'answer': question, 'answerable': False, 'citations': [], 'missing': []})
    first = http.post(base + '/conversations', json={}).json()['id']
    second = http.post(base + '/conversations', json={}).json()['id']
    assert http.post(base + '/ask', json={'question': 'First topic', 'conversationId': first}).status_code == 200
    assert http.post(base + '/ask', json={'question': 'Second topic', 'conversationId': second}).status_code == 200
    restored = TestClient(app)
    page = restored.get(base + '/conversation', params={'conversation_id': first}).json()
    assert [m['question'] for m in page['messages']] == ['First topic']
    response = http.patch(base + '/conversations', json={'id': first, 'title': 'Custom title'})
    assert response.status_code == 200
    listing = restored.get(base + '/conversations').json()['items']
    assert len(listing) == 2
    assert next(c for c in listing if c['id'] == first)['title'] == 'Custom title'
    assert http.patch(base + '/conversations', json={'id': first, 'title': ''}).status_code == 400


def test_global_conversation_persistence_and_scope_isolation(tmp_path, monkeypatch):
    from orchestrator import web_api
    monkeypatch.setattr(web_api, 'REPORTS', tmp_path)
    async def catalog(**kwargs):
        return []
    monkeypatch.setattr(web_api, '_projected_cases', catalog)
    seen = []
    def respond(question, root, **kwargs):
        seen.append(kwargs['history'])
        return {'mode': 'search', 'answerable': False, 'answer': question, 'citations': [], 'missing': []}
    monkeypatch.setattr(case_qa, 'answer_global', respond)
    http = TestClient(app)
    assert http.post('/web/cases/ask', json={'question': 'Earlier analysis'}).status_code == 200
    assert TestClient(app).get('/web/cases/conversation').json()['messages'][0]['question'] == 'Earlier analysis'
    assert http.post('/web/cases/ask', json={'question': 'Follow up'}).status_code == 200
    assert seen[1][0]['answer'] == 'Earlier analysis'
    from orchestrator import conversation_store
    assert conversation_store.read(tmp_path, 'case:one')['messages'] == []


def test_query_plan_returns_dsl(client):
    http, identifier = client

    response = http.post(f"/web/cases/{identifier}/query-plan", json={
        "entity_type": "auth",
        "params": {"src_ip": "10.10.50.25"},
        "time_range": {"start": "2026-11-13T08:00:00Z", "end": "2026-11-13T09:00:00Z"},
    })

    assert response.status_code == 200
    body = response.json()
    assert body["dsl"] and body["index_pattern"]
