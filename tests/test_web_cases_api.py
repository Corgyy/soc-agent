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
    assert detail.json()["title"] == "case_one"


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
