"""LIM-10: saved artifacts expose their original HTML report."""
import json

from starlette.testclient import TestClient

from orchestrator import web_api as web


def test_artifact_html_route(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "REPORTS", tmp_path)
    case = tmp_path / "case-1"
    case.mkdir()
    report = case / "IR_REPORT_10.0.0.1.html"
    report.write_text("<html><body>report-body</body></html>", encoding="utf-8")
    (case / "html_report_context.json").write_text(
        json.dumps({"final_report_html_path": str(report)}), encoding="utf-8"
    )

    identifier = web.artifact_id(case)
    with TestClient(web.app) as client:
        response = client.get(f"/web/artifacts/{identifier}/html")

    assert response.status_code == 200
    assert "report-body" in response.text


def test_artifact_html_rejects_path_outside_reports(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "REPORTS", tmp_path)
    outside = tmp_path.parent / "outside.html"
    outside.write_text("secret", encoding="utf-8")
    case = tmp_path / "case-2"
    case.mkdir()
    (case / "html_report_context.json").write_text(
        json.dumps({"final_report_html_path": str(outside)}), encoding="utf-8"
    )

    identifier = web.artifact_id(case)
    with TestClient(web.app) as client:
        response = client.get(f"/web/artifacts/{identifier}/html")

    assert response.status_code == 404
