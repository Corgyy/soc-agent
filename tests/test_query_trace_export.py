import json
from pathlib import Path
import pytest
from scripts.export_query_trace import export_query_trace


def test_exports_exact_recorded_dsl_without_changing_source(tmp_path):
    query = {"index_pattern": "wazuh-alerts-*,wazuh-archives-*", "pages": 3,
             "returned_count": 8, "truncated": False,
             "query": {"size": 100, "query": {"term": {"agent.id": "007"}}}}
    source = tmp_path / "triage_context.json"
    source.write_text(json.dumps({"ioc_investigated": "example", "query_history": [query]}), encoding="utf-8")
    original = source.read_bytes()
    result = export_query_trace(tmp_path)
    assert source.read_bytes() == original
    trace = json.loads(Path(result["json"]).read_text(encoding="utf-8"))
    assert trace["queries"] == [query]
    text = Path(result["dev_tools"]).read_text(encoding="utf-8")
    assert "GET /wazuh-alerts-*,wazuh-archives-*/_search" in text
    assert "pages=3" in text


def test_rejects_injected_dev_tools_request(tmp_path):
    (tmp_path / "run_summary.json").write_text(json.dumps({"queries_history": [
        {"index_pattern": "alerts\nDELETE /other", "query": {}}
    ]}), encoding="utf-8")
    with pytest.raises(ValueError):
        export_query_trace(tmp_path)
    assert not (tmp_path / "wazuh_queries.http").exists()


def test_falls_back_to_studio_trace_when_summary_has_no_queries(tmp_path):
    (tmp_path / "run_summary.json").write_text('{}')
    (tmp_path / "triage_context.json").write_text(json.dumps({"query_history": [
        {"index_pattern": "alerts-*", "query": {"query": {"match_all": {}}}}
    ]}), encoding="utf-8")
    assert export_query_trace(tmp_path)["query_count"] == 1
