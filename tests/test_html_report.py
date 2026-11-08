"""Additive report output, source-grounded edges, and hostile log rendering."""
import json
from pathlib import Path

from orchestrator.html_report import build_attack_graph, render_html_report, render_case_folder


def process(identifier, guid, parent=None, agent="a"):
    return {"image": identifier + ".exe", "command_line": identifier, "time": "2026-11-01T10:00:00Z",
            "agent_id": agent, "process_guid": guid, "parent_process_guid": parent,
            "evidence_ref": {"index": "archive", "id": identifier}}


def finding(proc, detail="A command", status="suspicious"):
    return {"kind": "signed_binary_script_execution", "detail": detail, "status": status,
            "timestamp": proc["time"], "technique_id": "T1218.005",
            "evidence_refs": [proc["evidence_ref"]]}


def test_edges_require_guid_and_same_host():
    parent, child, unrelated = process("parent", "g1"), process("child", "g2", "g1"), process("other-host", "g3", "g1", "b")
    a = {"processes": [parent, child, unrelated], "findings": [finding(child), finding(unrelated)]}
    graph = build_attack_graph(a, "203.0.113.5")
    assert len(graph["edges"]) == 1
    nodes = {n["id"]: n for n in graph["nodes"]}
    edge = graph["edges"][0]
    assert nodes[edge["source"]]["label"] == "parent.exe"
    assert nodes[edge["target"]]["label"] == "child.exe"


def test_network_missing_process_create_is_unlinked():
    proc = process("command", "cmd-guid")
    a = {"processes": [proc], "findings": [finding(proc)], "connections": [
        {"agent_id": "a", "process_guid": "missing-guid", "destination_ip": "203.0.113.5",
         "destination_port": "6123", "image": "separate.exe", "evidence_ref": {"index": "archive", "id": "net"}}]}
    graph = build_attack_graph(a, "203.0.113.5")
    network = next(n for n in graph["nodes"] if n["kind"] == "network")
    assert network["missing_link"]
    assert not any(edge["target"] == network["id"] for edge in graph["edges"])


def test_network_known_process_uses_exact_guid():
    proc = process("command", "known")
    a = {"processes": [proc], "findings": [finding(proc)], "connections": [
        {"agent_id": "a", "process_guid": "known", "destination_ip": "203.0.113.5",
         "destination_port": "6123", "evidence_ref": {"id": "net"}}]}
    assert build_attack_graph(a, "203.0.113.5")["edges"][0]["kind"] == "process_guid"


def test_guid_match_with_backwards_time_is_marked_for_review():
    parent, child = process("parent", "g1"), process("child", "g2", "g1")
    child["time"] = "2026-10-30T10:00:00Z"
    graph = build_attack_graph({"processes": [parent, child], "findings": [finding(child)]}, "example")
    assert graph["edges"][0]["time_conflict"]


def test_untrusted_html_is_text_and_template_values_are_not_recursive(tmp_path):
    proc = process("hostile", "g1")
    payload = '</pre><script>alert("bad")</script><img src=x onerror=alert(1)>@@GAPS@@'
    proc["command_line"] = payload
    path = render_html_report({"ioc": "test", "evidence_assessment": {
        "processes": [proc], "findings": [finding(proc, payload)]}}, tmp_path, llm_review=payload)
    html = Path(path).read_text(encoding="utf-8")
    assert '<script>alert("bad")</script>' not in html
    assert '<img src=x' not in html
    assert '&lt;script&gt;' in html
    assert '@@GAPS@@' in html  # untrusted value stays text, not a template slot
    assert 'default-src &#x27;none&#x27;' not in html
    assert "default-src 'none'" in html


def test_saved_case_adds_html_without_modifying_markdown_or_json(tmp_path):
    (tmp_path / "evidence_assessment.json").write_text(json.dumps({"event_count": 0}), encoding="utf-8")
    (tmp_path / "triage_context.json").write_text(json.dumps({"ioc_investigated": "example.test"}), encoding="utf-8")
    md = tmp_path / "IR_REPORT_example.test.md"
    md.write_text("Original Markdown", encoding="utf-8")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    output = Path(render_case_folder(tmp_path))
    assert output.suffix == ".html"
    for name, content in before.items():
        assert (tmp_path / name).read_bytes() == content
    assert "Chưa đủ bằng chứng" in output.read_text(encoding="utf-8")


def test_live_report_exposes_both_formats(tmp_path, monkeypatch):
    from orchestrator import nodes
    monkeypatch.setattr(nodes, "generate_ai_analysis", lambda **kwargs: None)
    result = nodes.report_node({"mode": "wazuh_live", "ioc": "example.test", "output_dir": str(tmp_path)})
    assert Path(result["final_report_path"]).suffix == ".md"
    assert Path(result["final_report_html_path"]).is_file()
    assert not result["errors"]


def test_html_failure_does_not_prevent_markdown_report(tmp_path, monkeypatch):
    from orchestrator import nodes
    monkeypatch.setattr(nodes, "generate_ai_analysis", lambda **kwargs: None)
    def fail(*args, **kwargs):
        raise OSError("unavailable")
    monkeypatch.setattr(nodes, "render_html_report", fail)
    result = nodes.report_node({"mode": "wazuh_live", "ioc": "example.test", "output_dir": str(tmp_path)})
    assert Path(result["final_report_path"]).is_file()
    assert result["final_report_html_path"] is None
    assert result["errors"]
