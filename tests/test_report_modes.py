"""Every supported mode and terminal route retains its original + extra HTML."""
import json
from pathlib import Path
import pytest

from orchestrator.html_report import compact_attack_graph, build_attack_graph, timeline_groups, render_case_folder
from orchestrator.report_data import assessment_from_results, attach_html_output


@pytest.mark.parametrize("node_name,status,filename", [
    ("close_benign_node", "closed_false_positive", "benign_case_summary"),
    ("fast_path_node", "closed_noise", "fast_path_summary"),
])
def test_early_exits_export_both_formats(tmp_path, node_name, status, filename):
    from orchestrator import nodes
    result = getattr(nodes, node_name)({"ioc": "example.test", "mode": "botsv1_offline", "output_dir": str(tmp_path)})
    assert result["status"] == status
    assert Path(result["final_report_path"]).name == filename + ".md"
    assert Path(result["final_report_html_path"]).name == filename + ".html"
    assert Path(result["final_report_html_path"]).is_file()
    assert filename + ".md" in Path(result["final_report_html_path"]).read_text(encoding="utf-8")


def test_offline_adapter_has_local_references_and_does_not_invent_guids():
    a = assessment_from_results({"mode": "botsv1_offline", "victim_ip": "192.0.2.10",
                                "host_evidence": {"suspicious_processes": [
                                    {"image": "cmd.exe", "command_line": "cmd.exe /c whoami", "parent_image": None}
                                ]}})
    assert a["processes"][0]["evidence_ref"]["index"].startswith("local-result:")
    assert not build_attack_graph(a, "example.test")["edges"]
    assert a["findings"][0]["timestamp"] is None


def test_adapter_never_uses_stale_results_for_uncollected_domains(tmp_path):
    (tmp_path / "log_collector_result.json").write_text('{"suspicious_processes":[{"image":"mshta.exe"}]}')
    a = assessment_from_results({"mode": "botsv1_offline", "output_dir": str(tmp_path)})
    assert a["processes"] == []


def test_adapter_failure_preserves_original_report(tmp_path):
    md = tmp_path / "original.md"
    md.write_text("keep", encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text("not valid json", encoding="utf-8")
    result = attach_html_output({"mode": "botsv1_offline", "output_dir": str(tmp_path),
                                 "host_evidence": {"output_file": str(bad)}}, {"final_report_path": str(md), "status": "COMPLETED"})
    assert result["final_report_html_path"] is None
    assert result["status"] == "COMPLETED"
    assert result["errors"]
    assert md.read_text(encoding="utf-8") == "keep"


def test_benchmark_cli_and_studio_export_html_with_independent_datasets(tmp_path, monkeypatch):
    from orchestrator import benchmark_runner as bench
    from orchestrator.graph import benchmark_graph
    monkeypatch.setattr(bench, "run_alert_triage", lambda **kwargs: {"matched_records_count": 2})
    monkeypatch.setattr(bench, "run_log_collector", lambda **kwargs: {"suspicious_processes": [{"image": "test.exe"}]})
    monkeypatch.setattr(bench, "run_network_analyzer", lambda **kwargs: {"feature_vector": {"flow_count": 3, "firewall_blocks_count": 1}})
    direct = bench.run_benchmark(output_dir=str(tmp_path / "cli"))
    graph_result = benchmark_graph.invoke({"mode": "benchmark", "ioc": "benchmark", "output_dir": str(tmp_path / "studio")})
    for result in (direct, graph_result):
        path = Path(result["final_report_html_path"])
        html = path.read_text(encoding="utf-8")
        assert path.name == "BENCHMARK_SCORECARD.html"
        assert "Skill Benchmark" in html
        assert "Luồng kiểm thử độc lập" in html
        assert "BENCHMARK_SCORECARD.md" in html
        assert "PASS" in html
        assert Path(render_case_folder(path.parent)).read_text(encoding="utf-8")


def test_timeline_groups_repetition_without_claiming_one_event():
    a = {"findings": [{"kind": "account_discovery", "status": "observed", "detail": f"whoami {i}",
                       "timestamp": f"2026-11-01T10:0{i}:00Z", "evidence_refs": [{"id": str(i)}]}
                      for i in range(4)]}
    nodes = timeline_groups(a, "example.test")
    assert len(nodes) == 1 and nodes[0]["count"] == 4
    assert nodes[0]["start"] != nodes[0]["end"]
    assert len(nodes[0]["refs"]) == 4


def test_compact_graph_does_not_join_disconnected_components():
    graph = {"nodes": [
        {"id": "a", "kind": "process", "label": "a.exe", "subtitle": "", "agent_id": "1", "detail": "a", "refs": []},
        {"id": "b", "kind": "process", "label": "b.exe", "subtitle": "", "agent_id": "1", "detail": "b", "refs": []}],
        "edges": []}
    assert compact_attack_graph(graph)["edges"] == []
