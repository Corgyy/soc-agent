"""BUG-02: audit logger must not leak between investigation runs."""
import os

from orchestrator.analyst_debugger import debugger, debugger_scope, get_debugger


def test_debugger_instances_are_scoped_by_output_dir(tmp_path):
    run_a = str(tmp_path / "run-a")
    run_b = str(tmp_path / "run-b")

    with debugger_scope(run_a):
        debugger.record_timeline_event("TEST", "run-a", "action-a", "intent-a")
    with debugger_scope(run_b):
        debugger.record_timeline_event("TEST", "run-b", "action-b", "intent-b")

    assert [e["actor"] for e in get_debugger(run_a).timeline_events] == ["run-a"]
    assert [e["actor"] for e in get_debugger(run_b).timeline_events] == ["run-b"]


def test_exported_trace_contains_only_its_own_run(tmp_path):
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"

    with debugger_scope(str(run_a)):
        debugger.record_timeline_event("TEST", "run-a", "only-in-a", "intent")
        debugger.export_debug_reports(str(run_a), "ioc-a")
    with debugger_scope(str(run_b)):
        debugger.record_timeline_event("TEST", "run-b", "only-in-b", "intent")
        debugger.export_debug_reports(str(run_b), "ioc-b")

    trace_a = (run_a / "ANALYST_EXECUTION_TRACE.md").read_text(encoding="utf-8")
    trace_b = (run_b / "ANALYST_EXECUTION_TRACE.md").read_text(encoding="utf-8")
    assert "only-in-a" in trace_a and "only-in-b" not in trace_a
    assert "only-in-b" in trace_b and "only-in-a" not in trace_b


def test_triage_resets_previous_run_with_same_output_dir(tmp_path, monkeypatch):
    from orchestrator import nodes

    monkeypatch.setattr(nodes, "run_alert_triage", lambda **kwargs: {
        "matched_records_count": 0,
        "inferred_entities": {"attacker_ip": "10.0.0.9", "victim_ip": "Unknown"},
        "timeline": {"first_seen": "2026-11-13T10:00:00Z", "recommended_window_minutes": 10},
        "top_signatures": [],
    })
    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", lambda **kwargs: {
        "mitre_technique_hypothesis": "T1046",
        "suspected_intent": "test",
        "threat_level": "MEDIUM",
        "llm_provider": "test",
    })

    state = {
        "ioc": "10.0.0.9",
        "mode": "botsv1_offline",
        "output_dir": str(tmp_path),
        "alert_file": os.path.join(str(tmp_path), "alerts.json"),
        "sysmon_file": os.path.join(str(tmp_path), "sysmon.json"),
        "queries_history": [],
        "verification_chain": [],
        "errors": [],
    }
    with debugger_scope(str(tmp_path)):
        debugger.record_timeline_event("TEST", "stale-run", "STALE-EVENT", "intent")
    # Graph bắt đầu run mới: scope theo output_dir + reset trước triage.
    with debugger_scope(str(tmp_path)):
        debugger.reset()
        nodes.triage_node(state)
        assert all(e.get("action") != "STALE-EVENT" for e in debugger.timeline_events)
