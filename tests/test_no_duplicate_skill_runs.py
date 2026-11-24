"""BUG-13: reuse collected evidence and keep hypothesis classification deterministic."""
from types import SimpleNamespace


def test_host_node_reuses_existing_evidence(tmp_path, monkeypatch):
    from orchestrator import nodes

    calls = []
    monkeypatch.setattr(nodes, "run_log_collector", lambda **kwargs: calls.append(1) or {
        "suspicious_processes": [{"image": "x.exe", "command_line": "x.exe"}],
        "file_creation_events": [],
        "auth_anomalies": [],
    })

    state = {
        "output_dir": str(tmp_path),
        "victim_ip": "10.0.0.1",
        "target_timestamp": "2026-11-13T08:00:00Z",
        "target_domains": ["host"],
        "host_evidence": None,
    }
    first = nodes.host_node(state)
    second = nodes.host_node({**state, "host_evidence": first["host_evidence"]})

    assert len(calls) == 1
    assert second["host_evidence"].get("status") == "REUSED"
    assert second["verification_chain"][0].get("status") == "REUSED"


def test_network_node_reuses_existing_evidence(tmp_path, monkeypatch):
    from orchestrator import nodes

    calls = []
    monkeypatch.setattr(nodes, "run_network_analyzer", lambda **kwargs: calls.append(1) or {
        "feature_vector": {"flow_count": 1},
        "critical_findings": [],
        "suspicious_uris": [],
    })

    state = {
        "output_dir": str(tmp_path),
        "attacker_ip": "10.0.0.99",
        "ioc": "10.0.0.99",
        "target_timestamp": "2026-11-13T08:00:00Z",
        "target_domains": ["network"],
        "network_evidence": None,
    }
    first = nodes.network_node(state)
    second = nodes.network_node({**state, "network_evidence": first["network_evidence"]})

    assert len(calls) == 1
    assert second["network_evidence"].get("status") == "REUSED"


def test_initial_hypothesis_uses_temperature_zero(monkeypatch):
    from orchestrator import llm

    captured = {}

    class FakeLLM:
        def invoke(self, messages):
            return SimpleNamespace(content=(
                '{"suspected_intent":"recon","mitre_technique_hypothesis":"T1046",'
                '"threat_level":"MEDIUM","what_to_verify_next":"verify"}'
            ))

    monkeypatch.setattr(llm, "get_deepseek_llm", lambda **kwargs: captured.update(kwargs) or FakeLLM())

    llm.generate_initial_hypothesis_with_llm(
        ioc="10.0.0.1", attacker_ip="10.0.0.1", victim_ip="Unknown",
        is_victim_internal=False, top_signatures=[], matched_count=1,
    )

    assert captured.get("temperature") == 0.0
