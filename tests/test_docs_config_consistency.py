"""M-01..M-10: current docs must match the lab and deployed graph."""
from pathlib import Path


def _read(path):
    return Path(path).read_text(encoding="utf-8")


def test_live_cluster_guide_matches_lab():
    text = _read("docs/guides/04_wazuh_live_cluster.md")

    assert "docker_default" in text
    assert "wazuh-docker_default" not in text
    assert "15150" in text
    assert "wazuh_local_rules.xml" in text
    assert "--force-recreate" in text


def test_readme_uses_current_network_name():
    text = _read("README.md")

    assert "wazuh-docker_default" not in text
    assert "docker_default" in text


def test_agent_workflow_lists_current_nodes():
    text = _read("docs/architecture/agent-workflow.md")

    for node in (
        "triage", "reject_input", "step_executor", "close_benign", "recon",
        "host_investigation", "network_investigation", "correlation",
        "pivot_recon", "reporting",
    ):
        assert node in text


def test_architecture_guide_has_current_implementation_status():
    text = _read("docs/architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md")

    assert "Trạng thái triển khai" in text
    assert "Sigma" in text


def test_ground_truth_topology_is_current():
    text = _read("docs/evaluation/lab_scenarios_truth.md")

    assert "Thanh" in text
    assert "10.10.20.1" in text
