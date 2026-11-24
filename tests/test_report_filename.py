"""BUG-07: report filenames must stay within filesystem limits."""
import os

from orchestrator.nodes import safe_report_basename


def test_safe_report_basename_limits_length_and_is_stable():
    long_ioc = "A" * 1000

    first = safe_report_basename(long_ioc)
    second = safe_report_basename(long_ioc)

    assert len(first) <= 64
    assert first == second
    assert safe_report_basename("10.10.50.25") == "10.10.50.25"


def test_report_node_survives_1000_char_ioc(tmp_path, monkeypatch):
    from orchestrator import nodes

    monkeypatch.setattr(nodes, "generate_ai_analysis", lambda **kwargs: None)
    result = nodes.report_node({
        "ioc": "A" * 1000,
        "mode": "botsv1_offline",
        "output_dir": str(tmp_path),
    })

    name = os.path.basename(result["final_report_path"])
    assert len(name.encode("utf-8")) < 255
    assert result["status"] == "COMPLETED"
    assert os.path.exists(result["final_report_path"])
