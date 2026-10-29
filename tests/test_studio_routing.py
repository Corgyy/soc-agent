import pytest
import os
from orchestrator.graph import graph, benchmark_graph
from orchestrator.observability import (
    is_placeholder_key,
    is_langsmith_enabled,
    get_run_config,
    format_cognitive_metadata
)

def test_observability_placeholder_detection():
    # Các giá trị placeholder hoặc rỗng
    assert is_placeholder_key("") is True
    assert is_placeholder_key(None) is True
    assert is_placeholder_key("PLACEHOLDER_LANGSMITH_API_KEY") is True
    assert is_placeholder_key("lsv2_pt_your_key_here") is True
    assert is_placeholder_key("   ") is True
    
    # Giá trị key thật giả định
    assert is_placeholder_key("lsv2_pt_abcdef1234567890_fedcba") is False

def test_observability_run_config_generation():
    cfg = get_run_config(mode="botsv1_offline", ioc="40.80.148.42", dataset_mode="standard")
    assert cfg["run_name"] == "SOC-IR-botsv1_offline-40.80.148.42"
    assert "botsv1_offline" in cfg["tags"]
    assert "ioc:40.80.148.42" in cfg["tags"]
    assert cfg["metadata"]["mode"] == "botsv1_offline"

    bench_cfg = get_run_config(mode="benchmark", ioc="BENCHMARK_TARGET")
    assert bench_cfg["run_name"] == "SOC-Benchmark"
    assert "benchmark" in bench_cfg["tags"]

def test_graph_benchmark_routing():
    """Kiểm tra StateGraph tự động rẽ nhánh sang benchmark_runner khi mode == 'benchmark'."""
    initial_state = {
        "ioc": "BENCHMARK_TEST",
        "mode": "benchmark",
        "dataset_mode": "standard",
        "alert_file": None,
        "sysmon_file": None,
        "network_file": None,
        "output_dir": "./reports",
        "attacker_ip": None,
        "victim_ip": None,
        "target_timestamp": None,
        "time_window_minutes": 10,
        "triage_context": None,
        "initial_recon": None,
        "host_evidence": None,
        "network_evidence": None,
        "correlation_results": None,
        "pivot_manifest": None,
        "pivot_summary": None,
        "attack_timeline": None,
        "final_report_path": None,
        "final_report_md": None,
        "verification_chain": [],
        "status": "INITIALIZED",
        "errors": []
    }

    config = get_run_config(mode="benchmark", ioc="BENCHMARK_TEST")
    final_state = benchmark_graph.invoke(initial_state, config=config)

    assert final_state["status"] == "BENCHMARK_COMPLETED"
    assert "final_report_path" in final_state
    assert os.path.exists(final_state["final_report_path"])
    assert "BENCHMARK SCORECARD" in final_state["final_report_md"].upper()
    assert len(final_state["verification_chain"]) >= 1
    assert final_state["verification_chain"][0]["tool"] == "benchmark_runner.py"

def test_cognitive_metadata_formatting():
    """Kiểm thử chuẩn hóa siêu dữ liệu XAI / Cognitive Tracing hiển thị trên LangSmith."""
    hypothesis = {
        "suspected_intent": "Khai thác lỗ hổng Web Joomla SQLi",
        "mitre_technique_hypothesis": "T1190",
        "threat_level": "CRITICAL"
    }
    meta = format_cognitive_metadata(
        initial_hypothesis=hypothesis,
        re_triage_verdict="CONFIRMED_MALICIOUS",
        re_triage_action="ESCALATE_FULL_IR",
        re_triage_reasoning="Web Server spawn cmd.exe",
        mitre_technique="T1190"
    )
    assert meta["hypothesis_intent"] == "Khai thác lỗ hổng Web Joomla SQLi"
    assert meta["hypothesis_technique"] == "T1190"
    assert meta["hypothesis_threat_level"] == "CRITICAL"
    assert meta["re_triage_verdict"] == "CONFIRMED_MALICIOUS"
    assert meta["re_triage_action"] == "ESCALATE_FULL_IR"
    assert meta["re_triage_reasoning"] == "Web Server spawn cmd.exe"
    assert meta["mitre_technique"] == "T1190"
