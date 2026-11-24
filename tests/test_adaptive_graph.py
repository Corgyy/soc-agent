import os
import pytest
from orchestrator.graph import graph, route_after_triage
from orchestrator.state import CaseState
from orchestrator.mitre_provider import MitreAttckProvider
from orchestrator.wazuh_query_generator import build_wazuh_query, check_case_first, calculate_time_window

def test_mitre_provider_lookup():
    """Kiểm thử tra cứu Kỹ thuật MITRE offline."""
    provider = MitreAttckProvider()
    
    # Tra cứu chính xác
    t1059 = provider.get_technique("T1059.001")
    assert t1059 is not None
    assert t1059.id == "T1059.001"
    assert "Execution" in t1059.tactics
    assert len(t1059.data_sources) > 0
    
    # Tra cứu sub-technique có thật trong toàn bộ 867 kỹ thuật MITRE
    t1110_001 = provider.get_technique("T1110.001")
    assert t1110_001 is not None
    assert t1110_001.id == "T1110.001"
    assert t1110_001.name == "Password Guessing"

    # Tra cứu fallback từ sub-technique giả định không tồn tại -> fallback về T1110 cha
    t1110_fake = provider.get_technique("T1110.999")
    assert t1110_fake is not None
    assert t1110_fake.id == "T1110"
    assert "Credential Access" in t1110_fake.tactics

def test_wazuh_query_generator_dsl_builder():
    """Kiểm thử cơ chế Schema-Constrained Slot-Filling cho Wazuh OpenSearch DSL."""
    # 1. Truy vấn Process
    q_proc = build_wazuh_query(
        entity_type="process",
        query_params={"image": "powershell.exe", "command_line": "-enc *"},
        time_anchor="2026-10-27T11:43:05Z",
        window_minutes_before=10,
        window_minutes_after=5,
        limit=50
    )
    assert q_proc["size"] == 50
    filter_list = q_proc["query"]["bool"]["filter"]
    assert len(filter_list) >= 2 # Có time range + match/wildcard
    
    # 2. Kiểm thử Case-First Retrieval
    history = [
        {
            "entity_type": "process",
            "query_params": {"image": "powershell.exe"},
            "cached_results": [{"_id": "1", "data": {"win": {"eventdata": {"image": "powershell.exe"}}}}]
        }
    ]
    cached = check_case_first(history, "process", {"image": "powershell.exe"})
    assert cached is not None
    assert len(cached) == 1
    
    not_cached = check_case_first(history, "process", {"image": "cmd.exe"})
    assert not_cached is None

def test_adaptive_graph_routers():
    """Kiểm thử logic rẽ nhánh thích ứng theo Tier."""
    # 1. INFORMATIONAL_ONLY -> vẫn điều tra đầy đủ (A2)
    state_info: CaseState = {
        "ioc": "scan_test",
        "status": "INFORMATIONAL_ONLY",
        "triage_context": {"status": "INFORMATIONAL_ONLY"},
        "investigation_tier": "single_domain",
        "target_domains": ["network"]
    } # type: ignore
    assert route_after_triage(state_info) == "recon"
    
    # 2. Tier 2 Single-Domain Host -> Đi vào trục điều tra chuyên sâu
    state_single_host: CaseState = {
        "ioc": "192.168.1.10",
        "investigation_tier": "single_domain",
        "target_domains": ["host"]
    } # type: ignore
    assert route_after_triage(state_single_host) == "recon"
    
    # 3. Tier 3 Full IR -> Đi vào trục điều tra chuyên sâu
    state_full: CaseState = {
        "ioc": "40.80.148.42",
        "investigation_tier": "full_ir",
        "target_domains": ["host", "network"]
    } # type: ignore
    assert route_after_triage(state_full) == "recon"

def test_missing_ioc_evidence_does_not_close_false_positive(tmp_path):
    """No matching telemetry must never be treated as proof of a false positive."""
    out_dir = str(tmp_path)
    initial_state = {
        "ioc": "scan_port_probe",
        "mode": "botsv1_offline",
        "dataset_mode": "standard",
        "output_dir": out_dir,
        "alert_file": None,
        "sysmon_file": None,
        "network_file": None,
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
    
    res = graph.invoke(initial_state)
    assert res["status"] not in ["closed_noise", "closed_false_positive"]
    assert res["final_report_path"] is not None
    assert os.path.exists(res["final_report_path"])
    assert len(res["verification_chain"]) >= 2 # Triage + investigation

def test_playbook_engine_resolution():
    """Kiểm thử động cơ phân giải Playbook 3 cấp độ (3-Tier Playbook Resolution)."""
    from orchestrator.playbook_engine import PlaybookEngine
    pe = PlaybookEngine()
    
    # 1. Level 1 - Exact Technique
    r1 = pe.resolve_playbook("T1059.001")
    assert "Level 1" in r1["resolution_level"]
    assert r1["playbook"]["playbook_id"] == "PB-MITRE-T1059-POWERSHELL"
    assert len(r1["playbook"]["investigation_chain"]) >= 2
    
    # 2. Level 2 - Tactic Fallback
    r2 = pe.resolve_playbook("T1005") # Collection
    assert "Level 2" in r2["resolution_level"]
    assert "TA0009" in r2["playbook"]["playbook_id"]
    
    # 3. Level 3 - Dynamic Autonomous Synthesis
    r3 = pe.resolve_playbook("T9999_UNKNOWN")
    assert "Level 3" in r3["resolution_level"]
    assert "PB-SYNTHETIC" in r3["playbook"]["playbook_id"]
    assert len(r3["playbook"]["investigation_chain"]) >= 1
