import os
import pytest
from orchestrator.state import CaseState

def test_botsv1_triage_does_not_drop_to_fast_path(tmp_path):
    """
    TDD Step 1 (RED): Tái hiện và ngăn chặn lỗi hồi quy (Regression Test).
    IOC 40.80.148.42 trong kịch bản BOTSv1 nhắm tới máy chủ Joomla nội bộ 192.168.250.70
    với hàng loạt chữ ký Web Exploitation (SQLi, XSS, CVE-2014-6271).
    BẮT BUỘC KHÔNG ĐƯỢC bị phân loại nhầm thành fast_path.
    """
    from orchestrator.nodes import triage_node
    if not os.path.exists("./data/alerts_trigger_botsv1.json"):
        pytest.skip("BOTSv1 dataset is not installed")
    
    state: CaseState = {
        "ioc": "40.80.148.42",
        "mode": "botsv1_offline",
        "dataset_mode": "standard",
        "output_dir": str(tmp_path),
        "alert_file": "./data/alerts_trigger_botsv1.json",
        "sysmon_file": "./data/sysmon_logs_botsv1.json",
        "network_file": "./data/network_streams_botsv1.json",
        "time_window_minutes": 10,
        "queries_history": [],
        "verification_chain": [],
        "errors": []
    } # type: ignore
    
    out = triage_node(state)
    
    # Khẳng định: Không bao giờ được là fast_path!
    assert out.get("investigation_tier") != "fast_path", (
        f"Lỗi nghiêm trọng: 40.80.148.42 bị gán nhầm vào {out.get('investigation_tier')} thay vì full_ir"
    )
    assert out.get("investigation_tier") == "full_ir"
    assert out.get("mitre_context", {}).get("technique", {}).get("id") == "T1190"

def test_re_triage_evaluation_decision_benign():
    """Kiểm thử cơ chế Trọng tài Re-Triage phán quyết vô hại (BENIGN) cho Antivirus."""
    from orchestrator.llm import evaluate_re_triage_evidence
    
    hypothesis = {
        "suspected_intent": "Truy cập bộ nhớ lsass.exe",
        "mitre_technique_hypothesis": "T1003.001"
    }
    evidence = {
        "image": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
        "command_line": "MsMpEng.exe",
        "granted_access": "0x1410",
        "file_created": None
    }
    
    decision = evaluate_re_triage_evidence(hypothesis, evidence, step_index=1)
    assert decision["verdict"] == "BENIGN"
    assert decision["action"] == "CLOSE_FALSE_POSITIVE"
    assert "defender" in decision["reasoning"].lower() or "msmpeng" in decision["reasoning"].lower()

def test_re_triage_evaluation_decision_malicious():
    """Kiểm thử cơ chế Trọng tài Re-Triage phán quyết độc hại (CONFIRMED_MALICIOUS)."""
    from orchestrator.llm import evaluate_re_triage_evidence
    
    hypothesis = {
        "suspected_intent": "Truy cập bộ nhớ lsass.exe",
        "mitre_technique_hypothesis": "T1003.001"
    }
    evidence = {
        "image": "rundll32.exe",
        "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\lsass.dmp full",
        "granted_access": "0x1fffff",
        "file_created": "C:\\temp\\lsass.dmp"
    }
    
    decision = evaluate_re_triage_evidence(hypothesis, evidence, step_index=1)
    assert decision["verdict"] == "CONFIRMED_MALICIOUS"
    assert decision["action"] == "ESCALATE_FULL_IR"

def test_code_sanity_check_vetoes_hallucination():
    """Kiểm thử cơ chế Code Sanity Check phủ quyết LLM nếu phát hiện dấu hiệu độc hại."""
    from orchestrator.llm import code_sanity_guardrail
    
    # Giả sử LLM bị ảo giác phán quyết BENIGN cho tiến trình độc hại
    evidence = {
        "image": "C:\\Users\\victim\\AppData\\Local\\Temp\\mimikatz.exe",
        "command_line": "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\"",
        "file_created": None
    }
    
    safe_decision = code_sanity_guardrail(
        verdict="BENIGN",
        action="CLOSE_FALSE_POSITIVE",
        evidence=evidence
    )
    # Python code sanity check PHẢI phủ quyết (VETO)
    assert safe_decision["action"] == "ESCALATE_FULL_IR"
    assert safe_decision["code_sanity_check"] == "VETOED"

def test_generate_mitre_technique_mapping_dynamic():
    """Kiểm thử ánh xạ kỹ thuật MITRE ATT&CK động từ STIX & Evidence, không dùng if-else hardcode."""
    from orchestrator.llm import generate_mitre_technique_mapping
    from orchestrator.mitre_provider import MitreAttckProvider
    
    provider = MitreAttckProvider()
    hypothesis = {
        "suspected_intent": "Khai thác ứng dụng Web công khai",
        "mitre_technique_hypothesis": "T1190"
    }
    top_signatures = [{"signature": "ET WEB_SERVER Possible SQL Injection", "count": 10}]
    suspicious_processes = [{"image": "cmd.exe", "command_line": "cmd.exe /c whoami"}]
    file_events = [{"target_filename": "webshell.aspx", "image": "w3wp.exe"}]
    critical_network = [{"type": "HTTP_URI", "value": "/cmd.aspx", "context": "Webshell access"}]
    
    mapping = generate_mitre_technique_mapping(
        initial_hypothesis=hypothesis,
        top_signatures=top_signatures,
        suspicious_processes=suspicious_processes,
        file_events=file_events,
        critical_network=critical_network,
        mitre_provider=provider
    )
    assert isinstance(mapping, list)
    assert len(mapping) >= 1
    # Phần tử đầu tiên ít nhất phải chứa thông tin chính xác từ STIX Provider
    first = mapping[0]
    assert "tactic" in first
    assert "technique_id" in first
    assert "technique_name" in first
    assert "observed_evidence" in first
