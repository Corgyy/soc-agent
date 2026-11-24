"""The readiness CLI distinguishes configuration from a successful LLM call."""
from unittest.mock import Mock
from scripts import check_llm


def test_missing_key_does_not_initialize_or_call_llm(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    factory = Mock()
    monkeypatch.setattr(check_llm, "get_deepseek_llm", factory)
    result = check_llm.check_llm(probe=True)
    assert result["status"] == "missing_api_key"
    assert not result["probe_attempted"]
    factory.assert_not_called()


def test_configuration_alone_does_not_claim_model_responded(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-only-not-a-real-key")
    model = Mock()
    monkeypatch.setattr(check_llm, "get_deepseek_llm", lambda: model)
    result = check_llm.check_llm()
    assert result["status"] == "configured_not_probed"
    assert not result["probe_succeeded"]
    model.invoke.assert_not_called()


def test_probe_requires_response_without_echoing_content(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-only-not-a-real-key")
    model = Mock()
    model.invoke.return_value = Mock(content="OK")
    monkeypatch.setattr(check_llm, "get_deepseek_llm", lambda: model)
    result = check_llm.check_llm(probe=True)
    assert result["status"] == "ready"
    assert result["probe_succeeded"]
    assert "OK" not in str(result)
    model.invoke.assert_called_once()


def test_failed_request_does_not_print_sensitive_error(monkeypatch, capsys):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-only-not-a-real-key")
    model = Mock()
    model.invoke.side_effect = RuntimeError("private request details")
    monkeypatch.setattr(check_llm, "get_deepseek_llm", lambda: model)
    result = check_llm.check_llm(probe=True)
    assert result["status"] == "probe_failed"
    assert result["error_type"] == "RuntimeError"
    assert "private request details" not in str(result) + capsys.readouterr().out


# =============================================================================
# KIỂM THỬ XỬ LÝ NGOẠI LỆ CỦA LLM (AI EXCEPTION & MALFORMED RECOVERY TESTS)
# =============================================================================

from orchestrator.llm import (
    generate_initial_hypothesis_with_llm,
    evaluate_re_triage_evidence,
    generate_ai_analysis,
)


def test_initial_hypothesis_malformed_json_fallback(monkeypatch):
    """Khi LLM trả về JSON dị dạng / vỡ cú pháp, hệ thống phải tự động fallback sang Rule-based."""
    model = Mock()
    model.invoke.return_value = Mock(content="{invalid_json: missing_quotes_and_brackets")
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda **kwargs: model)

    result = generate_initial_hypothesis_with_llm(
        ioc="40.80.148.42",
        attacker_ip="40.80.148.42",
        victim_ip="192.168.1.50",
        is_victim_internal=True,
        top_signatures=[{"signature": "ET WEB_SERVER Possible SQL Injection Attempt", "count": 10}],
        matched_count=10,
    )
    assert result is not None
    assert result.get("llm_provider") == "rule_based_fallback"
    assert result.get("mitre_technique_hypothesis") == "T1190"
    assert "SQL" in result.get("suspected_intent", "") or "Web" in result.get("suspected_intent", "")


def test_initial_hypothesis_api_timeout_fallback(monkeypatch):
    """Khi LLM bị Timeout / ngắt kết nối mạng, không được làm sập luồng điều tra Triage."""
    model = Mock()
    model.invoke.side_effect = TimeoutError("DeepSeek API connection timed out (60s)")
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda **kwargs: model)

    result = generate_initial_hypothesis_with_llm(
        ioc="10.0.0.99",
        attacker_ip="10.0.0.99",
        victim_ip="10.0.0.5",
        is_victim_internal=True,
        top_signatures=[{"signature": "ET SCAN Nmap Scripting Engine", "count": 2}],
        matched_count=2,
    )
    assert result is not None
    assert result.get("llm_provider") == "rule_based_fallback"
    assert result.get("mitre_technique_hypothesis") in ("T1595", "T1190")


def test_initial_hypothesis_markdown_wrapped_json_parsing(monkeypatch):
    """Khi LLM bọc JSON trong Markdown codeblock (```json ... ```), hệ thống phải bóc tách sạch sẽ."""
    model = Mock()
    mock_payload = """```json
{
  "suspected_intent": "Khai thác lỗ hổng Web SQL Injection",
  "mitre_technique_hypothesis": "T1190",
  "threat_level": "HIGH",
  "what_to_verify_next": "Kiểm tra HTTP status code và payload trong URI"
}
```"""
    model.invoke.return_value = Mock(content=mock_payload)
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda **kwargs: model)

    result = generate_initial_hypothesis_with_llm(
        ioc="40.80.148.42",
        attacker_ip="40.80.148.42",
        victim_ip="192.168.1.50",
        is_victim_internal=True,
        top_signatures=[],
        matched_count=1,
    )
    assert result is not None
    assert result.get("llm_provider") == "LLMBrain"
    assert result.get("mitre_technique_hypothesis") == "T1190"
    assert result.get("threat_level") == "HIGH"


def test_re_triage_malformed_json_fallback_to_playbook(monkeypatch):
    """Khi Trọng tài Re-Triage nhận phản hồi LLM dạng text rác, tự động đối soát tiêu chí Playbook."""
    model = Mock()
    model.invoke.return_value = Mock(content="Xin lỗi, tôi là mô hình ngôn ngữ và không thể trả lời.")
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda: model)

    hypothesis = {"suspected_intent": "Truy cập lsass.exe", "mitre_technique_hypothesis": "T1003.001"}
    evidence = {
        "image": "rundll32.exe",
        "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 lsass.dmp full",
        "granted_access": "0x1fffff",
    }

    decision = evaluate_re_triage_evidence(hypothesis, evidence, step_index=1)
    assert decision["verdict"] == "CONFIRMED_MALICIOUS"
    assert decision["action"] == "ESCALATE_FULL_IR"
    assert "comsvcs.dll" in str(decision.get("cited_evidence", ""))
    assert "playbook" in decision["reasoning"].lower()


def test_re_triage_timeout_fallback_to_playbook_benign(monkeypatch):
    """Khi LLM timeout trong Re-Triage, tiêu chí Playbook nhận diện MsMpEng an toàn (Zero False Alarm)."""
    model = Mock()
    model.invoke.side_effect = TimeoutError("Request timed out")
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda: model)

    hypothesis = {"suspected_intent": "Quét tiến trình", "mitre_technique_hypothesis": "T1003.001"}
    evidence = {
        "image": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
        "command_line": "MsMpEng.exe",
    }

    decision = evaluate_re_triage_evidence(hypothesis, evidence, step_index=2)
    assert decision["verdict"] == "BENIGN"
    assert decision["action"] == "CLOSE_FALSE_POSITIVE"
    assert "defender" in decision["reasoning"].lower() or "msmpeng" in decision["reasoning"].lower()


def test_generate_ai_analysis_exception_returns_none_safely(monkeypatch):
    """Khi tạo báo cáo AI tổng hợp bị lỗi kết nối hoặc quota limit, hệ thống trả về None an toàn (Zero-Crash)."""
    model = Mock()
    model.invoke.side_effect = ConnectionResetError("Remote host closed connection")
    monkeypatch.setattr("orchestrator.llm.get_deepseek_llm", lambda: model)

    result = generate_ai_analysis(
        ioc="10.0.0.1",
        attacker_ip="10.0.0.1",
        victim_ip="10.0.0.2",
        target_timestamp="2026-11-20T12:00:00Z",
        triage_data={},
        recon_data={},
        log_data={},
        net_data={},
        manifest_data={},
        pivot_summary={},
    )
    assert result is None  # Zero-Crash, không quăng lỗi ra ngoài làm sập luồng xuất báo cáo HTML/MD
