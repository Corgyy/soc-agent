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
