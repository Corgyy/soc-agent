"""SEC-02: OPENAI_API_KEY must not be sent to the DeepSeek endpoint."""
from orchestrator import llm


def _capture_brain(monkeypatch):
    captured = {}

    class FakeBrain:
        _llm_type = "LLMBrain"

        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr("orchestrator.analyst_debugger.LLMBrain", FakeBrain)
    return captured


def test_openai_fallback_uses_openai_model_and_endpoint(monkeypatch):
    captured = _capture_brain(monkeypatch)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai")
    monkeypatch.setenv("OPENAI_MODEL_NAME", "gpt-4o-mini")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)

    llm.get_deepseek_llm()

    assert captured["model"] == "gpt-4o-mini"
    assert captured.get("openai_api_base") != "https://api.deepseek.com"


def test_deepseek_settings_are_still_used(monkeypatch):
    captured = _capture_brain(monkeypatch)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-deepseek")
    monkeypatch.setenv("DEEPSEEK_MODEL", "deepseek-chat")
    monkeypatch.setenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")

    llm.get_deepseek_llm()

    assert captured["model"] == "deepseek-chat"
    assert captured["openai_api_base"] == "https://api.deepseek.com"
