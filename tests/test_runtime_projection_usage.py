import asyncio
from uuid import uuid4
import pytest
from orchestrator import web_api
from orchestrator.analyst_debugger import LLMBrain, debugger_scope, get_debugger
from langchain_openai import ChatOpenAI
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatResult, ChatGeneration


def test_runtime_projection_uses_only_recorded_ids_without_rewriting_saved_status(monkeypatch):
    identity = {"thread_id": str(uuid4()), "run_id": str(uuid4())}
    calls = []
    async def graph(path):
        calls.append(path)
        return {"status": "interrupted"}
    monkeypatch.setattr(web_api, "graph_api", graph)
    status = asyncio.run(web_api._recorded_runtime(identity))
    saved = {"runStatus": "running", "identity": identity}
    projected = web_api._project_runtime(saved, status)
    assert projected["runStatus"] == "interrupted" and projected["savedRunStatus"] == "running"
    assert saved["runStatus"] == "running"
    assert calls == [f"/threads/{identity['thread_id']}/runs/{identity['run_id']}"]
    assert asyncio.run(web_api._recorded_runtime({})) == {}


def test_existing_model_response_usage_is_logged_without_contents_or_fabricated_cost(tmp_path, monkeypatch):
    response = ChatResult(generations=[ChatGeneration(message=AIMessage(content="saved response", usage_metadata={"input_tokens": 17, "output_tokens": 3, "total_tokens": 20}))], llm_output={"token_usage": {"prompt_tokens": 17, "completion_tokens": 3, "prompt_cache_hit_tokens": 9}, "model_name": "configured-model"})
    monkeypatch.setattr(ChatOpenAI, "_generate", lambda *a, **k: response)
    model = LLMBrain(model="configured-model", api_key="test-only", max_retries=0)
    with debugger_scope(tmp_path):
        assert model.invoke([HumanMessage(content="sensitive prompt never logged here")]).content == "saved response"
    entry = get_debugger(tmp_path).timeline_events[-1]
    assert entry["event_type"] == "model_usage"
    assert entry["details"]["provider_usage"]["prompt_cache_hit_tokens"] == 9
    assert entry["details"]["actual_cost"] is None and entry["details"]["retry_attempts"] is None
    assert "sensitive prompt" not in str(entry) and "saved response" not in str(entry)


def test_model_failure_is_logged_then_reraised(tmp_path, monkeypatch):
    def fail(*a, **k):
        raise RuntimeError("failure")
    monkeypatch.setattr(ChatOpenAI, "_generate", fail)
    with debugger_scope(tmp_path), pytest.raises(RuntimeError):
        LLMBrain(model="configured-model", api_key="test-only").invoke("test")
    entry = get_debugger(tmp_path).timeline_events[-1]
    assert entry["status"] == "ERROR" and entry["details"]["error_type"] == "RuntimeError"


def test_case_qa_runtime_snapshot_preserves_saved_status_and_does_not_rewrite_artifact(tmp_path):
    import json
    from orchestrator import case_qa
    original={"case_id":"actual-case","execution_status":"running"}
    (tmp_path/'investigation.json').write_text(json.dumps(original))
    prompts=[]
    def model(prompt):
        prompts.append(prompt)
        return json.dumps({"answerable":True,"answer":"Interrupted snapshot","citations":["case:metadata"]})
    case_qa.answer_question(tmp_path,'Status',llm_call=model,runtime_snapshot={"runtime_status":"interrupted","checked_at":"actual-check"})
    assert '"execution_status": "interrupted"' in prompts[0] and '"saved_execution_status": "running"' in prompts[0]
    assert json.loads((tmp_path/'investigation.json').read_text())==original
