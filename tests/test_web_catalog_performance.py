import asyncio

from orchestrator import web_api


def test_saved_catalog_does_not_wait_for_runtime(monkeypatch, tmp_path):
    saved = {"id": "case-1", "runStatus": "running", "identity": {"thread_id": "recorded"}}
    monkeypatch.setattr(web_api.case_store, "list_cases", lambda **kwargs: [saved])
    async def unavailable(*args):
        raise AssertionError("Saved list must not depend on runtime availability")
    monkeypatch.setattr(web_api, "_recorded_runtime", unavailable)
    result = asyncio.run(web_api._projected_cases(root=tmp_path, include_runtime=False))
    assert result[0]["runStatus"] == "running"
    assert result[0]["savedRunStatus"] == "running"
    assert result[0]["runtimeStatus"] is None
    assert "runtimeCheckedAt" not in result[0]
    assert "savedRunStatus" not in saved


def test_catalog_coalesces_readers_and_expires(monkeypatch, tmp_path):
    calls = []
    now = [100.0]
    def listing(**kwargs):
        calls.append(kwargs)
        return [{"id": str(len(calls))}]
    monkeypatch.setattr(web_api.case_store, "list_cases", listing)
    # Patch this module's clock wrapper rather than asyncio's global clock.
    from types import SimpleNamespace
    monkeypatch.setattr(web_api, "time", SimpleNamespace(monotonic=lambda: now[0]))
    async def scenario():
        results = await asyncio.gather(*(web_api._saved_case_catalog(root=tmp_path) for _ in range(8)))
        assert all(result == [{"id": "1"}] for result in results)
        assert len(calls) == 1
        now[0] += 6
        assert await web_api._saved_case_catalog(root=tmp_path) == [{"id": "2"}]
    asyncio.run(scenario())


def test_summary_disk_cache_survives_restart_and_invalidates(monkeypatch, tmp_path):
    import json
    from orchestrator import case_store
    directory = tmp_path / "case"
    directory.mkdir()
    source = directory / "investigation.json"
    source.write_text(json.dumps({"execution_status": "running"}))
    initial = case_store._summary(directory, tmp_path)
    original = case_store._build_summary
    calls = []
    def build(*args):
        calls.append(True)
        return original(*args)
    monkeypatch.setattr(case_store, "_build_summary", build)
    case_store._SUMMARY_CACHE.clear()  # Simulate process restart.
    assert case_store._summary(directory, tmp_path) == initial
    assert not calls
    source.write_text(json.dumps({"execution_status": "completed"}))
    assert case_store._summary(directory, tmp_path)["runStatus"] == "completed"
    assert len(calls) == 1
    cache_file = next((tmp_path / ".case-summary-cache").glob("*.json"))
    cache_file.write_text("invalid JSON")
    case_store._SUMMARY_CACHE.clear()
    assert case_store._summary(directory, tmp_path)["runStatus"] == "completed"
    assert len(calls) == 2
