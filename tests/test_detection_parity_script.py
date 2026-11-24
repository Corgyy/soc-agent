"""The parity CLI must report exact (ordered) agreement, not just counts."""
import importlib.util
from pathlib import Path


def _load_module():
    path = Path("scripts/detection_parity.py")
    spec = importlib.util.spec_from_file_location("detection_parity", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _finding(kind, detail, status="observed"):
    return {"kind": kind, "status": status, "timestamp": "2026-11-13T08:00:00Z",
            "detail": detail, "evidence_refs": [{"index": "alerts", "id": "1"}]}


def test_compare_reports_exact_match():
    module = _load_module()
    findings = [_finding("account_discovery", "whoami /groups")]

    result = module.compare_findings(findings, list(findings))

    assert result["ordered_equal"] is True
    assert result["legacy_only"] == 0
    assert result["engine_only"] == 0


def test_load_events_supports_jsonl(tmp_path):
    module = _load_module()
    path = tmp_path / "export.jsonl"
    path.write_text('{"_source": {"data": {}}}\n{"_source": {"data": {}}}\n', encoding="utf-8")

    assert len(module.load_events(str(path))) == 2


def test_compare_flags_order_only_difference():
    module = _load_module()
    account = _finding("account_discovery", "whoami /groups")
    system = _finding("system_discovery", "systeminfo")

    result = module.compare_findings([account, system], [system, account])

    assert result["ordered_equal"] is False
    assert result["legacy_only"] == 0
    assert result["engine_only"] == 0


def test_compare_flags_detail_difference():
    module = _load_module()
    legacy = [_finding("account_discovery", "whoami /groups"),
              _finding("system_discovery", "systeminfo")]
    engine = [_finding("system_discovery", "systeminfo"),
              _finding("account_discovery", "generic")]

    result = module.compare_findings(legacy, engine)

    assert result["ordered_equal"] is False
    assert result["legacy_only"] == 1
    assert result["engine_only"] == 1
