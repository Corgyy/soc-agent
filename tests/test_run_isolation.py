"""Each investigation run gets its own report directory."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from orchestrator.run_paths import effective_output_dir, resolve_output_dir

FIXED = datetime(2026, 11, 24, 15, 30, tzinfo=timezone.utc)


def test_default_output_dir_is_isolated(tmp_path):
    a = resolve_output_dir(None, "10.10.50.25", "run1", root=tmp_path, now=FIXED)
    b = resolve_output_dir(None, "10.10.50.25", "run2", root=tmp_path, now=FIXED)

    assert a != b
    assert Path(a).parent == tmp_path
    assert Path(a).name.startswith("20261124T153000Z_10.10.50.25_")


def test_default_aliases_are_isolated(tmp_path):
    seen = set()
    for alias in (None, "", ".", "./reports", "reports", "reports/"):
        path = resolve_output_dir(alias, "x", "r", root=tmp_path, now=FIXED)
        assert Path(path).parent == tmp_path
        assert Path(path).name != alias
        seen.add(path)
    assert len(seen) == 1


def test_explicit_output_dir_is_honored(tmp_path):
    target = tmp_path / "custom"
    assert resolve_output_dir(str(target), "x", root=tmp_path) == str(target)


def test_explicit_dir_with_case_json_gets_suffix(tmp_path):
    custom = tmp_path / "custom"
    custom.mkdir()
    (custom / "case.json").write_text("{}", encoding="utf-8")

    assert resolve_output_dir(str(custom), "x", root=tmp_path) == str(tmp_path / "custom_2")


def test_effective_output_dir_prefers_resolved_state(tmp_path):
    assert effective_output_dir({"output_dir": str(tmp_path / "x")}, "./reports") == str(tmp_path / "x")
    assert effective_output_dir({}, "./reports") == "./reports"


def test_explicit_dir_with_existing_artifacts_gets_suffix(tmp_path):
    custom = tmp_path / "manual"
    custom.mkdir()
    (custom / "triage_context.json").write_text("{}", encoding="utf-8")

    assert resolve_output_dir(str(custom), "x", root=tmp_path) == str(tmp_path / "manual_2")


def test_ioc_slug_is_sanitized(tmp_path):
    path = Path(resolve_output_dir(None, "host name/../../evil", "r", root=tmp_path, now=FIXED))

    assert path.parent == tmp_path
    assert ".." not in path.name and "/" not in path.name and " " not in path.name
