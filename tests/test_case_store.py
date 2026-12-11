"""Case Store read model: discovery, precedence, queries, path safety."""
import json
from pathlib import Path

import pytest

from orchestrator.case_store import (
    CaseNotFound,
    case_id_for,
    case_path,
    get_case,
    list_cases,
    update_case,
)


def _write(directory: Path, name: str, payload) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


def _finding(timestamp: str, kind: str = "account_discovery") -> dict:
    return {"kind": kind, "status": "observed", "timestamp": timestamp,
            "detail": kind, "evidence_refs": [{"index": "alerts", "id": timestamp}]}


@pytest.fixture
def reports(tmp_path):
    mixed = tmp_path / "mixed_case"
    _write(mixed, "triage_context.json", {
        "ioc_investigated": "10.10.40.10",
        "inferred_entities": {"attacker_ip": "10.10.50.25", "victim_ip": "10.10.40.10"},
        "timeline": {"first_seen": "2026-10-28T22:38:46+00:00"},
        "query_history": [],
        "evidence_assessment": {"findings": [_finding("2026-10-30T18:38:11+00:00")]},
    })
    _write(mixed, "html_report_context.json", {
        "mode": "benchmark", "ioc": "BENCHMARK_ALL", "status": "COMPLETED",
    })
    _write(mixed, "evidence_assessment.json", {
        "findings": [_finding(f"2026-11-13T08:{minute:02d}:00+00:00")
                     for minute in range(20)],
    })
    (mixed / "IR_REPORT_10.10.40.10.md").write_text("# report", encoding="utf-8")

    core = tmp_path / "core_case"
    _write(core, "triage_context.json", {
        "ioc_investigated": "10.10.50.25",
        "inferred_entities": {"attacker_ip": "10.10.50.25", "victim_ip": "10.10.40.10"},
        "timeline": {"first_seen": "2026-11-13T08:09:22+00:00"},
        "query_history": [],
    })
    _write(core, "evidence_assessment.json", {
        "findings": [_finding("2026-11-13T07:23:15+00:00"),
                     _finding("2026-11-13T15:59:17+00:00")],
    })
    _write(core, "query_trace.json", {
        "queries": [
            {"index_pattern": "a", "query": {"query": {"bool": {}}}, "returned_count": 1},
            {"index_pattern": "b", "query": {"query": {"bool": {}}}, "returned_count": 2},
        ],
    })

    empty = tmp_path / "empty_case"
    _write(empty, "triage_context.json", {
        "ioc_investigated": "10.10.60.10",
        "timeline": {"first_seen": "2026-10-01T00:00:00+00:00"},
    })
    return tmp_path


def test_list_uses_triage_identity_when_html_conflicts(reports):
    by_id = {item["id"]: item for item in list_cases(root=reports)}
    items = {name: by_id[case_id_for(reports / name, root=reports)] for name in ("mixed_case", "core_case", "empty_case")}

    mixed = items["mixed_case"]
    assert mixed["ioc"] == "10.10.40.10"
    assert mixed["victimIp"] == "10.10.40.10"
    assert mixed["attackerIp"] == "10.10.50.25"
    assert mixed["mode"] == "mixed"
    assert mixed["reportMode"] == "benchmark"
    assert mixed["runStatus"] == "COMPLETED"


def test_finding_count_prefers_standalone_assessment(reports):
    by_id = {item["id"]: item for item in list_cases(root=reports)}
    items = {name: by_id[case_id_for(reports / name, root=reports)] for name in ("mixed_case", "core_case", "empty_case")}

    assert items["mixed_case"]["findingCount"] == 20


def test_query_history_falls_back_to_query_trace(reports):
    by_id = {item["id"]: item for item in list_cases(root=reports)}
    items = {name: by_id[case_id_for(reports / name, root=reports)] for name in ("mixed_case", "core_case", "empty_case")}

    assert items["core_case"]["queryCount"] == 2
    assert items["empty_case"]["queryCount"] == 0


def test_window_uses_findings_not_first_seen(reports):
    by_id = {item["id"]: item for item in list_cases(root=reports)}
    items = {name: by_id[case_id_for(reports / name, root=reports)] for name in ("mixed_case", "core_case", "empty_case")}

    assert items["core_case"]["window"] == {
        "start": "2026-11-13T07:23:15+00:00",
        "end": "2026-11-13T15:59:17+00:00",
    }


def test_partial_case_is_still_listed(reports):
    by_id = {item["id"]: item for item in list_cases(root=reports)}
    items = {name: by_id[case_id_for(reports / name, root=reports)] for name in ("mixed_case", "core_case", "empty_case")}

    empty = items["empty_case"]
    assert empty["analystStatus"] == "new"
    assert empty["mode"] == "unknown"
    assert empty["reportMode"] is None


def test_case_id_rejects_path_traversal(reports):
    with pytest.raises((CaseNotFound, ValueError)):
        case_path("../x", root=reports)


def test_report_path_fallback_uses_folder_report(reports):
    identifier = case_id_for(reports / "mixed_case", root=reports)
    detail = get_case(identifier, root=reports)

    assert detail["report"]["name"] == "IR_REPORT_10.10.40.10.md"
    assert detail["report"]["markdown"] == "# report"


def test_report_path_outside_case_is_not_read(reports):
    case_dir = reports / "core_case"
    secret = reports / "secret.md"
    secret.write_text("TOP SECRET", encoding="utf-8")
    (case_dir / "IR_REPORT_local.md").write_text("# local", encoding="utf-8")
    _write(case_dir, "html_report_context.json", {
        "mode": "wazuh_live", "ioc": "10.10.50.25",
        "final_report_path": str(secret),
    })

    detail = get_case(case_id_for(case_dir, root=reports), root=reports)

    assert detail["report"]["markdown"] == "# local"
    assert detail["report"]["name"] == "IR_REPORT_local.md"


def test_update_case_persists_status_and_note_atomically(reports):
    identifier = case_id_for(reports / "core_case", root=reports)

    detail = update_case(identifier, analyst_status="investigating",
                         note="Checked SSH failures", root=reports)

    assert detail["analyst"]["status"] == "investigating"
    assert detail["analyst"]["notes"][-1]["text"] == "Checked SSH failures"
    stored = json.loads((reports / "core_case" / "case.json").read_text(encoding="utf-8"))
    assert stored["analyst"]["status"] == "investigating"
    assert stored["fingerprint"]
    assert not list((reports / "core_case").glob(".case*"))


def test_invalid_status_is_rejected(reports):
    identifier = case_id_for(reports / "core_case", root=reports)

    with pytest.raises(ValueError):
        update_case(identifier, analyst_status="done", root=reports)


def test_fingerprint_change_marks_integrity_changed(reports):
    identifier = case_id_for(reports / "core_case", root=reports)
    update_case(identifier, analyst_status="needs_review", root=reports)
    _write(reports / "core_case", "evidence_assessment.json",
           {"findings": [_finding("2026-11-13T09:00:00+00:00")]})

    assert get_case(identifier, root=reports)["integrity"] == "changed"


def test_corrupt_case_json_does_not_break_get(reports):
    identifier = case_id_for(reports / "core_case", root=reports)
    (reports / "core_case" / "case.json").write_text("{", encoding="utf-8")

    detail = get_case(identifier, root=reports)

    assert detail["analystStatus"] == "new"
    assert detail["case_json_error"]
