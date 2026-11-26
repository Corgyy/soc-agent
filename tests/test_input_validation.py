"""BUG-08 + BUG-05: validate input; reject bad timestamps; honor start/end ranges."""
import os

import pytest

from orchestrator.schemas import validate_case_input


@pytest.mark.parametrize("payload", [
    {"ioc": ""},
    {"ioc": "   "},
    {"ioc": None},
    {"ioc": 12345},
    {"ioc": "x", "mode": "invalid_mode"},
    {"ioc": "x", "time_window_minutes": "abc"},
    {"ioc": "x", "target_timestamp": "13/11/2026 15:57"},
    {"ioc": "A" * 1000},
    {"ioc": "x", "start_time": "2026-11-13T00:00:00Z"},
    {"ioc": "x", "start_time": "2026-11-13T02:00:00Z", "end_time": "2026-11-13T01:00:00Z"},
])
def test_invalid_inputs_are_rejected(payload):
    _, errors = validate_case_input(payload)
    assert errors


@pytest.mark.parametrize("payload", [
    {"ioc": "10.0.0.1"},
    {"ioc": "   ", "target_timestamp": "2026-11-13T08:00:00Z"},
    {"target_timestamp": "2026-11-13T15:57:06+07:00"},
    {"target_timestamp": "2026-11-13T08:57:06.402Z"},
    {"target_timestamp": "2026-11-13T08:57:06"},
    {"ioc": "10.0.0.1", "mode": "wazuh_live", "time_window_minutes": 15},
])
def test_valid_inputs_pass(payload):
    normalized, errors = validate_case_input(payload)

    assert not errors
    if payload.get("ioc", "").strip() == "":
        assert normalized.get("ioc") is None


def test_triage_rejects_invalid_input_without_calling_skills(tmp_path, monkeypatch):
    from orchestrator import nodes
    from orchestrator.graph import route_after_triage

    called = {"triage": False}
    monkeypatch.setattr(nodes, "run_alert_triage",
                        lambda **kwargs: called.__setitem__("triage", True) or {})

    result = nodes.triage_node({
        "ioc": "   ",
        "mode": "botsv1_offline",
        "output_dir": str(tmp_path),
    })

    assert result["status"] == "INVALID_INPUT"
    assert called["triage"] is False
    assert os.path.exists(result["final_report_path"])
    assert route_after_triage(result) == "reject_input"


def test_start_end_range_is_used_for_live_ioc_search(tmp_path, monkeypatch):
    from orchestrator import nodes

    captured = {}

    class FakeClient:
        cfg = {"trigger_min_level": 10}

        def __init__(self, *args, **kwargs):
            self.last_search = {"attempts": [], "status": "matched", "time_range": None}
            self.query_audit = []

        def search_alerts_by_time_window(self, start, end, min_level=None, ioc=None):
            captured["range"] = (start, end, min_level)
            return [{
                "id": "hit-1", "timestamp": "2026-11-13T08:00:00Z",
                "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
                "data": {"srcip": "10.10.50.25", "dstip": "10.10.20.11",
                         "win": {"system": {"eventID": "1"}, "eventdata": {"image": "nmap.exe"}}},
                "rule": {"level": 12, "description": "test"},
            }]

        def search_alerts_by_ioc(self, *args, **kwargs):
            raise AssertionError("IOC search must not be used when start/end provided")

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", FakeClient)
    monkeypatch.setattr(nodes, "run_alert_triage", lambda **kwargs: {
        "matched_records_count": 1,
        "inferred_entities": {"attacker_ip": "10.10.50.25", "victim_ip": "10.10.40.10",
                              "agent_ids": ["005"]},
        "timeline": {"first_seen": "2026-11-13T08:00:00Z", "recommended_window_minutes": 10},
        "top_signatures": [],
    })
    monkeypatch.setattr(nodes, "generate_initial_hypothesis_with_llm", lambda **kwargs: {
        "mitre_technique_hypothesis": "T1046",
        "suspected_intent": "range test",
        "threat_level": "MEDIUM",
        "llm_provider": "test",
    })

    result = nodes.triage_node({
        "ioc": "10.10.50.25",
        "mode": "wazuh_live",
        "start_time": "2026-11-13T07:00:00Z",
        "end_time": "2026-11-13T09:00:00Z",
        "trigger_min_level": 10,
        "output_dir": str(tmp_path),
        "queries_history": [],
        "verification_chain": [],
        "errors": [],
    })

    assert captured["range"][0].startswith("2026-11-13T07:00")
    assert captured["range"][1].startswith("2026-11-13T09:00")
    assert result["wazuh_search"]["time_range"]["gte"].startswith("2026-11-13T07:00")
    assert result["status"] in ("INITIALIZED", "INFORMATIONAL_ONLY")
