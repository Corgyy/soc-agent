"""BUG-06: IDS/sensor agents are observers, never attacker/victim identities."""
from orchestrator.evidence import infer_entities


def _event(agent_id, name, ip, *, endpoint=False, src="10.10.50.25", dst="10.10.20.11"):
    data = {"srcip": src, "dstip": dst}
    if endpoint:
        data["win"] = {"system": {"eventID": "1"}, "eventdata": {"image": "nmap.exe"}}
    return {"agent": {"id": agent_id, "name": name, "ip": ip}, "data": data}


def test_sensor_agent_ip_is_not_selected_as_victim():
    events = [
        _event("003", "soc", "10.10.40.12", endpoint=True),
        _event("005", "windows01", "10.10.40.10", endpoint=True),
    ]
    roles = infer_entities(events, "10.10.50.25")

    assert roles["victim_ip"] == "10.10.40.10"
    assert "003" not in roles["agent_ids"]
    assert "10.10.40.12" not in roles["observed_host_source_ips"]


def test_only_sensor_telemetry_never_uses_sensor_identity_as_victim():
    roles = infer_entities([_event("003", "soc", "10.10.40.12", endpoint=True)], "10.10.50.25")

    assert roles["victim_ip"] != "10.10.40.12"
    assert roles["attacker_ip"] != "10.10.40.12"
    assert roles["agent_ids"] == []
