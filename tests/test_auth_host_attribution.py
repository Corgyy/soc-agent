"""Sensor-agent auth logs must attribute the SSH host from the log, not sensor IP."""
from orchestrator.evidence import assess_evidence


def _event(ts, outcome):
    word = "Accepted" if outcome == "success" else "Failed"
    return {
        "timestamp": ts,
        "agent": {"id": "003", "name": "soc", "ip": "10.10.40.12"},
        "rule": {"id": "100202", "level": 10,
                 "groups": ["syslog", "sshd", "authentication_failed"]},
        "data": {"srcip": "10.10.20.1", "dstuser": "soc"},
        "full_log": f"Nov 13 08:57:08 app sshd[24635]: {word} password for soc from 10.10.20.1 port 49000 ssh2",
    }


def test_sensor_auth_chain_uses_log_hostname():
    events = [_event(f"2026-11-19T03:51:{35 + i}.743+0000", "failure") for i in range(4)]
    events.append(_event("2026-11-19T03:52:35.743+0000", "success"))

    assessment = assess_evidence(events)

    assert len(assessment["auth_chains"]) == 1
    assert assessment["auth_chains"][0]["host"] == "app"
