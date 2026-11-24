"""Real Wazuh exports use timestamps like 2026-11-19T03:51:35.743+0000."""
from orchestrator.evidence import assess_evidence, parse_timestamp


def _ssh_event(ts, outcome, rule_id):
    word = "Accepted" if outcome == "success" else "Failed"
    return {
        "timestamp": ts,
        "agent": {"id": "004", "name": "app", "ip": "10.10.40.11"},
        "rule": {"id": rule_id, "level": 5, "groups": ["syslog", "sshd", "authentication_failed"]},
        "data": {"srcip": "10.10.20.1", "dstuser": "soc"},
        "full_log": f"Nov 13 09:22:29 app sshd[24879]: {word} password for soc from 10.10.20.1 port 49000 ssh2",
    }


def test_wazuh_offset_without_colon_is_parsed():
    parsed = parse_timestamp("2026-11-19T03:51:35.743+0000")

    assert parsed is not None
    assert parsed.tzinfo is not None


def test_real_style_ssh_failures_plus_success_form_chain():
    events = [
        _ssh_event(f"2026-11-19T03:51:{35 + i}.743+0000", "failure", "100202")
        for i in range(4)
    ] + [_ssh_event("2026-11-19T03:52:35.743+0000", "success", "40112")]

    assessment = assess_evidence(events)

    assert len(assessment["auth_chains"]) == 1
    assert assessment["auth_chains"][0]["failed_count"] >= 3
    assert assessment["requires_investigation"] is True
