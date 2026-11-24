"""Findings from real SIEM evaluation: nmap/portproxy detection and dual-use FP guard."""
from orchestrator.evidence import assess_evidence


def _event(command, rule_id="", level=0, image="cmd.exe", parent="cmd.exe"):
    rule = {"id": rule_id, "level": level, "description": "test"} if rule_id else {}
    return {
        "timestamp": "2026-11-13T08:00:00Z",
        "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
        "rule": rule,
        "data": {"win": {"system": {"eventID": "1"}, "eventdata": {
            "CommandLine": command, "Image": image, "ParentImage": parent,
        }}},
    }


def _kinds(assessment):
    return {finding["kind"]: finding["status"] for finding in assessment["findings"]}


def test_nmap_scan_is_detected_as_network_service_discovery():
    assessment = assess_evidence([
        _event('"C:\\Program Files (x86)\\Nmap\\nmap.exe" -sV -p 22,80 10.10.20.11',
               rule_id="100130", level=10),
    ])

    assert _kinds(assessment)["network_service_discovery"] in ("suspicious", "critical")
    assert assessment["requires_investigation"] is True


def test_nmap_version_check_is_not_an_attack():
    assessment = assess_evidence([_event("nmap -V", image="nmap.exe")])

    assert _kinds(assessment)["nmap_version_check"] == "observed"
    assert assessment["requires_investigation"] is False


def test_portproxy_show_is_inventory_not_pivot():
    assessment = assess_evidence([
        _event("netsh interface portproxy show v4tov4", rule_id="100140", level=12),
    ])

    kinds = _kinds(assessment)
    assert kinds.get("portproxy_inventory") == "observed"
    assert "portproxy_pivot" not in kinds
    assert assessment["requires_investigation"] is False


def test_portproxy_add_is_detected_as_pivot():
    assessment = assess_evidence([
        _event(
            "netsh interface portproxy add v4tov4 listenport=2222 "
            "connectaddress=10.10.20.11 connectport=22",
            rule_id="100140", level=12,
        ),
    ])

    assert _kinds(assessment)["portproxy_pivot"] in ("suspicious", "critical")
    assert assessment["requires_investigation"] is True


def test_authorized_backup_dual_use_is_not_treated_as_compromise():
    assessment = assess_evidence([
        _event(
            "powershell -c \"$b=[IO.File]::ReadAllBytes('C:\\backup.zip'); "
            "$c.UploadFile('https://backup.local','POST',$b)\"",
            rule_id="100105", level=12,
        ),
    ])

    assert _kinds(assessment)["file_transfer_command"] == "observed"
    assert assessment["requires_investigation"] is False
    assert any("dual-use" in gap.lower() for gap in assessment["telemetry_gaps"])


def test_whoami_and_systeminfo_only_are_dual_use_not_compromise():
    assessment = assess_evidence([
        _event("whoami /groups", rule_id="100102", level=8),
        _event("systeminfo", rule_id="100103", level=8),
    ])

    kinds = _kinds(assessment)
    assert kinds["account_discovery"] == "observed"
    assert kinds["system_discovery"] == "observed"
    assert assessment["requires_investigation"] is False


def test_whoami_with_mshta_remains_suspicious_context():
    assessment = assess_evidence([
        _event('mshta.exe "C:\\Users\\Thanh\\Desktop\\SecurityPatch.hta"',
               rule_id="100100", level=12, image="mshta.exe"),
        _event("whoami /groups", rule_id="100102", level=8),
    ])

    kinds = _kinds(assessment)
    assert kinds["account_discovery"] == "suspicious"
    assert assessment["requires_investigation"] is True
