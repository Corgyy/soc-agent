"""BUG-12: critical evidence must survive prompt/table truncation."""
from orchestrator.evidence import prioritize_findings, prioritize_processes


def test_critical_findings_at_tail_are_kept():
    findings = [
        {"kind": "noise", "status": "observed", "detail": f"noise-{i}"}
        for i in range(100)
    ]
    findings.append({
        "kind": "network",
        "status": "critical",
        "detail": "update.exe -> 10.10.50.25:4444",
    })
    findings.append({
        "kind": "pivot",
        "status": "suspicious",
        "detail": "netsh interface portproxy listenport=2222 connectport=22",
    })

    top = prioritize_findings(findings, limit=10)
    text = " ".join(str(item.get("detail")) for item in top)

    assert len(top) == 10
    assert ":4444" in text
    assert "portproxy" in text


def test_critical_process_at_tail_is_kept():
    processes = [
        {"image": "noise.exe", "command_line": f"noise-{i}"}
        for i in range(100)
    ]
    processes.append({
        "image": "svchost.exe",
        "command_line": "%TEMP%\\svchost.exe -connect 10.10.50.25:11601 -ignore-cert",
    })
    processes.append({
        "image": "powershell.exe",
        "command_line": "powershell -enc SQBFAFgA",
    })

    top = prioritize_processes(processes, limit=5)
    text = " ".join(str(item.get("command_line")) for item in top).lower()

    assert len(top) == 5
    assert ":11601" in text
    assert "-enc" in text
