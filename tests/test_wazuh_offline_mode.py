import json
import pytest
from orchestrator.evidence import normalize_event, infer_entities, assess_evidence

def test_infer_entities_private_network_c2():
    """Verify that in private-to-private lab environments, the compromised host is NOT voted as attacker."""
    # Mock events representing windows01 (10.10.40.10 / NIC 192.168.204.131) connecting out to Kali (10.10.50.25:4444)
    raw_events = [
        {
            "timestamp": "2026-11-13T16:01:25.215+0000",
            "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
            "rule": {"id": "100123", "level": 5, "description": "Windows connection to Linux app SSH"},
            "data": {
                "win": {
                    "eventdata": {
                        "sourceIp": "192.168.204.131",
                        "destinationIp": "10.10.20.11",
                        "destinationPort": "22"
                    }
                }
            }
        },
        {
            "timestamp": "2026-11-13T16:01:30.000+0000",
            "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
            "rule": {"id": "100060", "level": 10, "description": "Windows connection to the lab shell listener"},
            "data": {
                "win": {
                    "eventdata": {
                        "sourceIp": "192.168.204.131",
                        "destinationIp": "10.10.50.25",
                        "destinationPort": "4444"
                    }
                }
            }
        }
    ]
    normalized = [normalize_event(e) for e in raw_events]
    roles = infer_entities(normalized, "10.10.40.10")
    
    assert roles["victim_ip"] == "10.10.40.10"
    # The attacker should be the remote C2 / pivot target, NOT the victim's own NIC
    assert roles["attacker_ip"] in ("10.10.50.25", "10.10.20.11")
    assert roles["attacker_ip"] != "192.168.204.131"

def test_assess_evidence_wazuh_offline_rules():
    """Verify that Wazuh SIEM detection rules are preserved and mapped to MITRE techniques."""
    raw_event = {
        "timestamp": "2026-11-13T16:01:12.536+0000",
        "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
        "rule": {
            "id": "100100",
            "level": 12,
            "description": "Suspicious MSHTA execution of an HTA or script: mshta.exe C:\\Lab\\SecurityPatch_KB504991.hta",
            "mitre": {"id": ["T1218.005"]}
        },
        "data": {
            "win": {
                "eventdata": {
                    "image": "C:\\Windows\\System32\\mshta.exe",
                    "commandLine": "mshta.exe C:\\Lab\\SecurityPatch_KB504991.hta"
                }
            }
        }
    }
    normalized = [normalize_event(raw_event)]
    assessment = assess_evidence(normalized)
    findings = assessment.get("findings", [])
    
    assert len(findings) > 0
    hta_finding = next((f for f in findings if f.get("technique_id") == "T1218.005"), None)
    assert hta_finding is not None
    assert hta_finding["status"] == "critical"


import tempfile
import os
from orchestrator.nodes import triage_node

def test_triage_node_wazuh_offline():
    """Verify triage_node executes properly under wazuh_offline mode with mock Wazuh JSON."""
    with tempfile.TemporaryDirectory() as tmpdir:
        mock_alert_file = os.path.join(tmpdir, "mock_wazuh_alerts.json")
        sample_alerts = [
            {
                "timestamp": "2026-11-13T16:01:12.536+0000",
                "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
                "rule": {
                    "id": "100100",
                    "level": 12,
                    "description": "Suspicious MSHTA execution",
                    "mitre": {"id": ["T1218.005"]}
                },
                "data": {
                    "win": {
                        "eventdata": {
                            "image": "C:\\Windows\\System32\\mshta.exe",
                            "commandLine": "mshta.exe test.hta",
                            "sourceIp": "192.168.204.131",
                            "destinationIp": "10.10.50.25",
                            "destinationPort": "4444"
                        }
                    }
                }
            }
        ]
        with open(mock_alert_file, "w", encoding="utf-8") as f:
            for alert in sample_alerts:
                f.write(json.dumps(alert) + "\n")
                
        state = {
            "ioc": "10.10.40.10",
            "mode": "wazuh_offline",
            "alert_file": mock_alert_file,
            "sysmon_file": "nonexistent.json",
            "network_file": "nonexistent.json",
            "output_dir": tmpdir,
            "target_timestamp": "2026-11-13T16:00:00Z",
            "time_window_minutes": 30
        }
        
        result = triage_node(state)
        
        assert result["victim_ip"] == "10.10.40.10"
        assert result["attacker_ip"] == "10.10.50.25"
        assert os.path.exists(os.path.join(tmpdir, "live_case_evidence.json"))
        assert os.path.exists(os.path.join(tmpdir, "evidence_assessment.json"))
