# HOME SOC LAB — LOGGING, VALIDATION, OPERATIONS & AI RUNBOOK

**Purpose:** Operational source of truth after the VMs are installed. This document defines what telemetry is required, how each component is validated, what the AI Agent is allowed to do, and how to troubleshoot the lab systematically.

---

# 1. Core operational principle

Do not treat “the dashboard shows an alert” as proof that the lab is correct.

Each scenario should be traceable through a chain such as:

```text
Network connection
    ↓
Firewall decision
    ↓
Suricata inspection / alert / drop
    ↓
Zeek network context
    ↓
Endpoint or application activity
    ↓
Wazuh collection / rule
    ↓
Analyst / AI reconstruction
```

Different tools answer different questions. A missing event in one layer does not automatically mean the activity did not occur; it may mean that the chosen observation point cannot see it.

---

# 2. Evidence responsibility matrix

| Question | Primary source | Secondary source |
|---|---|---|
| Was traffic allowed/blocked at the perimeter? | pfSense | Suricata flow/alert |
| Did the flow traverse the sensor? | Suricata | Zeek conn evidence |
| Was a known rule/signature triggered? | Suricata | Wazuh parsed alert |
| Who talked to whom and for how long? | Zeek | Suricata flow |
| What DNS name was queried? | Zeek DNS | Suricata DNS / endpoint DNS telemetry |
| What process ran on Windows? | Sysmon | Windows Security / Defender |
| What PowerShell content executed? | PowerShell Operational | Sysmon process event |
| Was the Web service accessed? | Nginx access | Zeek HTTP/TLS metadata |
| Did Linux authentication fail? | auth/journal | Wazuh rule |
| Was mail accepted/delivered/rejected? | Postfix/Dovecot logs | Zeek SMTP if visible |
| Did Wazuh receive the event? | Wazuh archives/alerts | Agent logs |
| What does AI conclude? | Derived only | Must cite underlying evidence |

---

# 3. Logging source catalog

## 3.1 FW01 / pfSense

Recommended sources:

```text
Firewall events
System events
Authentication/configuration-change events
DNS events if pfSense Resolver is used
Gateway events if relevant
```

Transport:

```text
pfSense remote syslog -> SOC01 Wazuh syslog listener
```

Important limitation:

- pfSense built-in remote syslog is UDP.
- UDP does not guarantee delivery.
- For this isolated home lab, this is acceptable initially.
- A future hardened design can insert syslog-ng/rsyslog relay with TCP/TLS.

## 3.2 SENSOR01 / Suricata

Primary file:

```text
/var/log/suricata/eve.json
```

Recommended event types initially:

```text
alert
flow
dns
http
tls
```

Keep Suricata operational logs too:

```text
/var/log/suricata/suricata.log
/var/log/suricata/stats.log   # if enabled
```

Only EVE needs central collection initially; operational logs can remain local unless troubleshooting value justifies ingestion.

## 3.3 SENSOR01 / Zeek

Current log directory:

```text
/opt/zeek/logs/current/
```

Recommended high-value logs:

```text
notice.log
conn.log
dns.log
http.log
ssl.log / TLS-related log depending on Zeek version
weird.log
```

Do not automatically ingest all Zeek logs at full volume.

### Baseline forwarding set

Start with:

```text
notice.log
dns.log
```

Then add:

```text
http/TLS logs
selected connection data
```

only after observing Wazuh index growth.

### Local retention

Keep rotated Zeek logs locally for a short period so deeper investigation is possible without indexing everything.

Example policy target:

```text
Central Wazuh: selected/high-value Zeek evidence
SENSOR01 local: broader short-term raw Zeek metadata
```

## 3.4 WIN01

Collect:

```text
Microsoft-Windows-Sysmon/Operational
Security
Microsoft-Windows-PowerShell/Operational
Microsoft-Windows-Windows Defender/Operational
```

Optional later:

```text
Windows Firewall With Advanced Security
TaskScheduler Operational
WMI Activity
RDP/Terminal Services channels
```

Do not enable every Windows channel on day one.

## 3.5 APP01

Collect only sources that actually exist on the installed OS/services:

```text
Nginx access
Nginx error
Linux authentication
Postfix
Dovecot
auditd
Application JSON log if custom app exists
```

Potential paths:

```text
/var/log/nginx/access.log
/var/log/nginx/error.log
/var/log/auth.log
/var/log/audit/audit.log
/var/log/mail.log
```

But verify before configuring. Newer Ubuntu/service combinations may use journald rather than a traditional file.

---

# 4. Wazuh collection strategy

## 4.1 Principle

Use Wazuh Agent whenever the OS supports it:

```text
SENSOR01 -> Wazuh Agent
WIN01    -> Wazuh Agent
APP01    -> Wazuh Agent
```

Use agentless/syslog where an agent is inappropriate:

```text
FW01 -> syslog -> SOC01
```

## 4.2 Why this is better than pulling logs manually

Agent collection provides:

- Near-real-time forwarding.
- Centralized configuration options.
- Encryption/authentication for the agent channel.
- Less custom scripting.
- Cleaner attribution to endpoints.

## 4.3 Fallback/manual collection path

The lab should retain a fallback because central collection can fail.

Fallback hierarchy:

```text
1. Local source log on endpoint/sensor
2. Agent status/logcollector troubleshooting
3. Manual read/grep/jq within the source VM
4. Restricted on-demand file retrieval
5. Alternative shipper/rsyslog if the normal agent path is unsuitable
```

Do not delete local evidence immediately after forwarding.

---

# 5. Zeek visibility strategy

This is a critical operational item because Zeek and Suricata share SENSOR01.

## 5.1 Preferred observation model

```text
Protected traffic
      |
      +--> Suricata routed inline path
      |
      +--> mirrored copy -> Zeek monitor NIC
```

Benefits:

- No duplicated routed-interface observation.
- Zeek remains passive.
- Suricata and Zeek failures remain logically separable.
- Easier to explain what Zeek sees.

## 5.2 Fallback observation model

If no mirror exists:

```text
Zeek -> one SENSOR01 routed interface
```

Choose one interface that represents the most useful observation boundary.

Example decision logic:

- Want external ↔ protected visibility: capture upstream/transit interface.
- Want user-specific local visibility: capture user-side interface.
- Want server-centric visibility: capture server-side interface.

Document the choice in the lab notebook.

## 5.3 Multi-interface warning

If Zeek monitors multiple routed interfaces simultaneously, one network session may be recorded twice.

Before using multi-interface capture, verify:

- Whether traffic crosses both observed interfaces.
- How duplicated events are identified.
- How the AI/correlation layer avoids treating duplicate observations as two distinct sessions.

## 5.4 Visibility test

For each intended traffic path:

```bash
sudo tcpdump -ni <ZEEK_INTERFACE> host <TEST_HOST>
```

Then confirm a corresponding Zeek entry.

Do this before building detection rules.

---

# 6. Normal traffic matrix

Define normal traffic first. Detection is impossible to reason about if expected behavior is unknown.

| Source | Destination | Service | Expected |
|---|---|---|---|
| WIN01 | APP01 | HTTPS | Allow |
| WIN01 | APP01 | IMAP/IMAPS if used | Allow |
| WIN01 | SOC01 | Wazuh Agent channel | Allow |
| APP01 | SOC01 | Wazuh Agent channel | Allow |
| SENSOR01 | SOC01 | Wazuh Agent channel | Allow |
| FW01 | SOC01 | Syslog | Allow |
| WIN01 | Internet/upstream | DNS/HTTP(S) as required | Controlled allow |
| APP01 | Internet/upstream | Update/DNS/NTP as required | Controlled allow |
| External | APP01 | HTTPS when published | Allow by explicit rule |
| External | APP01 | SMTP when scenario requires | Allow by explicit rule |
| External | WIN01 | arbitrary | Deny |
| External | SOC01 | dashboard/API | Deny |
| APP01 | WIN01 | arbitrary | Deny by default |

Use this table as the basis for firewall rules and validation.

---

# 7. Build/startup order

## 7.1 First-time build order

```text
1. FW01
2. SENSOR01 Linux routing
3. Mandatory-path validation
4. Suricata inline
5. WIN01 + APP01
6. Zeek visibility
7. SOC01 Wazuh
8. Agent/syslog collection
9. AI Agent
10. Detection scenarios
```

## 7.2 Normal daily startup order

```text
1. SOC01
2. FW01
3. SENSOR01
4. APP01
5. WIN01
6. ATTACK01 only if needed
```

Reason:

- Central logging is available before events start.
- Network control comes up before endpoints.
- Attack VM comes last.

## 7.3 Shutdown order

Reverse the startup order where practical.

Do not hard-power-off SOC01 while Wazuh indexer is actively writing unless unavoidable.

---

# 8. Health checks

## 8.1 FW01

Check:

- Interface state.
- Routes.
- Gateway status.
- Firewall states/rules.
- Remote logging.

## 8.2 SENSOR01 routing

```bash
ip -br addr
ip route
sysctl net.ipv4.ip_forward
sudo nft list ruleset
```

Expected:

```text
ip_forward = 1
correct default route
correct local routes
NFQUEUE rules present only after Suricata phase
```

## 8.3 Suricata

```bash
suricata -V
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo tail -n 50 /var/log/suricata/suricata.log
sudo tail -n 5 /var/log/suricata/eve.json | jq .
sudo nft list table inet suricata_ips
```

Check queue counters while generating traffic.

## 8.4 Zeek

```bash
/opt/zeek/bin/zeek --version
sudo /opt/zeek/bin/zeekctl status
sudo /opt/zeek/bin/zeekctl check
ls -lh /opt/zeek/logs/current/
```

If logs stop:

1. Check `tcpdump` on capture interface.
2. Check Zeek status.
3. Check disk.
4. Check interface name/mirror configuration.

## 8.5 WIN01

```powershell
Get-Service wazuhsvc
Get-Service *Sysmon*
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 3
```

## 8.6 APP01

```bash
systemctl --no-pager --full status nginx postfix dovecot wazuh-agent
sudo nginx -t
sudo postfix check
sudo doveconf -n >/dev/null
```

## 8.7 SOC01

```bash
systemctl is-active wazuh-manager
systemctl is-active wazuh-indexer
systemctl is-active wazuh-dashboard
systemctl is-active soc-agent
```

Disk:

```bash
df -h
```

Wazuh queue/processing health can be checked through its state files and dashboard/API when event drops are suspected.

---

# 9. Validation ladder

Never jump directly to an attack scenario. Validate from simplest to most complex.

## Level 1 — Layer 2/3

- Interface link up.
- Correct addresses.
- Correct default gateway.
- Routing works.

## Level 2 — Mandatory path

Disable SENSOR01 forwarding temporarily:

```bash
sudo sysctl -w net.ipv4.ip_forward=0
```

Expected protected traffic failure.

Restore:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

## Level 3 — Suricata visibility

Generate benign HTTP/DNS traffic.

Confirm EVE records.

## Level 4 — Zeek visibility

Generate the same traffic.

Confirm `conn.log`, DNS and protocol metadata.

## Level 5 — Endpoint/server logging

Generate:

- Normal process on Windows.
- PowerShell command.
- Web request.
- Failed test login to an explicitly created lab account.

Confirm source logs locally.

## Level 6 — Central collection

Confirm the same events appear in Wazuh.

## Level 7 — Detection

Create/use one controlled alert rule and verify trigger conditions.

## Level 8 — Correlation

Match multiple sources by:

```text
time
source/destination IP
hostname
user
process
request path
network UID/flow context where available
```

## Level 9 — AI investigation

Give the AI Agent an alert/case seed and require it to produce:

- Evidence-backed timeline.
- Explicit uncertainty.
- Missing-evidence requests.
- No invented events.

---

# 10. Minimal initial detection set

Do not begin with dozens of custom rules.

Recommended first set:

1. Suricata test IDS alert.
2. Suricata controlled IPS drop.
3. Windows suspicious PowerShell pattern in a benign lab test.
4. Windows unusual process/network combination.
5. Repeated Web authentication failures.
6. Linux SSH/authentication failure if SSH is enabled for admin testing.
7. Mail authentication failure/rejection.
8. New or unusual outbound connection from WIN01.
9. Unexpected APP01 → WIN01 connection attempt.
10. pfSense block event correlated with sensor evidence.

The goal is to prove the pipeline, not maximize rule count.

---

# 11. Example investigation workflow

Suppose Wazuh surfaces a Suricata alert for a connection to APP01.

Analyst/AI workflow:

```text
1. Read the Suricata alert.
2. Record timestamp, src/dst, ports, signature, flow ID if available.
3. Query Zeek around the same time for connection/protocol context.
4. Query Nginx/Postfix/Dovecot depending on destination service.
5. Query APP01 Linux/audit evidence if host activity is relevant.
6. If WIN01 is involved, query Sysmon/Windows telemetry.
7. Check pfSense decision if perimeter policy matters.
8. Build timeline.
9. State what is proven.
10. State what is inferred.
11. State what evidence is still missing.
```

The AI Agent should follow the same method rather than treating the Suricata signature as the entire incident.

---

# 12. AI Agent operating contract

## 12.1 Inputs

The agent may accept:

```text
alert ID
host
IP
user
process
signature
natural-language investigation request
time range
```

## 12.2 Tool/data priorities

Order of preference:

```text
1. Wazuh indexed evidence
2. Wazuh agent/status information
3. Selected centralized Zeek evidence
4. Restricted deeper Zeek file lookup
5. External enrichment only when configured/allowed
```

## 12.3 Required evidence discipline

Every material conclusion should map to one or more evidence records.

Recommended internal object:

```json
{
  "claim": "example claim",
  "evidence": ["event-id-1", "event-id-2"],
  "confidence": "medium",
  "type": "inference"
}
```

## 12.4 Output format

```text
Summary
Timeline
Observed Facts
Correlated Evidence
Hypotheses
Confidence / Limitations
Missing Evidence
Recommended Next Queries
Recommended Analyst Actions
```

## 12.5 Prohibited baseline behavior

The AI Agent should not:

- Run arbitrary shell commands as root.
- Modify pfSense rules directly.
- Disable accounts directly.
- Kill processes directly.
- Delete/quarantine files directly.
- Automatically interpret absence of a log as proof of absence of activity.

## 12.6 Future response architecture

If active response is later required:

```text
AI recommendation
      ↓
Policy validation
      ↓
Human approval or explicit automation gate
      ↓
Controlled response adapter
      ↓
Wazuh Active Response / endpoint action
```

Keep investigation and response permissions separate.

---

# 13. AI Agent service operations

Status:

```bash
systemctl status soc-agent
```

Logs:

```bash
journalctl -u soc-agent -f
```

Restart:

```bash
sudo systemctl restart soc-agent
```

Python environment health:

```bash
sudo -u socagent /opt/soc-agent/.venv/bin/python --version
sudo -u socagent /opt/soc-agent/.venv/bin/pip check
```

Do not develop by installing packages into the system Python as root.

---

# 14. Zeek fallback retrieval design

If central Zeek ingestion is intentionally limited, create a read-only evidence path.

Suggested architecture:

```text
SENSOR01
/opt/zeek/logs/
      |
restricted reader
      |
SOC01 / AI or analyst
```

Account properties:

```text
no sudo
no shell administration rights
read-only Zeek log group
key-based authentication
source restrictions where possible
```

The retrieval function should request:

```text
start time
end time
log type
optional IP/UID filter
```

Do not copy the entire Zeek log archive for every query.

---

# 15. Log retention and resource control

The lab has limited resources, so retention must be intentional.

## 15.1 Wazuh

Start with shorter retention if disk is constrained. Measure actual index growth for one week of normal lab use before deciding final retention.

## 15.2 Zeek

High-volume files such as `conn.log` can become large, especially in JSON because field names are repeated in every record.

Therefore:

- Rotate logs.
- Compress historical logs.
- Retain only enough raw data for the planned exercises.
- Forward only selected evidence centrally.

## 15.3 Suricata

EVE can also grow quickly when flow/protocol events are enabled.

Tune event types rather than deleting evidence blindly.

## 15.4 Windows

Set reasonable Event Log maximum sizes so Sysmon/PowerShell data is not overwritten immediately during tests.

---

# 16. Troubleshooting decision tree

## 16.1 “WIN01 cannot reach APP01”

Check in this order:

```text
WIN01 address/gateway
↓
SENSOR01 interfaces/routes
↓
ip_forward
↓
nftables base rules
↓
Suricata/NFQUEUE state
↓
APP01 address/gateway
↓
APP01 host firewall/service listener
```

Do not start by reinstalling applications.

## 16.2 “Internet works even when SENSOR01 forwarding is disabled”

This is an architecture failure.

Look for:

- Second NIC on WIN01/APP01.
- Hypervisor NAT adapter.
- Host-only/bridged shortcut.
- pfSense interface directly attached to protected subnet.
- Overlay/VPN path.

Fix before continuing.

## 16.3 “Suricata sees no traffic”

Check:

```bash
sudo nft list table inet suricata_ips
sudo nft monitor trace
sudo tcpdump -ni <routing-interface>
ps aux | grep -i suricata
```

Confirm Suricata is actually consuming the configured NFQUEUE.

## 16.4 “Zeek logs are empty”

First question:

```text
Does tcpdump see the traffic on Zeek's capture interface?
```

If no, fix mirror/interface placement.

If yes:

```bash
sudo /opt/zeek/bin/zeekctl check
sudo /opt/zeek/bin/zeekctl status
```

Then inspect Zeek stderr/spool/logs.

## 16.5 “Wazuh Agent is active but event is missing”

Check:

1. Does the source log contain the event locally?
2. Is the `<localfile>` location correct?
3. Is log format correct (`json`, `eventchannel`, `audit`, `syslog`, `journald`)?
4. Did the agent restart after config change?
5. Is the agent connected?
6. Is the event archived but not alerting?
7. Is a decoder/rule needed?

Do not assume “not in Alerts” means Wazuh did not receive it.

## 16.6 “pfSense logs are missing”

Check:

- Correct SOC destination.
- pfSense remote logging enabled.
- Wazuh syslog `<allowed-ips>`.
- UDP/514 listening.
- Firewall path from FW01 to SOC01.

On SOC01:

```bash
sudo ss -lunp | grep ':514'
sudo tcpdump -ni any udp port 514
```

## 16.7 “Wazuh disk grows too quickly”

Likely causes:

- Too much Zeek `conn.log` ingestion.
- Suricata flow events at high volume.
- Verbose Windows telemetry.
- Long retention.

Reduce low-value central ingestion first; do not disable the most important alert/evidence sources indiscriminately.

---

# 17. Snapshot and reset workflow for experiments

Recommended experiment cycle:

```text
1. Verify health.
2. Note exact start time.
3. Snapshot/revert target VMs if required.
4. Start log observation.
5. Execute one controlled scenario.
6. Record stop time.
7. Collect evidence.
8. Investigate manually.
9. Run AI investigation.
10. Compare AI result with evidence.
11. Revert victim/application VMs as needed.
```

Do not revert SOC01 before exporting evidence/results you want to keep.

---

# 18. Change-control notebook

Keep a simple Markdown or Git-tracked change log containing:

```text
Date/time
VM/component
Change
Reason
Expected impact
Rollback method
Validation result
```

Especially track:

- Firewall rule changes.
- nftables/NFQUEUE changes.
- Suricata rule changes.
- Zeek capture interface changes.
- Wazuh decoder/rule changes.
- AI Agent prompts/tool permissions.

This prevents “the lab worked yesterday but nobody knows what changed.”

---

# 19. Test matrix before a demo/report

| Test | Expected evidence | Pass |
|---|---|---|
| WIN01 opens APP01 HTTPS | pfSense path if relevant, Suricata flow, Zeek connection/TLS, Nginx access | ☐ |
| DNS query | Zeek DNS, optional Suricata DNS | ☐ |
| Normal PowerShell command | PowerShell log + Sysmon process | ☐ |
| Test process opens network connection | Sysmon process/network + Zeek/Suricata | ☐ |
| Invalid Web login | Web/app log + Wazuh event/rule | ☐ |
| Invalid mail authentication | Dovecot/Postfix + Wazuh | ☐ |
| Firewall-denied inbound connection | pfSense block + optional sensor evidence depending path | ☐ |
| Suricata test alert | EVE + Wazuh | ☐ |
| Suricata test drop | EVE action/drop + failed connection | ☐ |
| SENSOR01 forwarding off | Protected traffic fails | ☐ |
| Wazuh Agent stopped on one endpoint | SOC shows disconnected/missing telemetry | ☐ |
| AI seeded with one alert | Evidence-backed multi-source output | ☐ |

---

# 20. What should NOT be added yet

Do not add these simply because they are common SOC products:

```text
Active Directory
Velociraptor
Security Onion
TheHive
MISP
OpenCTI
WAF
Kafka
SOAR platform
Kubernetes
separate Elasticsearch/OpenSearch stack
```

Add a component only when it answers a concrete research/learning requirement.

Suggested future order:

```text
1. Velociraptor for deeper DFIR
2. Separate DB for app-to-DB visibility
3. AD for identity/Kerberos scenarios
4. WAF for layered Web control
5. Threat intelligence platform
6. Case management
7. Controlled response automation
```

---

# 21. Baseline review questions

Before calling the design finished, both lab owners should be able to answer:

1. Which VM is the default gateway for WIN01 and APP01?
2. Why can pfSense not route directly to protected hosts without SENSOR01?
3. Which interface does Zeek capture and what traffic can it miss?
4. What happens if Suricata stops in bring-up `bypass` mode?
5. What happens after moving to fail-close mode?
6. Which Zeek logs are forwarded centrally and which stay local?
7. Which Windows channels are being collected?
8. Where do Nginx/Postfix/Dovecot logs actually exist on APP01?
9. How does pfSense send logs to Wazuh?
10. Which permissions does the AI Agent have?
11. How does the AI Agent retrieve deeper Zeek evidence?
12. What evidence proves a specific connection traversed the intended security path?

If these cannot be answered, the architecture has not been operationally understood yet.

---

# 22. Acceptance criteria for AI-assisted investigation

A useful AI integration must pass more than “LLM returns a paragraph.”

Minimum criteria:

- [ ] Queries real Wazuh data.
- [ ] Uses an explicit time window.
- [ ] Preserves event identifiers or source references internally.
- [ ] Distinguishes facts and hypotheses.
- [ ] Does not invent a missing process/user/IP.
- [ ] Can request more data when evidence is insufficient.
- [ ] Can use selected Zeek evidence.
- [ ] Does not require root access.
- [ ] Produces reproducible query steps.
- [ ] Can be compared with a human investigation.

---

# 23. Reference links

Current vendor references used for this runbook:

- Wazuh Architecture: https://documentation.wazuh.com/current/getting-started/architecture.html
- Wazuh Quickstart: https://documentation.wazuh.com/current/quickstart.html
- Wazuh log collection/localfile: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html
- Wazuh syslog: https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/syslog.html
- Wazuh Suricata integration: https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html
- Suricata documentation: https://docs.suricata.io/
- Zeek documentation: https://docs.zeek.org/
- Zeek JSON logging: https://docs.zeek.org/en/master/tutorial/logs.html
- pfSense remote logging: https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html
- Microsoft Sysmon: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sysmon
- Microsoft PowerShell logging: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging

---

# 24. Final operating model

```text
                        ATTACK / EXTERNAL
                               |
                             FW01
                      Firewall / NAT
                               |
                           SENSOR01
                 +-------------+-------------+
                 |                           |
          Suricata inline                Zeek passive
           IDS / IPS                 network evidence
                 |                           |
                 +-------------+-------------+
                               |
                     +---------+---------+
                     |                   |
                   WIN01               APP01
                 Windows 11         Web + Mail
                     |                   |
                     +---------+---------+
                               |
                              Wazuh
                              SOC01
                               |
                         Native AI Agent
                               |
                 Evidence-based investigation
```

The purpose of this architecture is not maximal product count. It is to create a system small enough to operate at home while preserving a complete and explainable chain from traffic enforcement to evidence-driven investigation.
