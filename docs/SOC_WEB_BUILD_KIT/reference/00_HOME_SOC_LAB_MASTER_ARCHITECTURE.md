# HOME SOC LAB — MASTER ARCHITECTURE & SOURCE OF TRUTH

**Status:** Baseline design for implementation  
**Reference date:** 2026-09-19  
**Scope:** Logical/service architecture only. Hypervisor, Proxmox/VMware, physical NIC mapping, two-laptop placement, and final IP/subnet allocation are deliberately deferred.

---

## 1. Purpose

This document is the architecture source of truth for a compact home Security/SOC Lab derived from the larger enterprise-style lab, but intentionally simplified for a resource-constrained environment that is fully administered by the lab owners.

The objective is **not** to reproduce every enterprise component. The objective is to preserve the security engineering chain that matters for learning, validation, SOC investigation, and future AI-assisted investigation:

```text
Traffic / attack activity
        ↓
Firewall enforcement
        ↓
Inline network detection/prevention
        ↓
Passive network evidence
        ↓
Endpoint + server telemetry
        ↓
Centralized collection / detection
        ↓
Investigation / correlation
        ↓
AI-assisted investigation
```

A lab is considered architecturally successful only when the security path and telemetry can be demonstrated, not merely when all VMs are powered on.

---

## 2. Locked architecture decisions

The following decisions are the baseline and should not be changed casually:

1. **pfSense remains the firewall/router/NAT boundary.**
2. **Suricata and Zeek run together on one Linux sensor VM named `SENSOR01`.**
3. Suricata is still logically separate from Zeek:
   - Suricata = inline IDS/IPS and packet verdict.
   - Zeek = passive network security monitoring / network evidence.
4. **Windows 11** is the primary victim/user endpoint.
5. **Web + Mail share one Ubuntu server VM (`APP01`).**
6. A separate database VM is **not required** in the baseline. A local database is optional only if the selected web application needs it.
7. **Wazuh runs all-in-one** on `SOC01`: server + indexer + dashboard.
8. The **AI investigation agent initially runs natively on `SOC01`** using a dedicated Linux user, Python virtual environment, and systemd. Docker is not required.
9. Kali/attacker tooling is an **optional VM** and should be powered on only when a scenario requires it.
10. No dedicated AD, public DNS server, WAF, TheHive, MISP, OpenCTI, Kafka, Kubernetes, or separate logging network is required in the baseline.
11. IP addresses and subnet numbers are intentionally **not fixed** in this document.
12. All components must use synchronized time.

---

## 3. VM inventory

### 3.1 Core VMs

| VM | OS | Core role | Main software/services | Always on? |
|---|---|---|---|---|
| `FW01` | pfSense CE | Firewall, routing, NAT | pfSense built-ins, remote syslog | Yes |
| `SENSOR01` | Ubuntu Server 24.04 LTS | Inline IPS + NDR sensor | Suricata, Zeek, nftables/NFQUEUE, Wazuh Agent | Yes |
| `WIN01` | Windows 11 | User/victim endpoint | Defender, Sysmon, PowerShell logging, Wazuh Agent | Yes during lab |
| `APP01` | Ubuntu Server 24.04 LTS | Web + Mail target | Nginx, Postfix, Dovecot, optional app/DB, auditd, Wazuh Agent | Yes during lab |
| `SOC01` | Ubuntu Server 24.04 LTS | SIEM/XDR + investigation | Wazuh all-in-one, native AI Agent | Yes |

### 3.2 Optional VM

| VM | OS | Role | Usage |
|---|---|---|---|
| `ATTACK01` | Kali Linux | Attack/test workstation | Powered on only for controlled lab scenarios |

### 3.3 Starting resource profile

These are **starting values**, not hard requirements. Final allocation depends on the physical host and measured load.

| VM | vCPU | RAM | Disk | Priority |
|---|---:|---:|---:|---|
| FW01 | 1–2 | 1–2 GiB | 16 GiB | Network correctness |
| SENSOR01 | 2–4 | 3–5 GiB | 30–60 GiB | CPU + packet visibility |
| WIN01 | 2 | 4–6 GiB | 60+ GiB | Endpoint realism |
| APP01 | 1–2 | 2–3 GiB | 25–40 GiB | Service realism |
| SOC01 | 4 | 8 GiB for Wazuh baseline; add headroom for AI if possible | 50+ GiB | RAM + disk/indexing |
| ATTACK01 | 2 | 2–4 GiB | 30–40 GiB | On-demand |

Wazuh currently recommends 4 vCPU, 8 GiB RAM and about 50 GB for an all-in-one quickstart monitoring 1–25 agents with approximately 90 days of indexed alert data. Treat that as the preferred target; shorter retention and low event volume can reduce real usage, but the design should not assume an undersized Wazuh node will behave well.

---

## 4. Logical network model

The exact subnets are deliberately left open. Use logical zones instead:

```text
EXTERNAL / ATTACK ZONE
        |
      FW01
        |
    TRANSIT LINK
        |
    SENSOR01
  Suricata inline
  Zeek passive
     /      \
    /        \
USER ZONE   SERVER ZONE
   |            |
 WIN01         APP01
    \            /
     \          /
        SOC01
     telemetry/API
```

Recommended logical zones:

- **External/Attack** — simulated upstream/attacker side.
- **Transit** — point-to-point or small network between firewall and security sensor.
- **User/Internal** — Windows endpoint network.
- **Server/DMZ** — Web/Mail server network.
- **Management/Logging** — optional later; not required for baseline.

### 4.1 Why keep User and Server separate?

Even in a small lab, separating the Windows endpoint from the public/application server preserves a useful trust boundary and makes firewall/IPS policies meaningful. It also allows scenarios such as:

- External → Web/Mail.
- User → Web/Mail.
- Server → Internet.
- User → Internet.
- Controlled User ↔ Server lateral traffic.

### 4.2 Mandatory security path

Protected traffic must not have an alternate path that bypasses `SENSOR01`.

```text
Protected host
   ↓
SENSOR01
   ↓
FW01
   ↓
External
```

and inbound:

```text
External
   ↓
FW01
   ↓
SENSOR01
   ↓
Protected host/service
```

The hypervisor implementation must be designed later so that no second virtual NIC, host bridge, NAT adapter, management adapter, or overlay VPN creates an unintended shortcut.

---

## 5. Component responsibilities

### 5.1 FW01 — pfSense

**Responsibilities**

- Stateful firewall policy.
- Zone routing.
- NAT/egress NAT.
- Port-forwarding for selected public-facing lab services.
- Basic DNS resolver/host overrides if useful.
- Optional NTP service/source for the lab.
- Remote syslog forwarding to SOC01.

**Not responsible for**

- Primary IDS/IPS signatures.
- Zeek-style network metadata.
- Endpoint telemetry.
- SIEM correlation.
- AI investigation.

Keeping FW01 single-purpose allows troubleshooting to answer a critical question: *was traffic blocked by the firewall or by Suricata?*

---

### 5.2 SENSOR01 — Suricata + Zeek on one VM

This VM combines IPS and NDR for resource efficiency, but the two engines keep separate functions.

#### Suricata function

```text
Linux forwarding
      ↓
nftables FORWARD
      ↓
NFQUEUE
      ↓
Suricata verdict
      ↓
ACCEPT / DROP
```

Suricata provides:

- Inline inspection.
- Signature/rule matching.
- Protocol inspection.
- IDS alerts.
- IPS drop capability.
- EVE JSON telemetry.

#### Zeek function

Zeek provides:

- Connection metadata.
- DNS visibility.
- HTTP/TLS metadata when observable.
- Protocol/service context.
- Network behavior/evidence useful during investigation.

**Zeek must remain passive.** A Zeek failure must not interrupt packet forwarding.

---

## 6. Zeek packet acquisition design

Because Zeek and Suricata share one VM, packet acquisition must be designed carefully to avoid unnecessary duplication.

### 6.1 Preferred method — dedicated monitor-only NIC

The preferred architecture is:

```text
Virtual/physical production traffic
            |
            +---- normal path ----> Suricata routing/IPS interfaces
            |
            +---- mirror copy ----> SENSOR01 monitor-only NIC ----> Zeek
```

Monitor-only NIC requirements:

- No IP address.
- No default gateway.
- No DNS.
- Not used for forwarding.
- Promiscuous/mirror traffic supplied by the hypervisor/vSwitch/bridge.

This keeps Suricata's forwarding path separate from Zeek's passive capture path while still using the same VM.

### 6.2 Fallback A — Zeek captures one routed interface

If mirroring is not available, Zeek may sniff **one carefully selected SENSOR01 routing interface**.

Recommended use:

- Select the interface that sees the most important north–south traffic once.
- Do not use Linux `any` as the first choice because the same flow can be observed multiple times across routed interfaces.

Trade-off:

- Simple and requires no hypervisor mirror.
- May miss traffic that does not cross the selected interface, such as some User ↔ Server flows.

### 6.3 Fallback B — multiple Zeek capture interfaces

Use multiple Zeek workers/interfaces only when visibility requirements justify it.

Risk:

- A routed packet can appear on more than one observed interface, creating duplicated connection evidence.
- Investigation logic must understand sensor/interface context.

### 6.4 Last-resort fallback — Suricata network metadata only

If Zeek capture cannot be made stable at first:

- Keep Suricata inline.
- Use Suricata EVE event types such as alert, flow, DNS, HTTP, TLS where enabled.
- Add Zeek later without blocking the rest of the lab build.

This is preferable to incorrectly placing Zeek inline.

---

## 7. WIN01 — Windows endpoint model

WIN01 represents a normal user endpoint and is a deliberate investigation target.

Install/enable:

- Windows 11.
- Microsoft Defender.
- Sysmon.
- Windows Security Event Log collection.
- PowerShell Operational logging.
- PowerShell Script Block Logging.
- Wazuh Agent.

Data path:

```text
User/process activity
      ↓
Windows / Defender / Sysmon / PowerShell
      ↓
Windows Event Channels
      ↓
Wazuh Agent
      ↓
SOC01
```

Sysmon is a telemetry source, not an alerting engine. Wazuh or another analytic layer interprets the events.

Starting in 2026, Microsoft also provides Sysmon as a built-in optional Windows 11 feature. Use built-in Sysmon when the installed Windows build supports it; otherwise use the Sysinternals standalone package. Do not install both simultaneously.

---

## 8. APP01 — Web + Mail server model

APP01 is intentionally combined to reduce VM count.

Baseline services:

```text
Ubuntu Server 24.04 LTS
├── Nginx
├── Web application or static/demo site
├── Postfix
├── Dovecot
├── auditd
└── Wazuh Agent
```

Optional only when required by the web application:

```text
└── MariaDB / PostgreSQL local database
```

### 8.1 Why native packages rather than Docker?

For this baseline, native packages are simpler for:

- Understanding process trees.
- Reading service files and logs.
- Linux permission troubleshooting.
- Network socket inspection.
- Auditd visibility.
- Attack/defense learning.

Containerization can be introduced later as a separate learning objective.

### 8.2 Mail safety requirement

The mail server is a lab service, **not an Internet mail relay**. Postfix must be configured so only explicitly trusted local/lab networks and local destinations can relay. Never expose an open relay to a real upstream network.

---

## 9. SOC01 — Wazuh + native AI Agent

### 9.1 Wazuh architecture

Use Wazuh all-in-one:

```text
SOC01
├── Wazuh Server
├── Wazuh Indexer
└── Wazuh Dashboard
```

This is the vendor-recommended architecture for small/lab environments and avoids unnecessary distributed-cluster overhead.

### 9.2 AI Agent architecture

Baseline:

```text
SOC01
└── /opt/soc-agent/
    ├── .venv/
    ├── src/
    ├── config/
    └── logs/
```

Run with:

- Dedicated Linux account: `socagent`.
- Python virtual environment.
- systemd service.
- Separate environment/config file with restrictive permissions.
- Read-oriented Wazuh API credentials.
- No general sudo/root access.

Docker is **not required**. Containerization becomes useful only when reproducible packaging, deployment to multiple systems, CI/CD, or stronger runtime dependency isolation becomes a project requirement.

### 9.3 AI Agent responsibility

The initial AI Agent is an **investigation assistant**, not an autonomous responder.

Allowed baseline actions:

- Query Wazuh alerts/events.
- Build timelines.
- Correlate endpoint/server/network evidence.
- Request deeper Zeek evidence through an approved read path.
- Identify missing evidence.
- Recommend next queries or analyst actions.

Not allowed by default:

- Arbitrary shell execution as root.
- Firewall rule modification.
- User deletion/disablement.
- Process termination.
- File deletion/quarantine outside a controlled response mechanism.

Response automation is a later phase and should pass through policy/approval controls.

---

## 10. Logging architecture

### 10.1 High-level flow

```text
FW01 --------------------- syslog --------------------+
                                                        |
SENSOR01 -- Suricata EVE -- Wazuh Agent --------------+
          -- Zeek selected JSON -- Wazuh Agent -------+
                                                        |
WIN01 ---- EventChannel/Sysmon -- Wazuh Agent --------+
                                                        |
APP01 ---- nginx/mail/auth/audit -- Wazuh Agent ------+
                                                        |
                                                        v
                                                     SOC01
                                                      Wazuh
                                                        |
                                                        v
                                                   AI Agent
```

### 10.2 Zeek log collection — primary strategy

Do **not** ingest every Zeek record blindly.

Recommended:

- Keep full short-term Zeek logs locally on SENSOR01.
- Forward only high-value logs/events into Wazuh initially.
- Expand ingestion only after observing storage/indexing impact.

Good first candidates:

- `notice.log`
- `dns.log`
- `http.log` when HTTP exists
- TLS/SSL log
- selected `conn.log` usage where necessary

Use JSON output for easier downstream parsing.

### 10.3 Zeek log collection — fallback strategies

If Wazuh Agent collection is unsuitable:

1. **rsyslog / Vector / another lightweight shipper** to forward selected logs.
2. **On-demand read-only retrieval** from SENSOR01 for investigation windows, using a restricted account/key.
3. Preserve local rotated Zeek files and query them manually while the central integration is being fixed.

The AI Agent should query centralized Wazuh data first; direct sensor access is a deeper-evidence fallback, not its default operating mode.

---

## 11. DNS and name resolution

A dedicated DNS VM is unnecessary in the baseline.

Preferred options, in order:

1. pfSense DNS Resolver (Unbound) with host overrides for lab names.
2. Simple hosts-file mappings for very small initial tests.
3. Dedicated DNS only if DNS behavior itself becomes part of a later scenario.

This removes an extra VM without materially reducing SOC learning value.

---

## 12. Time synchronization

All VMs must be synchronized to one consistent time source.

Requirements:

- NTP enabled everywhere.
- Avoid manually setting clocks independently.
- Record timezone/display differences, but correlate on reliable timestamps.
- Prefer UTC for backend/event reasoning where practical.

Time drift breaks correlation across Suricata, Zeek, Windows, application logs, and Wazuh.

---

## 13. Baseline security policy model

Use a default-deny philosophy while keeping initial lab bring-up manageable.

Conceptual rules:

```text
External -> User                 DENY by default
External -> Server               DENY except published lab services
User -> Server                   ALLOW only required services
Server -> User                   DENY unless scenario requires it
User/Server -> Internet          ALLOW only as required
Protected networks -> SOC01      ALLOW Wazuh/API/admin flows as required
Management access                Restrict to lab administrator sources
```

During bring-up, temporary permissive rules are acceptable only if clearly marked and later removed.

---

## 14. Build phases

### Phase 0 — Preparation

- Create VM templates/ISOs.
- Define logical zones and interface names.
- Decide hostnames.
- Decide one time source.
- Snapshot clean installs.

### Phase 1 — Firewall/routing only

- Install FW01.
- Install SENSOR01 as a Linux router.
- Do **not** enable NFQUEUE yet.
- Verify routing end to end.

### Phase 2 — Mandatory-path validation

- Prove protected traffic fails if SENSOR01 forwarding is disabled.
- Prove there is no hypervisor/network bypass.

### Phase 3 — Suricata inline

- Install Suricata.
- Enable rules and EVE JSON.
- Add NFQUEUE.
- Start in fail-open/bypass mode while validating.
- Move to fail-close only after stable operation.

### Phase 4 — Endpoint and application services

- Build WIN01 telemetry.
- Build APP01 Web/Mail services.
- Validate normal business flows.

### Phase 5 — Zeek

- Configure mirror NIC if available.
- Otherwise use selected routed interface fallback.
- Enable JSON logs.
- Validate connection/DNS/TLS evidence.

### Phase 6 — Wazuh

- Install all-in-one SOC01.
- Enroll Windows, SENSOR01 and APP01 agents.
- Enable pfSense remote syslog.
- Validate each source independently.

### Phase 7 — AI Agent

- Create dedicated account/venv/systemd service.
- Add read-only Wazuh querying.
- Add structured investigation output.
- Add deeper Zeek lookup only after central telemetry works.

### Phase 8 — Detection and scenarios

- Create a small number of high-quality detections.
- Execute controlled scenarios.
- Reconstruct incidents from multiple evidence sources.

---

## 15. Definition of Done

The baseline is complete only if all of the following are demonstrated:

- [ ] Protected traffic traverses FW01 and SENSOR01.
- [ ] Disabling SENSOR01 forwarding breaks the protected path.
- [ ] Suricata sees traffic and can produce alerts.
- [ ] Suricata can drop a controlled test flow when IPS mode is enabled.
- [ ] Zeek produces valid network logs from the chosen observation point.
- [ ] The team understands exactly which traffic Zeek can and cannot see.
- [ ] WIN01 Sysmon/Windows/PowerShell events arrive at Wazuh.
- [ ] APP01 Web/Mail/Linux events arrive at Wazuh.
- [ ] Suricata EVE arrives at Wazuh.
- [ ] pfSense firewall/system logs arrive at Wazuh.
- [ ] Selected Zeek events arrive at Wazuh or remain retrievable through the documented fallback.
- [ ] All hosts have synchronized time.
- [ ] One scenario can be reconstructed from network + endpoint/server evidence.
- [ ] AI Agent can query evidence and separate fact, inference and missing evidence.
- [ ] AI Agent has no unrestricted root-response capability.

---

## 16. Explicit non-goals for baseline

The following are intentionally deferred:

- Proxmox/VMware implementation.
- Two-laptop workload placement.
- Exact VLAN/subnet/IP plan.
- High availability.
- Active Directory/Kerberos lab.
- Full email infrastructure/public DNS.
- Separate database tier.
- WAF.
- Dedicated SOAR.
- Threat-intel platform.
- Case-management platform.
- Kubernetes/container orchestration.
- Enterprise-scale Zeek cluster.
- Wazuh distributed cluster.

These may be added only when they support a new learning/research objective.

---

## 17. Version/reference snapshot

Verified against current vendor documentation on 2026-09-19:

- Wazuh Quickstart: https://documentation.wazuh.com/current/quickstart.html
- Wazuh architecture: https://documentation.wazuh.com/current/getting-started/architecture.html
- Wazuh Linux agent: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html
- Wazuh Windows agent: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
- Wazuh localfile collection: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html
- Wazuh syslog collection: https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/syslog.html
- Suricata Ubuntu installation: https://docs.suricata.io/en/suricata-8.0.2/install/ubuntu.html
- Suricata IPS concepts/NFQUEUE: https://docs.suricata.io/
- Zeek installation: https://docs.zeek.org/en/v8.2.0/install.html
- ZeekControl: https://docs.zeek.org/en/current/tutorial/invoking-zeekctl.html
- Zeek JSON logs: https://docs.zeek.org/en/master/tutorial/logs.html
- pfSense remote logging: https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html
- Microsoft Sysmon: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sysmon

**Rule:** Before a future rebuild or upgrade, re-check current vendor documentation instead of assuming package versions/commands in this handoff are still current.
