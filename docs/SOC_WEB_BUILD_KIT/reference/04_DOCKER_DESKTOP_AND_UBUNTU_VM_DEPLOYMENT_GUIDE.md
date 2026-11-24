# HOME SOC LAB — Docker Deployment Modes: Docker Desktop on Windows vs Docker Engine on Ubuntu VM

**Document ID:** `04_DOCKER_DESKTOP_AND_UBUNTU_VM_DEPLOYMENT_GUIDE.md`  
**Status:** Architecture extension / implementation guide  
**Scope:** Two alternative execution environments for the same containerized services  
**Applies with:**  
- `00_HOME_SOC_LAB_MASTER_ARCHITECTURE.md`
- `01_VM_SERVICE_BUILD_AND_CONFIGURATION_GUIDE.md`
- `02_LOGGING_VALIDATION_OPERATIONS_AND_AI_RUNBOOK.md`
- `03_MULTI_HOST_TAILSCALE_DISTRIBUTED_ARCHITECTURE.md`

> **Purpose:** Keep one logical Home SOC Lab design while supporting two ways to run its containers: Docker Desktop on the Windows physical host, or Docker Engine inside an Ubuntu Server VM. The two modes share application definitions where possible, but they are **not equivalent network implementations**. Do not assume a Compose file makes them behave identically at Layer 2/3.

---

## 1. Executive decision

The project may support both modes, but they should be treated as **two deployment profiles**, not as a single interchangeable network topology.

| Question | Docker Desktop on Windows | Docker Engine in Ubuntu VM |
|---|---|---|
| Run the same web/mail/database/Wazuh images? | Usually yes, subject to image/architecture requirements | Usually yes |
| Run containers on private Docker networks and communicate by service name? | Yes | Yes |
| Publish service ports to the host? | Yes | Yes |
| Attach containers directly to arbitrary VMnet/vEthernet interfaces visible in `ncpa.cpl`? | **Do not assume so** | Not directly by name; Linux VM NICs are visible to Docker Engine |
| Use Linux `macvlan`/`ipvlan` to give containers addresses on lab subnets? | **No, not supported by Docker Desktop for Windows** | Possible with Linux Engine, appropriate parent NICs, and compatible virtual switching |
| Reproduce separate Internal / Server / DMZ / LOG subnets faithfully? | Limited; requires host port publishing/proxying and careful path tests | **Better fit**, with multi-NIC VM and Linux networking |
| Control whether protected traffic crosses `SENSOR01`? | Harder to prove for container paths; must test every published path | Easier to design and verify, but still not automatic |
| Recommended role | Development, Compose validation, application testing | Topology-faithful integration and security-path validation |

**Recommendation:** Maintain a common Compose/application layer where practical, and document two profiles:

1. **Profile A — `desktop-dev`:** Docker Desktop on Windows for convenient development and lower VM overhead. Treat published ports as host services. Do not claim containers are independently attached to lab subnets.
2. **Profile B — `ubuntu-lab`:** Ubuntu Server VM with Docker Engine for the topology that must demonstrate security zones, routing, IPS visibility, and anti-bypass tests.

If the project must prove the actual path `External → FW01 → SENSOR01 → service`, Profile B should be the acceptance-test environment. Profile A can be used for development, but must pass the same path tests before being treated as equivalent.

---

## 2. Source-of-truth relationship and invariants

The existing master architecture remains the logical source of truth. This document changes the **container runtime placement**, not the security objective.

### 2.1 Invariants that must remain true

1. `FW01` (pfSense) remains the firewall/perimeter and NAT boundary.
2. `SENSOR01` remains the intended inline security datapath for protected traffic.
3. Suricata provides inline IDS/IPS decisions; Zeek provides passive network evidence.
4. `WIN01` remains the Windows endpoint and should be in the Internal/User zone.
5. Web/mail/database services may be containerized, but their trust boundaries still need explicit policy.
6. Wazuh is logically in the LOG/Investigation plane even if it shares an Ubuntu VM with application containers.
7. The AI agent runs on the physical Windows host in this proposed variant and queries Wazuh through a deliberately permitted API path. It must not become a router, bridge, or unrestricted responder.
8. Every allowed flow must be explicit. Default deny is the target after initial connectivity tests.
9. No second NIC, Windows route, Docker published port, NAT adapter, VPN/overlay, or host bridge may create an untested path around `SENSOR01`.
10. A dashboard alert is not proof by itself. Validate packet path, Suricata/Zeek evidence, endpoint/application evidence, and Wazuh collection.

### 2.2 Logical zones in the current proposed design

The desired logical segmentation is:

- `EXTERNAL`: Kali/attack-side network and the external side of FW01.
- `TRANSIT`: FW01 ↔ SENSOR01 link.
- `INTERNAL`: Windows 11 endpoint.
- `SERVER`: database container and mail-server container.
- `DMZ`: web-application container and mail-web/front-end container.
- `LOG`: Wazuh container and approved telemetry/management flows.
- `HOST-AI`: AI agent on the physical Windows host; this is a management/investigation endpoint, **not automatically a lab subnet**.

The logical model is not the same as the set of Docker networks. A Docker bridge network creates container connectivity on the Docker host; it does not automatically create a routed security zone behind `SENSOR01`.

---

## 3. Target logical topology

The intended traffic path is:

```text
                        EXTERNAL / ATTACK
                              Kali
                                |
                                v
                             [FW01]
                             pfSense
                                |
                             TRANSIT
                                |
                                v
                           [SENSOR01]
                       Linux routing / IPS
                       Suricata + Zeek
                       /      |       \
                      /       |        \
                     v        v         v
                INTERNAL    SERVER      DMZ
                  WIN01    DB + Mail   Web + Mail Web

                              LOG
                               |
                             Wazuh
                               ^
                               |
                         HOST-AI Agent
                      (permitted API only)
```

This is a **logical** diagram. The physical/container wiring differs between the two deployment profiles.

### 3.1 Intended minimum allowed flows

| Source | Destination | Allowed service | Policy |
|---|---|---|---|
| Kali / External | DMZ web app | HTTPS, or explicit test port during setup | Allow only through FW01 and SENSOR01 |
| Kali / External | Internal Windows | Only explicit scenario-specific ports | Deny by default |
| Internal Windows | DMZ web app | HTTPS | Allow through SENSOR01 |
| DMZ web app | Server DB | Actual DB port only, if required | Allow only if application needs it |
| DMZ mail web | Server mail service | Only required IMAP/SMTP/API ports | Allow only if needed |
| DMZ | DB | Any other port | Deny |
| Server | Internal Windows | Arbitrary | Deny by default |
| FW01 | Wazuh | Syslog destination/port | Allow explicitly |
| SENSOR01 | Wazuh | Wazuh Agent channel / selected log forwarding | Allow explicitly |
| Windows / server services | Wazuh | Agent channel as configured | Allow explicitly |
| Host AI | Wazuh API | HTTPS API, restricted source and account | Allow explicitly |
| External | Wazuh dashboard/API | Any | Deny |
| Wazuh | Protected zones | Arbitrary initiating traffic | Deny by default |
| Docker host | Between zones | Forwarding/routing | Do not enable as an alternate router |

Port numbers must be set from the chosen Wazuh release and actual configuration; do not open broad ranges based only on examples.

---

## 4. Important networking facts

### 4.1 `ncpa.cpl` is not proof of container attachment

Windows may show VMware adapters, Hyper-V `vEthernet` adapters, WSL interfaces, and other virtual adapters. This proves that Windows has those interfaces; it does **not** prove that a Linux container in Docker Desktop is attached to any of them.

Docker Desktop runs the Docker Engine inside a managed Linux environment and uses a backend/proxy to connect container networking to Windows. The host generally reaches published container ports through the Docker Desktop networking path. On Docker Desktop, the Linux Docker bridge is inside the managed environment, not a normal Windows adapter that can be attached to a lab switch like a VM NIC.

Consequences:

- A container IP on a Docker Desktop bridge should not be treated as an independently routable lab IP.
- Do not use `docker inspect` output alone as proof that another lab subnet can route to a container.
- A successful connection to `localhost:<published-port>` proves host-to-container access, not that external test traffic traversed `SENSOR01`.
- Source addresses may be translated/proxied. Confirm the source IP observed at the service and in Suricata/Zeek rather than assuming it is preserved.

### 4.2 Docker Desktop does not support Linux `macvlan` on Windows

Do not design Profile A around Docker `macvlan`/`ipvlan` to place each Linux container directly on a VMware/Hyper-V lab subnet. Docker's documentation states that the `macvlan` driver is Linux-host-only and is not supported by Docker Desktop for Windows. The Ubuntu VM profile can use Linux networking drivers where the virtual switch and NIC configuration support them.

### 4.3 Ubuntu VM networking is more controllable, but not magic

Docker Engine in Ubuntu can use:
- user-defined `bridge` networks for container-to-container communication;
- `macvlan` or `ipvlan` when containers need to appear on an external L2 network and the parent NIC/switch supports it;
- published ports on the Ubuntu host;
- Linux routing/firewall rules, subject to deliberate configuration.

However:
- A Docker `bridge` network is **not** the same as a routed lab subnet behind SENSOR01.
- If containers on one Docker bridge communicate directly, that east-west traffic does not automatically cross SENSOR01.
- If a container is attached to more than one network, it may become a multi-homed endpoint with unintended reachability.
- If Ubuntu host IP forwarding, firewall rules, routes, or Docker forwarding allow inter-zone forwarding, Ubuntu may create a bypass path.
- `macvlan` can have host-to-container communication limitations and requires compatible virtual switching; validate the actual hypervisor mode before relying on it.

### 4.4 Physical placement is not security-zone placement

Putting Wazuh, Web, Mail, and DB on one Ubuntu VM does not mean they must all share one Docker network. Conversely, creating four named Docker networks does not prove they are four security zones protected by SENSOR01.

The security properties come from actual routes, interfaces, firewall rules, network attachment, and validation—not from the labels alone.

---

## 5. Profile A — Docker Desktop on Windows

### 5.1 Purpose

Use this mode to:
- develop and test Compose files;
- build and test web/mail application images;
- validate container health checks and service-to-service communication;
- develop the AI integration against a test Wazuh endpoint or a permitted Wazuh API;
- reduce the number of running VMs while working on application code.

Do not initially use it as the authoritative proof of the multi-subnet inline IPS design.

### 5.2 Conceptual layout

```text
Windows physical host
|
|-- Hypervisor VMs: FW01, SENSOR01, WIN01, Kali as needed
|
|-- Docker Desktop (managed Linux environment)
    |
    |-- app_net: web-app <-> db (only if required)
    |-- mail_front_net: mail-web
    |-- mail_backend_net: mail-server
    |-- log_net: Wazuh services
    |
    |-- Published ports exposed on selected Windows host addresses
```

These are Docker-level networks. They are **not automatically** the lab's `SERVER`, `DMZ`, and `LOG` routed subnets.

### 5.3 Network design rules

1. Use user-defined Docker bridge networks; avoid placing every container on the default bridge.
2. Do not use `network_mode: host` as a workaround for attaching to VM NICs. Docker Desktop host networking is a Layer-4 feature with limitations and does not give the container direct access to Windows host interfaces.
3. Do not publish every service on `0.0.0.0`. Bind to `127.0.0.1` for local-only development wherever possible.
4. For a service that must be reachable from a lab, bind/publish only the required port and preferably the intended Windows host address. Confirm the actual bind behavior on the installed Docker Desktop version.
5. A published port is a Windows-host ingress path to a container. It is not evidence of a direct container NIC in the DMZ.
6. Do not expose DB ports to the Windows LAN or external side unless a specific test requires it.
7. Keep Wazuh dashboard/API access restricted. Do not publish them to all host interfaces by default.
8. Do not attach a container to multiple Docker networks merely to “make it work.” Write down the required flows first.
9. Use Windows Defender Firewall and hypervisor firewall rules as additional controls, but do not treat them as proof that all lab traffic passes through SENSOR01.
10. The Windows physical host is a privileged management plane. A container or VM path that can access host services may bypass the intended lab topology; test and restrict it.

### 5.4 Example Compose structure for local development

This is a **template**, not a production-ready Wazuh deployment. Image names, versions, health checks, secrets, and service configuration must be selected and pinned during implementation.

```yaml
name: home-soc-lab-desktop

services:
  web-app:
    image: ${WEB_APP_IMAGE}
    restart: unless-stopped
    networks:
      - dmz_front
      - app_backend
    # Local development only. Change only after defining the test path.
    ports:
      - "127.0.0.1:8080:8080"

  mail-web:
    image: ${MAIL_WEB_IMAGE}
    restart: unless-stopped
    networks:
      - mail_front
      - mail_backend
    ports:
      - "127.0.0.1:8081:8080"

  mail-server:
    image: ${MAIL_SERVER_IMAGE}
    restart: unless-stopped
    networks:
      - mail_backend
    # Do not publish SMTP/IMAP until the lab policy explicitly requires it.

  db:
    image: ${DB_IMAGE}
    restart: unless-stopped
    networks:
      - app_backend
    # No host-published DB port by default.

  # Wazuh is omitted from this generic template deliberately.
  # Use the official Compose deployment matching the selected Wazuh version.
  # Do not improvise Wazuh indexer certificates, persistent volumes or ports.

networks:
  dmz_front:
    driver: bridge
  app_backend:
    driver: bridge
    internal: true
  mail_front:
    driver: bridge
  mail_backend:
    driver: bridge
    internal: true
```

#### Compose notes

- `internal: true` limits external connectivity for that Docker network, but it does not replace host firewalling or service authorization.
- `web-app` is dual-homed in this example because it needs a front-end network and a DB backend network. That creates a trust boundary inside the container, but also makes the web container a potential bridge at the application level. Keep the image unprivileged and do not enable IP forwarding inside it.
- The database should not have a published host port by default.
- A real application may need only one of these networks; remove unnecessary attachments.
- Mail protocols and container choices depend on the selected mail stack. Do not expose SMTP/IMAP merely because the image listens on them internally.
- For Wazuh, follow the official deployment files for the selected version. Wazuh is multi-component (manager, indexer, dashboard) and must not be represented as a single generic container unless the chosen supported deployment actually provides that topology.

### 5.5 Profile A path tests

For any service published to Windows:

1. Record the Windows host IP/interface where the port is published.
2. From Kali, attempt to reach the intended Windows host IP and published port.
3. Capture traffic on `FW01`, both relevant `SENSOR01` interfaces, and the Windows host as applicable.
4. Inspect Suricata EVE and Zeek logs.
5. Confirm the service receives the request and identify the source IP it actually sees.
6. Temporarily disable SENSOR01 forwarding in a controlled test window. The same protected connection must fail if it is supposed to traverse SENSOR01.
7. If it still succeeds, stop and find the bypass before continuing.
8. Test the Windows host's own routes, VMware/Hyper-V/WSL adapters, Windows Firewall rules, and Docker published-port behavior.
9. Repeat for each published service and each ingress path. A successful web test does not prove mail or Wazuh follows the same path.

**Acceptance rule:** Profile A is not considered topology-equivalent merely because Kali can open a web page. It must prove the intended path and fail-closed anti-bypass test for each relevant service.

---

## 6. Profile B — Docker Engine in Ubuntu Server VM

### 6.1 Purpose

Use this mode for the main integrated lab when the goal is to demonstrate:
- multiple real lab subnets;
- a predictable routing path through SENSOR01;
- Suricata inline visibility and drop behavior;
- Zeek visibility at defined observation points;
- Wazuh collection from server/container logs;
- repeatable anti-bypass validation.

### 6.2 Recommended VM layout

```text
Windows physical host / hypervisor
|
|-- FW01 (pfSense)
|-- SENSOR01 (Ubuntu + Suricata + Zeek)
|-- WIN01 (Windows 11)
|-- DOCKER01 (Ubuntu Server + Docker Engine)
|-- ATTACK01 (Kali, on demand)
|
`-- AI Agent on Windows host
```

The Ubuntu Docker host is one VM containing all container workloads. This reduces VM count, but means workload separation must be enforced with container network policy, service authorization, host hardening, and careful interface design.

### 6.3 Two possible network patterns for Ubuntu VM

#### Pattern B1 — Recommended starting point: one lab-facing NIC + host-published ports

```text
SENSOR01 <---- routed DMZ/server-facing segment ----> DOCKER01
                                                  |
                                                  +-- Docker bridge: app
                                                  +-- Docker bridge: mail
                                                  +-- Docker bridge: log
```

Use this to get the host and services working first. The Ubuntu VM itself sits in one selected lab zone; containers communicate through isolated Docker bridges; only required service ports are published on the Ubuntu host.

**Limitation:** This pattern does not give every container its own IP in a separate physical/logical lab subnet. Published ports terminate on the Ubuntu host and are forwarded to containers. Traffic between containers on the same Docker bridge does not traverse SENSOR01. This pattern is simple but is not a full implementation of independent Server/DMZ/LOG L3 zones.

#### Pattern B2 — Advanced: multi-NIC Ubuntu VM + Linux macvlan/ipvlan where supported

```text
                         DOCKER01 (Ubuntu VM)
                        /          |          \
                  NIC-DMZ       NIC-SERVER     NIC-LOG
                     |              |             |
                DMZ macvlan    SERVER macvlan   LOG macvlan
                     |              |             |
                 web/mailweb      DB/mail        Wazuh
```

This can give containers addresses in the corresponding upstream L2 segments, **only if** the hypervisor virtual switches, parent NICs, MAC handling/promiscuous settings, IP plan, and routes support it.

Important design constraints:
- Each parent NIC must be attached to the intended virtual network.
- Do not attach a container to multiple zone networks unless it needs to route application traffic between them.
- A multi-homed `web-app` container can reach both DMZ and Server networks; constrain its egress and application behavior.
- A container with two interfaces must not be treated as harmless just because Linux forwarding is off; it can still make application-level connections across both networks.
- `macvlan` host-to-container communication has restrictions. Test host management, monitoring, and Wazuh access paths.
- Do not use a shared host route or broad Docker host forwarding as a substitute for intended policy.
- Zeek/Suricata visibility depends on where traffic actually flows. Do not assume SENSOR01 sees container-to-container traffic just because containers have subnet addresses.

**Use Pattern B2 only after Pattern B1 works and its limitations are documented.** The right network driver depends on the selected hypervisor and its virtual-switch configuration.

### 6.4 Host routing and forwarding safeguards

On `DOCKER01`:
- Start with IP forwarding disabled unless a documented requirement needs it.
- Do not add a default route through multiple NICs.
- Use one intentional default route.
- Do not bridge NIC-DMZ, NIC-SERVER, and NIC-LOG.
- Keep the host firewall enabled and define explicit ingress/egress rules.
- Inspect Docker-created firewall/NAT rules after each network change.
- Never assume Docker `internal: true` alone enforces the complete lab security policy.
- Restrict SSH/administration to a management source.
- Avoid exposing the Docker API over TCP without strong authentication/TLS; prefer the local Unix socket.
- Store secrets outside Git and avoid putting credentials in Compose files.

Useful inspection commands:

```bash
ip -br link
ip -br addr
ip route
ip rule
sysctl net.ipv4.ip_forward
sudo nft list ruleset
docker network ls
docker network inspect <NETWORK_NAME>
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
```

If using macvlan, inspect the parent interface and the hypervisor's switch settings before troubleshooting application ports.

### 6.5 Docker network separation

A possible logical mapping is:

```text
Docker network: dmz_front
  web-app
  mail-web

Docker network: server_backend
  db
  mail-server

Docker network: log_backend
  Wazuh manager/indexer/dashboard components as required

Optional application-only network:
  web-app <-> db, only if the app needs DB access
```

This mapping is a **container attachment plan**, not proof that the Docker networks equal the lab's routed subnets. For a service to be a genuine member of the lab's DMZ/Server/LOG subnet, use an explicitly designed network method such as a supported macvlan/ipvlan arrangement, or keep it behind a host-published service boundary and document the limitation.

Avoid attaching Wazuh to every application network. Wazuh should receive telemetry over explicit agent/logging/API paths; it does not need broad direct reachability into each workload network.

---

## 7. Wazuh deployment considerations

Wazuh is not just one service. The all-in-one deployment includes at least:
- Wazuh Manager;
- Wazuh Indexer;
- Wazuh Dashboard.

Use the official Compose/deployment method for the exact Wazuh version selected by the project. Pin versions and preserve persistent volumes, certificates, and configuration. Do not mix an arbitrary version of one component with another.

### 7.1 Wazuh network policy

- Place Wazuh logically in `LOG`.
- Allow only required agent ingestion, API, dashboard, and administration flows.
- Do not expose the dashboard or API to External/Attack.
- Keep dashboard access restricted to the administrator/AI host as intended.
- The AI agent should use a dedicated, least-privilege account for read-oriented investigation.
- Do not enable unrestricted active response or host/network control as part of the baseline.

### 7.2 AI on the Windows host

The host AI agent should:
- query Wazuh API using HTTPS and a restricted account;
- store secrets in a protected local secret/config mechanism, not Git;
- record evidence identifiers/timestamps used in conclusions;
- distinguish observed facts, inference, and missing evidence;
- never infer that a flow traversed SENSOR01 solely from an application alert;
- have no authority to rewrite firewall rules, stop containers, or execute arbitrary commands in the baseline.

For Docker Desktop, the AI may reach a locally published API through localhost if configured for local-only access. For Ubuntu VM, use a restricted lab/management path and do not publish the API broadly.

---

## 8. Logging and network visibility

### 8.1 Expected evidence by component

| Component | Evidence source | Validation |
|---|---|---|
| FW01 | pfSense firewall/system logs | Test allow/block and verify remote syslog |
| SENSOR01 / Suricata | `eve.json` | Alert, flow, and controlled IPS drop test |
| SENSOR01 / Zeek | `conn.log`, `dns.log`, selected protocol logs | Confirm packets at chosen capture interface and matching Zeek record |
| WIN01 | Sysmon, Security, PowerShell, Defender | Generate a benign test event and confirm Wazuh receipt |
| Web app | Access/error/application logs | Generate a request and correlate request ID/time/source |
| Mail server | Postfix/Dovecot logs or chosen stack's logs | Test only required mail flows |
| DB | DB audit/general/error logs as configured | Verify connection outcome and source context |
| Wazuh | Agent status, alerts/events, indexer health | Query the original event and timestamp |
| AI | Investigation report with evidence references | Confirm every material claim maps to retrieved evidence |

### 8.2 Docker traffic visibility rules

- External → a container published through DOCKER01 can be visible to SENSOR01 if the actual route crosses the sensor; prove it with packet capture and a SENSOR01-disabled test.
- Container → container on a shared Docker bridge normally stays within the Docker host networking path and is not automatically visible to SENSOR01.
- Container → another lab subnet may use host routing/NAT or a directly attached container NIC depending on design; inspect the real path.
- Host → container traffic generated locally may not cross FW01/SENSOR01 at all.
- A Zeek log is evidence only for the traffic observed at Zeek's configured capture point. No log does not automatically mean no traffic occurred.
- When Zeek observes multiple routed interfaces, check for duplicate sessions as described in the runbook.

If the project needs visibility into Web → DB traffic, choose one:
1. application/database audit logs as primary evidence;
2. container-host packet capture at the relevant bridge/interface;
3. a deliberate mirrored/virtual-switch capture arrangement;
4. route Web → DB through a network enforcement point, if the hypervisor and design can support it.

Do not claim Zeek saw Web → DB until the capture point is verified.

---

## 9. Step-by-step implementation plan

### Phase 0 — Freeze the shared logical design

- [ ] Confirm zone names: EXTERNAL, TRANSIT, INTERNAL, SERVER, DMZ, LOG, HOST-AI.
- [ ] Decide which containers exist and their required ports.
- [ ] Decide whether DB is required by the selected web app.
- [ ] Decide which mail protocols are actually needed.
- [ ] Decide if Wazuh is on the same Ubuntu VM as the applications.
- [ ] Record which traffic must be inspected by SENSOR01.
- [ ] Select the hypervisor and its virtual network types.
- [ ] Keep IP/subnet values as placeholders until the NIC topology is confirmed.

### Phase 1 — Build a development Compose profile

- [ ] Install/update Docker Desktop on Windows.
- [ ] Confirm Linux containers are enabled.
- [ ] Create user-defined Docker networks.
- [ ] Keep DB ports unpublished.
- [ ] Bind development web ports to `127.0.0.1` initially.
- [ ] Add health checks and persistent volumes where needed.
- [ ] Pin image versions; avoid `latest` for reproducible deployments.
- [ ] Verify container-to-container DNS and connectivity.
- [ ] Verify the host can reach only the intended published ports.
- [ ] Save a baseline `docker compose config` output and version notes.

### Phase 2 — Build Ubuntu Docker host

- [ ] Create `DOCKER01` Ubuntu Server VM.
- [ ] Install updates, time sync, host firewall, Docker Engine and Compose plugin using the official method.
- [ ] Record NIC names and network attachments.
- [ ] Configure one intentional default route.
- [ ] Leave IP forwarding disabled unless the chosen pattern requires it.
- [ ] Start with Pattern B1 (one lab-facing NIC and published ports).
- [ ] Confirm the Ubuntu host is reachable only from permitted sources.
- [ ] Deploy the same application Compose files where feasible.
- [ ] Validate service health and persistent data.
- [ ] Take a clean snapshot.

### Phase 3 — Connect the Docker host to the lab

- [ ] Attach DOCKER01's lab NIC to the intended virtual switch/subnet.
- [ ] Confirm the default gateway/path is through SENSOR01 where required.
- [ ] Confirm FW01 has routes only for intended protected networks via SENSOR01.
- [ ] Check the hypervisor for alternate NAT/bridged adapters on DOCKER01.
- [ ] Test Internal → web and External/Kali → web.
- [ ] Capture on both relevant SENSOR01 interfaces.
- [ ] Confirm Suricata sees the flow and Zeek sees the expected evidence.
- [ ] Disable SENSOR01 forwarding temporarily; the protected path must fail.
- [ ] If it does not fail, find and remove the bypass.
- [ ] Only then consider Pattern B2 for per-container subnet addresses.

### Phase 4 — Add Wazuh

- [ ] Use official Wazuh deployment artifacts for the chosen release.
- [ ] Keep manager, indexer, dashboard versions aligned.
- [ ] Configure persistent volumes and certificates.
- [ ] Restrict published ports to intended management sources.
- [ ] Enroll WIN01 and SENSOR01 agents.
- [ ] Configure application/container log collection using supported mounts/shippers.
- [ ] Configure pfSense remote syslog.
- [ ] Confirm each source independently before adding correlations.
- [ ] Monitor disk growth and event volume.

### Phase 5 — Connect AI agent

- [ ] Run AI agent natively on the Windows host.
- [ ] Restrict Wazuh API reachability to the host/approved management path.
- [ ] Create/use a read-only or least-privilege Wazuh account.
- [ ] Store secrets outside source control.
- [ ] Query one known alert and verify evidence IDs/timestamps.
- [ ] Confirm the AI distinguishes facts from inference.
- [ ] Confirm the AI cannot change routing, firewall, or Docker state.

### Phase 6 — Final security validation

- [ ] External → Internal is denied by default.
- [ ] External → DMZ is allowed only for explicitly published services.
- [ ] Internal → DMZ follows the intended SENSOR01 path.
- [ ] DMZ → DB is limited to required ports.
- [ ] DMZ → Mail server is limited to required mail/application ports.
- [ ] DMZ → Wazuh dashboard/API is denied unless explicitly required.
- [ ] External → Wazuh is denied.
- [ ] Wazuh cannot initiate arbitrary connections into protected zones.
- [ ] SENSOR01 forwarding-off test breaks every protected path expected to use it.
- [ ] Suricata controlled alert/drop test passes.
- [ ] Zeek visibility test passes at the documented observation point.
- [ ] Wazuh receives firewall, sensor, endpoint, and application evidence.
- [ ] AI investigation references the underlying evidence.

---

## 10. Acceptance tests and Definition of Done

The deployment is not accepted just because every container is healthy.

| Test | Method | Expected result |
|---|---|---|
| Container health | `docker compose ps` and service health checks | Required services healthy |
| Docker isolation | Attempt connection from one container to an unrelated service | Fails unless explicitly allowed |
| DB exposure | Scan/check host-published ports from a non-authorized source | DB port not exposed |
| External → web path | Generate a request from Kali; capture at FW/SENSOR | Request follows intended path |
| SENSOR anti-bypass | Disable SENSOR01 forwarding in a controlled window | Protected path fails |
| IPS enforcement | Controlled safe test matching an approved rule | Suricata logs and blocks/drops as expected |
| Zeek visibility | Capture on chosen interface and compare Zeek record | Record appears; observation point documented |
| Windows telemetry | Generate benign process/network event | Wazuh receives the event |
| Application telemetry | Generate a web/mail/DB event | Correct source log reaches Wazuh |
| Wazuh access control | Try dashboard/API from External | Denied |
| AI evidence discipline | Investigate a seeded test alert | Output cites evidence and flags gaps |
| Resource stability | Observe CPU/RAM/disk/drop counters during test | No unacceptable loss or exhaustion |

**Anti-bypass rule:** If a protected connection still works when SENSOR01 forwarding is disabled, do not mark the architecture complete.

---

## 11. Troubleshooting order

When a flow fails, do not immediately change Docker networks. Follow this order:

1. Is the target container running and healthy?
2. Is the service listening on the expected container port?
3. Are the containers attached to the intended Docker networks?
4. Is the host-published port present and bound to the intended host address?
5. Does the destination host have the correct NIC, address, gateway, and route?
6. Does FW01 have the correct route via SENSOR01?
7. Does SENSOR01 have forwarding enabled and the correct routes?
8. Does `tcpdump` see the request on the expected SENSOR01 ingress interface?
9. Does it leave the expected egress interface?
10. Do Suricata/NFQUEUE counters and logs show the flow?
11. Does Zeek's selected capture interface see the flow?
12. Are host firewall, nftables, Docker rules, or Windows Defender Firewall blocking it?
13. Is there a second NAT, bridge, host adapter, VPN, or route that bypasses SENSOR01?
14. Does the return path route symmetrically?
15. Is the application or reverse proxy returning an error after the network connection succeeds?

Useful commands:

**Docker host / Linux**
```bash
docker compose ps
docker network ls
docker network inspect <NETWORK>
docker inspect <CONTAINER>
ip -br addr
ip route
ip rule
sysctl net.ipv4.ip_forward
sudo nft list ruleset
sudo tcpdump -ni <INTERFACE> host <TEST_IP>
```

**Windows**
```powershell
Get-NetIPConfiguration
Get-NetRoute -AddressFamily IPv4
Get-NetFirewallProfile
Get-NetTCPConnection -State Listen
```

**SENSOR01**
```bash
ip -br addr
ip route
sysctl net.ipv4.ip_forward
sudo nft list ruleset
sudo tcpdump -ni <INGRESS_IF> host <TEST_IP>
sudo tcpdump -ni <EGRESS_IF> host <TEST_IP>
sudo tail -n 50 /var/log/suricata/suricata.log
sudo tail -n 10 /var/log/suricata/eve.json
```

Replace placeholders before execution. Do not run disruptive route/firewall changes over a remote-only management path without console access and a rollback plan.

---

## 12. Rollback and operational safety

Before modifying routes, Docker networks, NFQUEUE, virtual switches, or published ports:

1. Record current interfaces, routes, firewall rules, and Compose configuration.
2. Take a VM snapshot where supported.
3. Export Wazuh evidence needed for current investigations.
4. Make one change at a time.
5. Validate the expected flow and anti-bypass test.
6. Roll back immediately if protected traffic bypasses SENSOR01 or the host becomes unreachable.

Do not test IPS drops against a real production network. Keep the lab isolated and use controlled benign test traffic.

---

## 13. Final recommendation

Use **both modes**, but assign them different authority:

- **Docker Desktop on Windows = development profile.** It is convenient for building images and testing Compose services. Its managed networking means container NICs are not equivalent to VM NICs, and Windows-visible virtual adapters do not automatically become Docker container interfaces.
- **Ubuntu Server VM + Docker Engine = integration/acceptance profile.** It is the preferred place to implement the actual lab network, because Linux Engine can use its VM NICs and, where supported, Linux network drivers such as macvlan/ipvlan. Even there, every route and capture path must be proven.
- Keep one source repository and share application configuration where possible, but use profile-specific Compose overrides and environment files.
- Do not mark the two modes equivalent until they both pass the same documented path, visibility, and anti-bypass tests.
- Keep `SENSOR01` the mandatory datapath for protected traffic. Keep Wazuh logically in LOG and the AI agent limited to investigation/API access.

The architectural success criterion is not “Docker containers can connect.” It is: **the intended services connect, forbidden flows fail, and every required protected path demonstrably traverses the intended firewall and SENSOR01 inspection point.**

---

## 14. Official references

Check these official documents again when implementing, because Docker Desktop capabilities can change by release:

1. Docker Docs — Networking on Docker Desktop:  
   https://docs.docker.com/desktop/features/networking/
2. Docker Docs — Explore networking how-tos on Docker Desktop:  
   https://docs.docker.com/desktop/features/networking/networking-how-tos/
3. Docker Docs — Macvlan network driver (Linux-host-only; not supported on Docker Desktop for Windows):  
   https://docs.docker.com/engine/network/drivers/macvlan/
4. Docker Docs — Host network driver and Docker Desktop limitations:  
   https://docs.docker.com/engine/network/drivers/host/
5. Docker Docs — Network drivers overview:  
   https://docs.docker.com/engine/network/drivers/
6. Wazuh Docs — Quickstart/deployment entry point:  
   https://documentation.wazuh.com/current/quickstart.html

### Project documents this guide extends

- `00_HOME_SOC_LAB_MASTER_ARCHITECTURE.md` — logical architecture and mandatory SENSOR01 path.
- `01_VM_SERVICE_BUILD_AND_CONFIGURATION_GUIDE.md` — host/VM build and service configuration.
- `02_LOGGING_VALIDATION_OPERATIONS_AND_AI_RUNBOOK.md` — evidence matrix, health checks, and anti-bypass validation.
- `03_MULTI_HOST_TAILSCALE_DISTRIBUTED_ARCHITECTURE.md` — multi-host routing/transport invariants, if the lab is distributed.
