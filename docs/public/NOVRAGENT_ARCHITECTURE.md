# NovrAgent: unified endpoint management, Wazuh and Greenbone

One NovrSOC asset inventory. Two independent security engines. One NovrAgent customer experience.

Status labels used below: **Implemented and tested** · **Implemented, integration test pending** · **Not implemented** · **Blocked** · **Requires production validation**.

## 1. Evidence base

Research date: 2026-12-20. Sources are the vendors' own pages. Where a page could not be read in full, the gap is stated.

### Greenbone agent (read in full)

| Item | Finding | Source |
| --- | --- | --- |
| Maturity | "Agent-based scanning is currently available as a technology preview feature only." The marketing page calls it an early-access capability "not intended for production use". | GOS 25.0.10 manual, section 10 (footer: last updated 2026-12-16); greenbone.net agent-based-scanning |
| Product | OPENVAS SCAN (the Enterprise appliance, GOS). It needs the Enterprise feed and a feed import owner. The feature is enabled in the GOS administration menu. | same |
| Flow | Agent (service on the endpoint) collects an SBOM and sends it to the Agent Controller. The controller forwards it to Skiron, which returns a report. The controller keeps only the most recent report. An **agent task** retrieves that report and exposes it as a normal scan report. | manual section 10 |
| Registration | The installer script is copied from Configuration > Agent Installers. The agent appears on the Agents page with Authorized = no. An administrator authorises it (single or bulk). | manual |
| Network | Agents connect **to the controller on port 8443** (outbound). Master–sensor links use SSH 22/TCP. Proxy flags exist (`--proxy-primary`, `--proxy`). Self-signed certificates only for testing. | manual; marketing page |
| Platforms | Linux AMD64/ARM64 (Debian 11+, Ubuntu 22.04+, RHEL 8+, SLES 15+); Windows AMD64 (Windows 10+, Server 2016+). No macOS agent. | manual |
| Health | Heartbeat to the controller, per-agent interval, "Misses Until Inactive". The list refreshes every five minutes. | manual |
| Lifecycle | Automatic update per agent or in bulk. Removal by package manager or MSI. Revoke or delete on the controller. | manual |
| Management API | **None documented.** The manual describes agent management only through the web interface. No GMP or REST call for authorise, list, revoke or update is documented. | manual ("not stated") |
| Scale and licence | 5,000 agents per appliance or sensor. Each agent counts as one asset in the quota (marketing page only). | marketing page |
| Limits | An authenticated scan still finds more than the agent. Network-only tests and devices that cannot run an agent are not covered. | marketing page |

### Wazuh (read through a summarising fetcher; page bodies were truncated)

Treat the following as reported, to be re-checked against the live pages before it is quoted: capabilities (log collection, FIM, malware/rootkit detection, SCA, active response, vulnerability detection, command monitoring, container security, system inventory, Linux audit); Syscollector default interval every hour (network interfaces, OS, packages, processes, ports); vulnerability detection matches the agent's inventory against Wazuh CTI on the manager; agent status values `never_connected`, `pending`, `active`, `disconnected` (default disconnection time 15 minutes); the manager API exposes `id, name, ip, registerIP, status, lastKeepAlive, version, group, os`; remote upgrade by WPK. **Not established:** Syscollector IP/MAC/serial field names, Wazuh agent ID reuse after removal, SCA OS list. The existing connector in this repository already reads the Wazuh fields it uses.

## 2. Capability matrix

| Capability | Wazuh | Greenbone network | Greenbone authenticated | Greenbone endpoint agent | NovrSOC responsibility |
| --- | --- | --- | --- | --- | --- |
| Log and event collection | Yes | No | No | No | Alerts, cases, SOAR |
| File integrity, rootkit, active response | Yes | No | No | No | Approval-gated response |
| Configuration assessment (SCA) | Yes | No | Partly (compliance policies) | No | Show per source |
| Software and system inventory | Yes (Syscollector) | No | Yes, remote | SBOM | Asset record, no second inventory |
| Package CVE matching | Yes (Wazuh CTI) | No | Yes | Yes (Skiron) | Correlate, keep both evidences |
| Open ports and exposed services | Inventory only | Yes | Yes | No | Network coverage dimension |
| Remote and network-level tests | No | Yes | Yes | No | Network coverage dimension |
| Devices that cannot run an agent | No | Yes | If credentials | No | Existing scan workflow |
| Needs a route from the scanner | No (agent calls out) | Yes | Yes | No (agent calls out) | Scope and route checks |
| Needs credentials on the platform | No | No | Yes | No | Vault, existing |

Overlap: package CVEs from Wazuh, authenticated scans and the Greenbone agent. Complementary: network and remote tests exist only in the network and authenticated scans. Neither engine provides: tenant isolation, asset identity, approval, remediation tracking. Those stay in NovrSOC.

## 3. Locked architecture

NovrSOC keeps `novrsoc.assets.id` as the only asset identity. NovrAgent is an installer, supervisor and configuration coordinator. It does not replace or embed either vendor agent.

```
NovrSOC (assets, identifiers, coverage, findings)
        |   enrollment ticket, heartbeat (outbound HTTPS only)
 NovrAgent supervisor ── installs, configures, watches
   ├── Wazuh agent ──────────► Wazuh manager ──► NovrSOC connector (existing)
   └── Greenbone agent ──────► Greenbone Agent Controller :8443 ──► agent task report ──► GMP ──► NovrSOC (VMS worker)
```

Each vendor agent is installed, enrolled, upgraded, repaired and removed on its own. A failure of one never stops the other.

## 4. Device identity (Implemented and tested, pure logic)

`app/assets/identity.py` fixes the rules; the database reconciler (`app/assets/reconcile.py`) is to be brought in line with it.

1. **Durable**: NovrAgent device UUID, SMBIOS/hardware UUID, cloud instance ID, serial. Placeholder UUIDs and serials (all-zero, all-F, the widely shipped AMI default, "To Be Filled By O.E.M.") are discarded.
2. **Component**: Wazuh agent ID, Greenbone agent ID. They bind to an asset only through a durable identifier or a registration the server issued and validated.
3. **Network**: MAC and IP, time-aware and site-scoped. Never an identity on their own.
4. **Support**: hostname, FQDN, domain, URL.

Decisions: `match` (durable agreement), `create`, `conflict` (strong evidence disagrees: needs a person), `unresolved` (weak evidence only). IP or hostname alone is always `unresolved`. A reinstalled Wazuh or Greenbone agent keeps its asset through the durable identifier. A copied VM image that keeps its SMBIOS UUID is a `conflict`, not a merge. A concurrent presentation of the same durable identifier by two registrations is a `conflict`.

## 5. Coverage (Implemented and tested, pure logic)

`app/assets/coverage.py` computes three independent dimensions. A dimension is `current` only on positive, recent evidence.

* **Wazuh**: manager status and keep-alive age.
* **Greenbone agent**: installed, registered, authorised on the controller, heartbeat active, and a recent successful report. Enrollment without a report is `assessment_pending`. A report older than two days is `stale`. The vendor maturity label travels with the state.
* **Network**: per-target outcomes. Only targets that answered count. A scan that covered other targets, or a host that returned nothing because it never answered, is not coverage.

Overall coverage is `full` only when every required dimension is current. A healthy Wazuh agent with a disconnected Greenbone agent is `attention`. A current network scan never counts as an endpoint agent.

## 6. Greenbone endpoint integration

### What the vendor documents (GOS 25.0.10 manual, GMP 22.8 reference, python-gvm release notes; read 2026-12-20)

* **Product.** The Agent Controller is part of the **OPENVAS SCAN** Enterprise appliance ("the appliance itself acts as the agent controller"; a sensor can act as an agent sensor). Agent scanning must be enabled in the GOS administration menu and needs a feed import owner and the Enterprise feed. The installer is distributed through the Enterprise feed. The manual calls the feature a **technology preview**.
* **Community Edition.** The Community container documentation has no agent page, no controller or Skiron image exists in the Greenbone container registry listing read, and no public Greenbone repository for an agent controller was found. The agent commands in the GMP reference are documented only for OPENVAS SCAN models. **The community stack deployed from `deploy/server2/greenbone/compose.yaml` does not provide, and cannot be made to provide, a supported Agent Controller.**
* **Smallest supported virtual appliance** (manual, section 4.1): OPENVAS SCAN 25V, 2 virtual CPUs, 8 GB RAM, 500 GB disk (the sensor model: 2 vCPU, 8 GB, 150 GB). Hypervisors for 25V: Hyper-V 2016 gen 2, ESXi 7.0+, Huawei FusionCompute 8.0, Proxmox VE 8.0+. Each appliance activates with a unique subscription key. A trial or evaluation licence was **not found** (the vendor site could not be read): licensing needs a conversation with Greenbone and approval of costs; none was incurred.
* **Agents.** Linux AMD64/ARM64 (Debian 11+, Ubuntu 22.04+, RHEL 8+, SLES 15+) and Windows AMD64 (10+, Server 2016+). No macOS. Agents connect outbound to the controller on **8443/TCP**. A new agent shows as "Authorized = no" until an administrator authorises it. Removal: `apt purge` / `zypper remove` / `dnf remove openvas-scan-agent`, or the MSI.
* **GMP agent operations documented (GMP 22.8 / Greenbone OS 25.0):** `get_agents`, `get_agent_groups`, `create_agent_group`, `modify_agent_group`, `delete_agent_group`, `delete_agent`, `modify_agent`, `get_agent_installer_instruction`, `get_agent_support_bundle`, `sync_agents`, `modify_agent_control_scan_config`; scanner type 7 = Agent Controller; an agent task is a task with an `<agent_group id=...>` child. python-gvm exposes them in its "GMP Next" API, which "may not be available in all builds of the gvmd back-end".
* **Not established** (page truncated or not documented): the request shape of `modify_agent` (authorising) and `sync_agents`; how an agent task's report names the agent that produced each result; the enumeration of `connection_status` (only `inactive` is shown).
* **Web-interface only:** enabling agent scanning, the feed import owner, installer download in the GUI. Authorising an agent is documented in the web interface; GMP `modify_agent` exists but its authorisation parameter was not verified.

### What is built, and how it is labelled

| Piece | Status |
| --- | --- |
| Controller registry per organization (`greenbone_controllers`, RLS, endpoint, certificate pin, credential **reference**) and its API | Implemented and tested (database-backed) |
| Agent component records, lifecycle history, per-asset coverage, time-aware addresses, identity conflicts (migration `0031`) | Implemented and tested (database-backed) |
| Linking a controller agent to an asset only on hostname plus an active address with a single candidate; otherwise an identity conflict | Implemented and tested (database-backed) |
| Worker read side: `get_agents`, `get_agent_groups`, `create_agent_group`, `delete_agent`, `get_agent_installer_instruction` request builders, agent parsing, `agent_sync.py` | Implemented; **mock tests only** (GMP-shaped fixtures) |
| Worker to API snapshot endpoint (`/api/v1/novragent/worker/greenbone/snapshot`) | Implemented and tested at the database layer; HTTP path not exercised with a real worker |
| Linux NovrAgent supervisor (`services/novragent/supervisor.sh`): reports Wazuh and Greenbone agent state and addresses independently | Implemented; stubbed-command tests only |
| Asset detail panel: three coverage dimensions, components, addresses | Implemented; type-checked, not browser-tested |
| Installing, enrolling and authorising the Greenbone agent from NovrAgent | **Blocked** (below) |
| Ingesting agent assessment reports as findings | **Not implemented**: needs a real agent-task report to confirm how a result names its agent |
| Windows and macOS supervisor, installer changes to pass device evidence | **Not implemented** |

### The dependency that blocks the rest

A reachable **OPENVAS SCAN appliance with agent scanning enabled** (host, GOS version, a GMP account for the worker, the controller's certificate) and its **subscription**. With it, in order: register it (`POST /api/v1/novragent/controllers`), set `GVM_AGENT_CONTROLLER_ID` and the GMP connection on the worker, run `agent_sync.py`, install the vendor agent on a test endpoint with the vendor's checksum-verified installer, authorise it on the appliance, create an agent group and an agent task, and ingest the first report. Each of these steps is unverified until then.

## 7. Open items

* The appliance above (not purchased, not provisioned).
* Wazuh statements marked "reported" in section 1 need a re-check against the live pages.
* `reconcile.py` still lets an IP-only or hostname-only observation of a non-NovrAgent source join an existing asset. NovrAgent registration does not use that path. Tightening it changes existing, tested behaviour and needs a decision.
* The installer scripts do not yet send device evidence or install the supervisor.

## 8. Revision: NovrVMS is the endpoint assessment engine (supersedes the Greenbone-agent dependency)

The architecture was revised: endpoint vulnerability assessment is done by **NovrVMS**, NovrSOC's own agent (`NOVRVMS_AGENT.md`). Greenbone stays
the **network** scanner (Community Edition, existing GMP integration). The Greenbone Agent Controller registry and worker read side described above
remain in the code as an optional, inert integration: nothing requires them, and NovrVMS does not depend on them. Coverage is reported
independently for Wazuh, NovrVMS (component `novrvms`) and Greenbone. The installer scripts now send device evidence, write the device credential,
install the supervisor and the NovrVMS agent on Linux (device evidence, credential and NovrVMS on Windows; no Windows supervisor yet).
`supervisor.sh` moved to `apps/api/app/modules/install/novrvms/novragent-supervisor.sh` so the API can serve it with an integrity manifest.

