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

## 6. Greenbone endpoint integration: what exists and what blocks it

**Established from the repository.** The Greenbone stack deployed by `deploy/server2/greenbone/compose.yaml` is the community container set: `gvmd`, `ospd-openvas`, `openvas-scanner`, `notus-scanner`, `pg-gvm`, Redis, an MQTT broker and the feed data images. It states that no web interface (GSA) is deployed and that no port is published. There is no Agent Controller and no Skiron service in it, and the VMS worker's GMP client has no agent calls.

**What the vendor documents.** Agent-based scanning belongs to the OPENVAS SCAN Enterprise appliance (GOS 25.0.10). It needs the Enterprise feed, a controller reachable on 8443 and an administrator to authorise each agent in the web interface.

**Consequence.** The deployed community stack cannot receive Greenbone agents. Live Greenbone endpoint assessment needs a controller that the platform does not yet have configured. This is a blocker for live end-to-end verification, not a reason to stop the rest of the work.

**What can be built without inventing anything.**
* Controller registry per organization (endpoint, certificate pin, GMP credentials by reference). Tenants and environments stay separate.
* NovrAgent installs the Greenbone agent with the vendor's own script from the customer's controller and reads the local service state.
* Report ingestion uses the documented **agent task**, which exposes the latest report as a normal scan report. Reports are retrieved with GMP, as for network scans, and attached to the asset through the Greenbone agent ID.
* Authorisation on the controller has no documented API. NovrSOC shows `awaiting_authorization` and the administrator authorises in the Greenbone web interface until Greenbone documents an interface.

Status: coverage logic **Implemented and tested**. Controller registry, agent-task report ingestion, installer: **Not implemented**. Live behaviour: **Blocked** until a controller is available.

## 7. Open items

* Which Greenbone deployment hosts the Agent Controller (host, product and GOS version)? It is not in this repository.
* Migrations, API, supervisor, installer and UI: not started in this branch. See the final report.
* Re-check the Wazuh statements marked "reported" against the live pages.
