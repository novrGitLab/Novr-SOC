# Private networks and customer connectors

Status: implemented on branch `feature/private-networks`, **not deployed**. Migration `0044_private_networks` is not applied anywhere.

## What it does

A customer administrator registers a private network, declares the address ranges (CIDRs) it owns, and installs a Linux connector inside it.
The portal shows each network's connection state, each connector's heartbeat and version, the assets inside the approved ranges, the scan
scope, and an activity timeline.

Three decisions stay separate, on purpose:

| Decision | Who | Effect |
| --- | --- | --- |
| Register a network and its ranges | customer administrator (`networks:manage`) | Nothing is reachable. Ranges are `pending`. |
| Approve a range | platform administrator or SOC manager (`networks:approve`) | The access path (route and one-direction policy) is created for that range only. |
| Authorize scanning | VLM scope (`vms:scope`) | Without an explicit scope no scan runs, whatever the network state. |

## Architecture

```
Browser -> Next.js -> FastAPI (/api/v1/private-networks) -> NetBird management API (server side only)
Linux connector --HTTPS--> FastAPI (enroll once, then heartbeat) ; connector --WireGuard (NetBird)--> scanner peer
```

* Tenancy: five tables under row level security (`private_networks`, `network_cidrs`, `network_connectors`,
  `connector_enrollment_tickets`, `network_events`). The events table is append-only. Every action is also written to `audit_events`.
* Ranges: private IPv4 only, /16 to /32, never a platform-reserved range (`NOVRSOC_PRIVATE_NETWORKS_RESERVED`, default the two WireGuard
  ranges), and **no overlap with any other organization's pending or approved range** (a cross-organization trigger; the refusal never
  names the other holder). Overlapping customer ranges are therefore refused in this phase.
* Connector identity: a `service_identities` row of kind `network_connector` with scope `network:connector`. It is revoked, expired and
  audited by the platform's existing machine-identity mechanism. NovrSOC stores only a hash of the credential.
* Enrollment ticket: 256-bit random, only its SHA-256 stored, single use (`used_at`, consumed under a row lock in the same transaction that
  creates the credential), expiring (`NOVRSOC_CONNECTOR_TICKET_TTL_MINUTES`, default 60) and revocable. A new command revokes the earlier one.
* Heartbeat: strictly increasing `sequence`; a repeated or older value is refused with 409 and audited (replay protection). A connector is
  `online` when it reported within three heartbeat intervals. The jobs worker records the moment a connector stops reporting, once.
* Unapproved routes: a connector may report ranges it can see; any not approved are listed, audited, and carry no traffic, because routes
  exist in the private network service only for approved ranges.
* Revocation: the credential stops authenticating immediately; the peer and unused setup key are removed. If the private network service is
  unreachable, the revocation still holds and the cleanup is retried by the jobs worker and by `POST .../sync`.
* The connector (`apps/api/app/modules/private_networks/connector/novrsoc-connector.py`) is standard-library Python, run by systemd. It
  performs fixed actions only (heartbeat, `netbird status --json`, `netbird up` at enrollment, `netbird down` on revocation) and never
  executes anything received from the server. The only server-driven changes are the bounded reporting interval and `revoked`. The one-time
  overlay key travels in an environment variable, never on a command line or disk. Logs are JSON lines in journald.
* The installer (`install.sh`, served for a valid ticket) states what it does at the top, is checked against a SHA-256, adds the private
  network client's signed apt repository, installs the connector, turns on IPv4 forwarding, and opens no port.

### Private network service (NetBird) objects

All objects NovrSOC creates are prefixed `nv-` and only those are changed.

| Object | Count | Purpose |
| --- | --- | --- |
| Group `nv-<org8>-<network8>` | one per network | holds that network's connector peers |
| Setup key `nv-k-<connector12>` | one per enrollment | one-off, auto-assigns the group, revoked at the first heartbeat |
| Policy `nv-p-<network12>` | one per network with an approved range | scanner group -> network group, **one direction** |
| Route `nv-r-<range16>` | one per approved range | served by the network group, distributed to the scanner group only, masquerade on |

There is no policy between customer networks and none from customer peers toward the platform. NetBird's setup key lifetime has a one-day
minimum, so the key is also single use and revoked as soon as the connector reports in.

## Configuration

Set on the API and jobs services (values never in the repository):

| Setting | Meaning |
| --- | --- |
| `NOVRSOC_PRIVATE_NETWORKS_MODE` | `disabled` (default) or `netbird`. Disabled: networks and ranges can be registered; no connector can enroll; no route exists. |
| `NETBIRD_URL` | https URL of the NetBird management API (TLS always verified; optional `NETBIRD_CA_CERT`, `NETBIRD_TLS_SERVERNAME`) |
| `NETBIRD_API_TOKEN` | service-user token limited to groups, routes, policies, setup keys and peers |
| `NETBIRD_MANAGEMENT_URL` | the address connectors dial (https) |
| `NETBIRD_SCANNER_GROUP` | name of the existing group that holds the platform scanner peer(s); it must already exist |
| `NOVRSOC_CONNECTOR_HEARTBEAT_SECONDS` | default 60 |

## Prerequisites that are NOT in this repository (decisions and work for the platform owner)

1. **A NetBird management plane.** The repository contained no NetBird reference, and the earlier read-only assessment of Server 2 found
   no NetBird client or service on it. This feature needs a reachable NetBird management API. Whether to self-host it (recommended, on a
   dedicated host, not Server 2 or Server 3) or use NetBird Cloud for a pilot is an open decision.
2. **The scanner as a NetBird peer.** The vulnerability scanner must join NetBird as a peer in the `NETBIRD_SCANNER_GROUP`. Today the
   scanner runs in a container whose egress is limited by the `NOVRSOC_GVM_EGRESS` firewall chain and `VMS_ALLOWED_NETWORKS`. Letting it
   reach customer ranges needs approved changes to that firewall chain and the scanner's declared networks. This change set makes none of
   them, and none were made on Server 1 or Server 2.
3. **A NetBird service user and token** with the restricted scope above.

## Deployment (when approved)

1. Take a pre-release backup; apply migration `0044` (additive: five tables, three permissions, one extra service-identity kind).
2. Build and deploy the API, jobs worker and web images (same release-overlay pattern as earlier releases). No scanner worker change.
3. With `NOVRSOC_PRIVATE_NETWORKS_MODE=disabled` the feature is safe to ship first: customers can register networks and ranges, platform staff can
   approve them, and the portal says plainly that connectors are not available yet.
4. Enable `netbird` only after prerequisites 1 to 3, then check `GET /api/v1/private-networks` reports `service.state = ready`.
5. Roll back: set the mode to `disabled` (routes stay until each network is disabled, which removes its access paths); the migration
   downgrade removes the tables and permissions.

## Verified, and not verified

Verified by tests (`apps/api/tests/modules/private_networks`, 20 tests): tenant isolation, role limits, range validation and
cross-organization overlap, approval separation, access path only for approved ranges, disabled networks, sync failure and retry,
registration never creating a scan scope, single-use and expiring tickets, no ticket consumption when the service is down, heartbeat
authentication and replay refusal, unapproved routes, offline and reconnect events, revocation (including when the service is down),
deletion, assets inside approved ranges, the VLM connector gate, and that the connector program runs only fixed commands.
The private network service is exercised against an in-memory stand-in that follows the NetBird REST shapes as documented; **it has not
been run against a live NetBird**. Expect to adjust field names on first contact. The Linux connector and installer have not been run
on a Linux host here (this workstation is Windows).

## Security limitations and outstanding work

* No live NetBird or Linux end-to-end test yet (above). Do this on a throw-away host and network first.
* Overlapping private ranges between customers are refused. Supporting them needs a per-organization scanner cell, which is a separate design.
* The connector credential does not rotate automatically; revoke and re-enroll to replace it.
* The connector runs as root (it talks to the NetBird daemon); it is confined by systemd sandboxing.
* Approval has no cross-organization queue yet: platform staff open the organization's network page. A "needs approval" list is a follow-up.
* SIEM and SOAR: connectors carry network reachability only. Telemetry forwarding and SOAR response actions through a connector are not
  implemented and must be separate, explicitly configured integrations. Threat Intelligence enrichment applies to assets as before.
* The platform's own firewall and scanner egress are unchanged and must be changed under a separate approval before a scan can cross a connector.
