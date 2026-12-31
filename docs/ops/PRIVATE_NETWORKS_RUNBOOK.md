# Private networks: runbook for the first real test (candidate LAN 10.73.14.0/24)

The LAN is a **candidate** scope. Because discovery and scanning are now automatic once the agreement is accepted and the network is registered, do not register `10.73.14.0/24` (or accept the agreement for the organization that owns it) until the network administrator has authorized the exact scope in writing and you have approved each step marked **[APPROVAL]**.

## 1. Can the Windows workstation be the connector? No.

Verified in the code: the connector agent and its installer are Linux-only (`install.sh` uses systemd, `apt`/`dnf`, `/etc/novrsoc-connector`, `ping -c`, `/proc/net/arp`, and the service unit starts only while the credential file exists). The Windows 11 PC that already runs NetBird is an **ordinary NetBird peer**, not a NovrSOC connector: it has no enrollment ticket, no health reporting, no routing-peer role, no revocation. It must not be presented as one, and a Windows connector is not implemented (a laptop on Wi-Fi is also a poor router: it sleeps, roams and the Windows routing-peer behaviour differs from Linux).

Use a Linux machine **on the same LAN** (10.73.14.0/24): a spare PC, a Raspberry Pi 4/5 (Ubuntu or Raspberry Pi OS), or a VM whose network adapter is *bridged* to the LAN (VM bridging over Wi-Fi often fails; prefer Ethernet). Requirements: Ubuntu 22.04+/Debian 12+, systemd, root, outbound TCP 443 to `novrsoc.com` and `api.netbird.io`, outbound UDP for WireGuard (direct, or relayed by NetBird), a fixed address or DHCP reservation, always on.

## 2. Instructions for the network administrator (send this)

1. Confirm in writing that NovrSOC may run **discovery** (host and TCP-service detection) and, later, **vulnerability scanning** of exactly: `10.73.14.0/24` (or the narrower range you name), for the dates you name, and which hosts are excluded (printers, medical/industrial, shared infrastructure, the gateway `10.73.14.171`, anything fragile).
2. Provide one Linux machine on the LAN as described above and root access to it.
3. Allow that machine outbound HTTPS and UDP to the internet. No inbound rule is needed.
4. Do **not** put the connector behind a captive portal or client isolation: on many Wi-Fi networks "client isolation" blocks LAN hosts from reaching each other; if it is on, the connector cannot see other hosts and discovery will find nothing.
5. Choose one test target: a host you own with one open TCP port (for example SSH 22 or a web server) that may be scanned. Give its address.

## 3. Connector installation (after the platform side is deployed and you approve the NetBird peer)

**[APPROVAL] one additional NetBird peer (the connector).**

1. NovrSOC: *Private networks > Add network* (type Laboratory), range `10.73.14.0/24`. A platform administrator approves the range.
2. *Add connector*. Copy the install command (shown once; it contains a single-use ticket; do not paste it into chat or tickets).
3. On the Linux machine, as root: paste and run it. It installs NetBird and the agent, redeems the ticket, joins as a NetBird peer, and starts `novrsoc-connector.service`.
4. NovrSOC: set the verification host (the test target and its open port).
5. Within about two minutes the page must show: connector **Online**, routing peer **Connected**, network check **Reached**, readiness **Ready** (or the reason it is not).
6. Verify on the machine: `systemctl status novrsoc-connector`, `netbird status` (Connected), `journalctl -u novrsoc-connector -n 30` (no errors; the credential is never logged).

Revoking: *Revoke* on the connector page. It leaves NetBird and deletes its credential within one heartbeat. Local removal: `systemctl disable --now novrsoc-connector; netbird down; netbird service uninstall; rm -rf /etc/novrsoc-connector`.

## 4. First discovery run (no scanner path or firewall change needed)

Discovery is performed by the connector from inside the LAN; it needs the network to be enrolled and the range approved, not Ready.

UI: network page > **Discover assets** > choose *Hosts and common services* > tick the confirmation > **Start discovery**. Progress shows live (addresses probed, hosts up, services). Result: **Discovered hosts** with address, name, MAC, a labelled OS guess, open services and findings.

API equivalent (a session cookie and CSRF token from a normal login):
```
POST /api/v1/private-networks/{network_id}/discovery   {"profile":"common","cidrs":[],"confirm":true}
GET  /api/v1/private-networks/{network_id}/discovery
GET  /api/v1/private-networks/{network_id}/hosts
GET  /api/v1/private-networks/{network_id}/hosts/{host_id}
POST /api/v1/private-networks/{network_id}/hosts/inventory   {"host_ids":["..."]}
```
What it does to the LAN: for each address in the approved range, one ICMP echo, a reverse-DNS lookup and a read of the connector's ARP table; for a live host, one TCP connection to each port of the chosen list (30 for *common*) with a short banner read (an HTTP `HEAD` on web ports; a TLS handshake without trust on TLS ports). Nothing is sent that tries to log in, exploit or change anything. At most 1,024 addresses (a /22) per run, 24 in parallel, 20 minutes maximum.

## 5. Scanning (automatic, individual and bulk)

Preconditions: the organization has accepted the scanning agreement (Private networks > a network > Scanning agreement); the network is **Ready** (the scanner can reach it); the scanner egress change in `PRIVATE_NETWORKS_EGRESS_PROPOSAL.md` is applied **[APPROVAL]**; the Server 2 NetBird peer is logged in; scanning is enabled in production.

Automatic: with the agreement accepted, NovrSOC discovers each registered network about daily, adds the discovered hosts to the asset inventory and queues their assessments. Nothing needs to be clicked; the host table shows each host's state (discovered, queued, scanning, completed, failed).

Individual: Assets > the asset > **Scan this asset**. Bulk: Assets > tick several rows > **Scan N assets**, or tick hosts in the network's discovered-hosts table > **Scan selected**. An asset that is already queued or running is refused with the reason. Findings appear in Vulnerability management and on the asset and host pages.

## 6. Rollback

| What | How |
|---|---|
| Stop an active discovery | *Cancel* on the run (the connector stops within a heartbeat) |
| Remove the scanner firewall opening | the commands in `PRIVATE_NETWORKS_EGRESS_PROPOSAL.md` section 4 |
| Remove a connector | *Revoke* in the UI (peer and key removed in NetBird); then the local removal above |
| Withdraw access to a range | *Withdraw approval* on the range (policy and resource removed) |
| Remove the network | revoke connectors, then *Delete* (removes every NovrSOC-created object) |
| Roll back the release | see the deployment section of the architecture document |
