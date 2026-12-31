# Private networks: routing architecture (migration 0045)

Status of every claim below is marked **implemented**, **tested** (automated, against an in-memory stand-in only), **deployed** (running on Server 2) or **unverified**. Nothing in this document is deployed yet: 0045 and the code that uses it are on branch `feature/private-networks` and wait for approval (see "Production plan").

## 1. Audit result (what 2cd5445 / c6b84e9 did)

| Area | Finding |
|---|---|
| Routing model | Used NetBird **legacy Routes** (`/api/routes`), which NetBird now documents as deprecated ("Use Networks for all new configurations"). Each approved range became one route served by the network's *connector group* and distributed to the scanner group, with no access-control groups, so the route bypassed access policies; a separate scanner-group to connector-group policy existed but did not govern the route. |
| "routed" | Meant "a route object exists". No routing peer was ever assigned (the route used `peer_groups` = the connector group), and nothing observed whether any peer was connected. |
| Setup key | Correct: created at ticket redemption, single use, never stored (only its id), revoked at first heartbeat, ticket single use under `FOR UPDATE`. |
| Peer mapping | Peer found by name `nv-c-<connector>` once at first heartbeat; never re-checked afterwards. |
| Connectivity | None. Heartbeats prove only that the connector process reaches NovrSOC. |
| Reconciliation | Only on decisions, enrolment and the manual refresh; no detection of objects deleted in the NetBird console. |
| Failure recording | `POST /sync` raised an error, which rolled back the activity entry it had just written (the message said it was recorded; it was not). Fixed. |
| Mocked/incomplete | No production code is mocked. The test stand-in (`fake_netbird.py`) exists only in tests. Not implemented before 0045: routing peer, resource model, health observation, LAN check, state machine, upgrade. |

## 2. Model now implemented (`overlay_model = 'networks'`, the default for new networks)

Per registered network, in NetBird:

```
group      nv-<org8>-<net8>        the connector peers of this network (setup key auto-assigns it)
network    nv-n-<net12>            exists only while at least one range is approved and the network is active
resource   nv-s-<range16>          one per APPROVED range (address = the CIDR, type subnet)
router     <connector peer>        one per enrolled connector whose peer has joined (masquerade on, metric 100)
policy     nv-p-<range16>          one per approved range: sources = scanner group, destinationResource = that resource, one direction
```

Rules that keep tenants apart: every object is named from ids that include the organization, ranges cannot overlap across organizations (database trigger), a policy targets exactly one resource and never a group of customer peers, there is no policy between customer networks, and NovrSOC only edits objects whose name starts with `nv-`.

Reconciliation (`service.sync_overlay`, run on every decision/enrolment/revocation, by `POST .../sync`, and every minute by the jobs worker through `refresh_health`) is idempotent: each create looks the object up by name first; an object that no longer exists is recreated; objects of ranges that are no longer approved are removed policy first, then resource; when nothing is approved (or the network is disabled) the network and its routers are deleted. A failed attempt stores its reason in `private_networks.last_sync_error` and an activity entry, and shows as state `error`.

### Compatibility with the first model (`overlay_model = 'routes'`)
Existing networks (including the demo network) are **left exactly as they are**: migration 0045 only adds columns, defaults existing rows to `routes`, and the old code path still runs for them. `POST /{id}/overlay/upgrade` (networks:manage) moves one network, make-before-break: the new network/resources/policies/routers are created first; only after that succeeds are the legacy routes and the legacy policy deleted. A failure leaves the old path in place. A `routes` network with a connector reports `degraded` ("no routing peer; upgrade").
Rollback of the upgrade is "disable and re-enable the network" after setting `overlay_model` back to `routes` by hand; there is no automatic downgrade.

## 3. Operational state

`registered`, `pending_enrollment`, `enrolled`, `provisioning`, `ready`, `degraded`, `offline`, `error`, `removed` (a disabled network). Derived on every read from observations (`service.operational_state`), never stored:

| State | When |
|---|---|
| registered | no connector yet |
| pending_enrollment | connector(s) exist, none enrolled |
| enrolled | enrolled but no approved range, or the peer has not joined NetBird yet |
| provisioning | resources/policies/routers still missing, or waiting for the first LAN check |
| ready | **all** of: a heartbeat in the last 3 intervals; the peer observed `connected` by the jobs worker in the last 10 min; every approved range has resource and policy and a router exists; a connector LAN check **passed** for the current verification host in the last 15 min |
| degraded | heartbeats arrive but the peer is not connected, or the LAN check failed, or the network is still on the first model |
| offline | no heartbeat |
| error | the last sync failed |

`routed` on a range now means resource and policy (or, on the first model, a legacy route) exist. It does not mean traffic flows.

**What "ready" proves, and what it does not.** The LAN check is the connector itself opening one TCP connection to one verification host that an administrator chose inside an approved range (the server and the connector both refuse any host outside the approved ranges; it sends no data). That proves the routing peer can reach the LAN. It does **not** prove the scanner can reach the LAN through the tunnel: that is the separate end-to-end test in `PRIVATE_NETWORKS_TEST_PLAN.md`, which needs scanner-side changes that are not approved.

## 4. Intended packet flow (scanner to a customer LAN target)

```
ospd-openvas container (172.20.0.7, docker bridge br-f82fddb82030)
  -> default gateway = the host (172.20.0.1)                         [needs: NOVRSOC_GVM_EGRESS to ACCEPT -o wt0 -d <approved range>]
  -> host routing table: <range> dev wt0, installed by the NetBird client on the Server 2 peer
     (only after a policy grants the scanner group access to the resource, and only while a routing peer is connected)
  -> host iptables: FORWARD (docker) -> wt0, then nat POSTROUTING masquerade of 172.20.0.0/16 (rule exists) -> source the Server 2 peer address
  -> WireGuard tunnel to the connector peer (NetBird Cloud signals; direct or relayed)
  -> connector host: IP forwarding on, masquerade on the LAN interface (NetBird sets this for a router with masquerade on)
  -> target 192.168.x.y inside the customer LAN; the reply returns the same way
```

## 5. Scanner path audit (Server 2, read-only inspection on 2026-12-28)

| Fact | Evidence |
|---|---|
| Scanners are Docker bridge containers, not host-network | `novrsoc-greenbone-ospd-openvas-1` and `openvasd` are on `novrsoc-greenbone_default` (172.20.0.0/16); ospd has `NET_ADMIN` and `NET_RAW` |
| Host forwards | `net.ipv4.ip_forward = 1` |
| The host has a NetBird interface | `wt0` the Server 2 peer address/16; only `100.75.0.0/16` is routed through it today |
| Containers are masqueraded | `POSTROUTING -s 172.20.0.0/16 ! -o br-f82fddb82030 -j MASQUERADE` |
| Scanner egress is closed by design | `NOVRSOC_GVM_EGRESS` returns only established traffic, `172.20.0.0/16` and one platform address, then DROPs; `DOCKER-USER` sends the bridge and `172.20.0.0/16` through it |

Conclusion: **a scanner container cannot reach a customer LAN today, and that is correct.** Docker bridge traffic does reach the host's routing table (so the host's `wt0` routes would be used), but the egress chain drops it. Whether the NetBird client on Server 2 accepts routes from the Networks model, and whether NetBird's own firewall chains allow forwarded container traffic into `wt0`, are **unverified** and must be established by the real test.

### Changes required (none made; they need your approval)
1. Allow, in `NOVRSOC_GVM_EGRESS`, only: `-o wt0 -d <each approved range> -j RETURN`, inserted before the LOG/DROP rules, generated from approved ranges (never a blanket `-o wt0`). It must be reapplied by the same mechanism that restores the chain at boot, and removed when a range is withdrawn.
2. Confirm the Server 2 NetBird client is not started with route-blocking flags, and that `iptables -S FORWARD` has no rule that drops `br-f82fddb82030 -> wt0`.
3. Scanning authorization (a VLM scope) is still a separate explicit decision per range.

Rollback: delete the added `-o wt0` rules (`iptables -D`) and the scanner is back to its present closed state.

## 6. Production plan (needs approval; nothing below has been run)

1. Build `api` image from `feature/private-networks`; overlay swaps `api`, `jobs`, `migrate`, `connector-worker`, `nhai-worker` (same image) and `web`.
2. Back up (`systemctl start novrsoc-backup.service`), then `up -d` runs migration **0045** (additive columns only).
3. Existing demo network stays on `routes`; nothing in NetBird changes until someone presses "Upgrade routing" or creates a new network.
4. Verify: `/readyz` at 0045, unauthenticated 401s, a signed-in read of the network list, jobs cycle `errors: 0`.
5. Then (separate approval) upgrade the demo network and run the real test.

Rollback: drop the new overlay from the chain and `up -d` again (images of 2cd5445nb stay on the host). Migration 0045 is additive; the 0044 code ignores the new columns, so no downgrade is needed.

## Discovery and asset inventory (migration 0046)

Discovery runs on the connector, inside the LAN, so it sees MAC addresses and local names and needs no scanner egress. The server hands a task out in the heartbeat response; the connector re-checks every range against its approved ranges, probes (ICMP, ARP table, reverse DNS, TCP connect and a safe banner read), and posts batches to the machine endpoint. The server re-checks every reported address against the approved ranges, classifies banners, labels the OS as a guess, and stores hosts and services (unique per network and address; closed ports are kept, hosts unseen in a completed run become not_seen, partial or failed runs never do). Adding hosts to the inventory goes through the existing asset reconcile path (source network_discovery), so repeats never duplicate. Authorization is one organization-wide scanning agreement (migration 0047, `scan_agreements`): a representative reads it, enters their full name and email and accepts once; it applies to every network of the organization and is audited and withdrawable. It is a record, not a network permission: accepting creates no route, and reachability, protected networks, scan windows, rate and target limits and tenant isolation are unchanged. It feeds the existing standing authorization (`vms_scan_policies`), so there is no second per-network or per-IP approval workflow.

After acceptance the platform job (`maintain_networks`) runs the cycle for every registered network that has an approved range and an online connector: it starts a `common` discovery about daily, adds every discovered host to the asset inventory through the reconciliation path (source `network_discovery`), and the existing enrollment loop (`queue_enrollment_scans`) enrolls the new assets and queues their vulnerability assessments through Greenbone, at most one queued or running job per asset. Individual and bulk scans use `POST /vms/assessments` (asset detail page, asset list selection, discovered-hosts table) and refuse an asset that is already queued or running. Host scan states: discovered, queued, scanning, completed, failed, cancelled. Withdrawing the agreement stops discovery, enrollment and queuing at once.

Technical controls that remain on purpose: `VMS_ALLOWED_NETWORKS` (the networks the scanner worker declares a route to: reachability, not authorization; it must list the customer ranges the scanner can reach) and the host egress chain `NOVRSOC_GVM_EGRESS` plus the proposed `NOVRSOC_GVM_NETWORKS` chain (a firewall, applied only after approval).

Tables: network_discovery_runs, network_hosts, network_services, network_host_events (append-only). All have row-level security. The migration is additive.

## Windows

The connector is Linux-only (systemd, apt/dnf, ARP table). A Windows machine running NetBird is an ordinary peer and is never shown as a connector. Use a Linux host or bridged VM on the target LAN. See PRIVATE_NETWORKS_RUNBOOK.md.

## Known platform blocker

The platform scanner's NetBird peer must be logged in and connected. Readiness reports a network as degraded while the scanner peer is disconnected.

## Range approval removed (migration 0048)
There is no per-network or per-range approval any more. A registered range is stored as approved and its access path is created at
once; the organization scanning agreement is the only authorization. The `networks:approve` permission and
`POST /private-networks/{id}/cidrs/{id}/decision` were removed. Removing a range now withdraws its policy and resource before the row is
deleted. Ranges that were still `pending` before 0048 are not changed; delete and register them again. The technical controls
(`VMS_ALLOWED_NETWORKS`, `NOVRSOC_GVM_EGRESS`, scan limits, audit, tenant isolation) are unchanged.
