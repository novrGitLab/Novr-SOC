# Scanner egress for private networks: proposed change (NOT APPLIED, awaiting approval)

Nothing in this document has been run. It is the exact change I would make, why it is narrow, and how to undo it.

## 1. What blocks a scan today (Server 2, inspected read-only)

| Layer | State | Consequence |
|---|---|---|
| Scanner containers | `novrsoc-greenbone-*` on Docker bridge `br-f82fddb82030` (172.20.0.0/16); scans originate from `ospd-openvas` (172.20.0.7, NET_ADMIN/NET_RAW) | traffic leaves through the host |
| `DOCKER-USER` | `-i br-f82fddb82030 -j NOVRSOC_GVM_EGRESS` and `-s 172.20.0.0/16 -j NOVRSOC_GVM_EGRESS` | every scanner packet is judged by that chain |
| `NOVRSOC_GVM_EGRESS` | RETURN for established/related, `172.20.0.0/16`, one platform address; then rate-limited LOG and **DROP** | a packet to any customer LAN is dropped (correct by design) |
| NAT | `POSTROUTING -s 172.20.0.0/16 ! -o br-f82fddb82030 -j MASQUERADE` | once allowed, packets leave `wt0` with the scanner peer's NetBird address, so replies return without extra routes |
| Host routing | the NetBird client installs a route for a customer range via `wt0` only after a policy grants the scanner group access to that resource **and** a routing peer is connected | no policy or no routing peer: no route, packet goes to the default gateway (and is dropped earlier by the chain anyway) |
| **Scanner peer login** | **Server 2's NetBird peer `vmi3692795` is `login_expired` (login on 2026-12-27 16:48 UTC, expiry enabled, peer disconnected, `wt0` absent)** | **no scan can cross any tunnel until it is logged in again, regardless of firewall** |

## 2. Prerequisite that only you can do (blocker)

The Server 2 peer was registered through an interactive SSO login, and NetBird expires such logins (24 h here). A peer registered with a setup key does not expire; this one did not use it. Choose one:

1. **Re-login and stop it expiring (recommended).** On Server 2: `sudo netbird up` prints a login URL; open it in a browser signed in to the NetBird account and approve. Then either switch off *Login expiration* for the peer `vmi3692795` in the NetBird dashboard (Peers > vmi3692795), or tell me to do it through the API (`PUT /api/peers/{id}` with `login_expiration_enabled: false`; one existing peer, no new peer).
2. Re-register Server 2 with the existing setup key *NovrSOC Scanner Enrollment*. This creates a new peer identity (new address), which changes the scanner group membership; it needs your explicit approval.

NovrSOC now shows a network as **Degraded** ("the platform scanner is not connected") whenever no peer of `novrsoc-scanners` is connected, so this condition can no longer hide behind a Ready network.

## 3. The proposed firewall change

Design: do **not** edit `NOVRSOC_GVM_EGRESS` (the units `novrsoc-gvm-egress`, `-refresh` and `-watch` own it and rebuild it). Add one separate, non-persistent chain consulted *before* it, which accepts only one source network, one output interface and one destination host. Everything else still falls through to `NOVRSOC_GVM_EGRESS` and is dropped as today.

Replace `<TARGET>` with the single authorized host (a `/32`). For a first test I recommend a dedicated test machine, **not** your Windows PC (it is also the Wazuh canary agent; scanning it needs your explicit confirmation).

```
# 1. create the chain (empty = no effect)
sudo iptables -N NOVRSOC_GVM_NETWORKS

# 2. accept ONLY: from the Greenbone network, out through the NetBird interface, to the one authorized host (tcp and icmp)
sudo iptables -A NOVRSOC_GVM_NETWORKS -s 172.20.0.0/16 -o wt0 -d <TARGET>/32 -p tcp  -m comment --comment "novrsoc private-network test <ticket>" -j ACCEPT
sudo iptables -A NOVRSOC_GVM_NETWORKS -s 172.20.0.0/16 -o wt0 -d <TARGET>/32 -p icmp -m comment --comment "novrsoc private-network test <ticket>" -j ACCEPT
sudo iptables -A NOVRSOC_GVM_NETWORKS -j RETURN

# 3. consult it first (position 1 of DOCKER-USER, ahead of the two NOVRSOC_GVM_EGRESS jumps)
sudo iptables -I DOCKER-USER 1 -s 172.20.0.0/16 -j NOVRSOC_GVM_NETWORKS
```

`ACCEPT` in `DOCKER-USER` skips the rest of `FORWARD` (including Docker's `DOCKER-FORWARD` and ufw). That is acceptable only because the match is this narrow (one source network, one interface, one /32, tcp and icmp); replies are accepted by the existing established/related handling in `DOCKER-FORWARD`/`ufw-before-forward`. **Before applying I will run these read-only checks and show you the output**, because this is the one assumption I cannot verify while the peer is down:

```
sudo iptables -S DOCKER-FORWARD
sudo iptables -S ufw-before-forward
sudo iptables -C FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT   # or the equivalent in the chains above
```
If replies are not accepted there, I add one more narrow rule: `-I NOVRSOC_GVM_NETWORKS 1 -d 172.20.0.0/16 -i wt0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`.

Characteristics: the rules are **not persistent** (a reboot, or the `novrsoc-gvm-egress-refresh` rebuild of the egress chain, does not recreate them; the stricter state returns on its own); nothing else on the host changes; ranges other than the one `/32` stay blocked; UDP is not allowed (the first test uses TCP and ICMP only).

## 4. Rollback (restores today's state exactly)

```
sudo iptables -D DOCKER-USER -s 172.20.0.0/16 -j NOVRSOC_GVM_NETWORKS
sudo iptables -F NOVRSOC_GVM_NETWORKS
sudo iptables -X NOVRSOC_GVM_NETWORKS
sudo iptables -S DOCKER-USER      # must show only the two original NOVRSOC_GVM_EGRESS jumps
sudo iptables -S NOVRSOC_GVM_EGRESS   # must show the original four rules
```

## 5. Security implications

- **Scope:** one destination host, tcp and icmp, one source network, one interface. A compromised scanner container could reach that one host and nothing else new.
- **Tenant isolation:** the rule names a destination, never a customer network; another customer's range stays blocked unless it gets its own rule after its own approval. NetBird policy independently limits `novrsoc-scanners` to approved resources.
- **Bypass of Docker/ufw forwarding for those packets:** limited by the match above; this is why I prefer applying it only for the test window and removing it afterwards.
- **No standing opening:** non-persistent by design. A permanent per-range mechanism (generated from approved ranges, audited, with automatic removal when a range is withdrawn) is a later, separately reviewed change.
- **What it does not do:** it does not authorize scanning. A VLM scope per host, the organization's scan policy and your confirmation at the time are still required.

## 6. Approval requested

1. The exact `<TARGET>` (a host you control, on the LAN the network administrator has authorized).
2. The re-login of the Server 2 NetBird peer and whether I may switch off its login expiration through the API.
3. Applying sections 3's chain and rules for the test window, followed by the rollback in section 4.
