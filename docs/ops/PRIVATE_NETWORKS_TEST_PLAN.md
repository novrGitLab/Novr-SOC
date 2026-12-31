# Private networks: real end-to-end test plan

Automated tests use an in-memory stand-in for NetBird. They prove NovrSOC's logic, not connectivity. This plan is the only thing that proves a packet crosses a connector. **Do not run it without the approvals in section 0.**

## 0. Preconditions and approvals
- [ ] Release with migration 0045 deployed to Server 2 (separate approval).
- [ ] A separate Linux host **inside a private LAN you own** (Ubuntu 22.04+/Debian 12+, systemd, root), outbound HTTPS to `api.netbird.io:443`, plus UDP for WireGuard (direct or relayed). Not a customer network.
- [ ] One **authorized target** in that LAN: a host you own with a TCP port that is open (for example SSH on 22) and a second address that should be closed. Written authorization for scanning exactly that host (a VLM scope for the range) is a separate decision.
- [ ] Approval to create one additional NetBird peer (the connector).
- [ ] Approval for the scanner-egress change in `PRIVATE_NETWORKS_ARCHITECTURE.md` section 5, limited to the one test range.

## 1. Connector installation (no scanner change needed)
1. In NovrSOC create a network of type Laboratory, range = the LAN's subnet. Approve the range as a platform administrator.
2. Upgrade the network to the current routing model if it was created before 0045 ("Upgrade routing").
3. Add a connector; copy the install command (shown once; do not paste it into chat or tickets).
4. On the LAN host, as root, run it. Expect: `netbird` installed, `novrsoc-connector.service` active, enrolled.
5. Set the verification host (the open target and port).
6. Expect, within about two minutes: connector **Online**, routing peer **Connected**, network check **Reached**, network state **Ready**; activity shows enrolled, online, routing peer connected, connectivity check passed.

Record: screenshot of the network page and the activity timeline. Pass = `Ready` with all four of those observations. If it stays `Setting up` or `Degraded` the reason text says which observation is missing.

## 2. Tunnel and routing evidence (read-only, from Server 2)
Run on Server 2 as the deploy user. None of these change anything.
```
netbird status -d                                   # the connector peer is listed and Connected
ip route get <authorized-target>                    # must say: dev wt0
sudo iptables -S NOVRSOC_GVM_EGRESS                 # unchanged: scanners still blocked
ping -c 3 <authorized-target>                       # from the HOST: proves the NetBird path, not the scanner
nc -vz -w 5 <authorized-target> <open-port>         # TCP through the tunnel from the host
nc -vz -w 5 <closed-address> <port>                 # must fail
```
Pass = route via `wt0`, ping and the open port succeed, the closed address fails. A failure here is a NetBird or LAN problem (policy, masquerade, firewall on the LAN host), independent of NovrSOC.

## 3. Scanner path (needs the scanner-egress approval; not before)
1. Apply only: `iptables -I NOVRSOC_GVM_EGRESS <position before LOG> -o wt0 -d <test range> -j RETURN` (via the approved mechanism). Record the exact rule.
2. From inside the scanner network namespace, **not a scan**: `docker exec novrsoc-greenbone-ospd-openvas-1 sh -c 'nc -vz -w 5 <authorized-target> <open-port>'` (use whatever the image has; `bash -c 'echo > /dev/tcp/<ip>/<port>'` is a fallback). Pass = connects.
3. Negative control: the same from the scanner to an address outside the test range must still fail (the egress chain still drops it).
4. Only then, with the VLM scope for exactly the authorized target, run **one** scan of that single host and confirm the result lists it. Scope, window and approval are recorded in NovrSOC as for any scan.
5. Remove the added rule when the test ends (or leave it only if you approve) and confirm the chain is back to its original four rules.

## 4. Failure drills (each proves a state change in the UI)
| Drill | Expect |
|---|---|
| `systemctl stop novrsoc-connector` on the LAN host | within ~3 minutes: **Offline** |
| `netbird down` on the LAN host, connector running | **Degraded** ("peer is not connected") |
| change the verification host to a closed address | **Degraded** (network check failed) |
| delete the resource in the NetBird console | next minute: recreated; activity shows no error |
| revoke the connector in NovrSOC | the peer disappears in NetBird; network returns to waiting for a connector |
| disable the network | NetBird network, resources and policies are removed |

## 5. What counts as success
Only this: section 1 passes, section 2 passes, and (if approved) section 3 step 2 connects while step 3 fails. Anything less is reported as exactly that, with the failing observation.
