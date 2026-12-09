# Cybernovr Contabo assets: onboarding record (2026-12-06)

**Status: not inspected.** No host was contacted in this pass. This file records why, what to run, and what to enter.

## Why nothing was inspected

The directive allows read-only inspection "through existing authorised access". The SSH configuration on this workstation
holds aliases for the three NovrSOC servers only (Server 1, 2 and 3). It holds **no alias, host entry or documented address
for a Cybernovr Contabo server.** Two key files named for Cybernovr exist in the SSH directory, but a key alone does not say
which host it is authorised for, and the host list is not recorded. Guessing hosts from `known_hosts` and trying keys against
them would be looking for access, not using access that was granted, so it was not done. SSH, sudo, firewall and routing on
every host are unchanged.

Cybernovr is an ordinary customer of NovrSOC (owner decision, 2026-11-26): its servers are customer assets, onboarded like any
client's, with no cross-organization access.

## What the owner provides

| Item | Why |
|---|---|
| The host list for the Cybernovr Contabo servers (names, and the address each is reached on) | Not recorded anywhere in the repository or the SSH configuration. |
| For each host, the access already authorised for it (an alias, or the user and key) | The inspection uses that and nothing broader. |
| A written authorization reference for NovrSOC to monitor each host | The registration form requires it (`authorization_reference`). |

## Read-only inspection

Run, per host, through its authorised access, with no sudo:

```
ssh <alias> 'sh -s' < scripts/ops/readonly-host-inventory.sh > <host>-inventory.txt
```

The script prints identity, resources, addresses and routes, listening sockets, running services, container names, software
versions, pending upgrade count (a simulation), SSH daemon settings and whether the Wazuh agent is installed and active. It
writes no file on the host, changes no service, and prints no secret. An item the login may not read prints "not permitted"
and is recorded as unknown. Keep the output with the host's record; do not commit it (it names addresses).

If SSH times out, the workstation's address has probably changed and the host's firewall allow-list does not include it. Ask
the owner to update the allow-list; do not work around it.

## Recording the assets in NovrSOC

Follow "Onboarding a client organization" in `docs/public/DEPLOYMENT.md`, in the Cybernovr organization:

1. Map the hosts' Wazuh agent groups (a group belongs to one organization), then **Assets → Sync Wazuh agents now**. A host
   that already runs the agent appears with its Wazuh status; one that does not is recorded as a manual asset until it does.
2. For each host, record: name, role, provider (Contabo), address, operating system and version (from the inventory), owner,
   criticality, and the authorization reference. Mark unknowns as unknown.
3. **Scanning stays disabled.** No scope is created and no vulnerability scan runs against a Cybernovr host until the owner
   approves a written scope for it (VMS: `NOVRSOC_VMS_SCANNING=disabled`).
4. Install the Wazuh agent only as a separate, approved change on each host. Onboarding as an asset does not require it.

## Findings to expect (from the script's output, for the owner to judge)

Password SSH login enabled, root login permitted, no unattended upgrades, many pending upgrades, services listening on all
interfaces, containers publishing ports to the internet. Each is recorded as an observation on the asset. None is fixed by
NovrSOC: remediation is the customer's change, scoped and approved separately.
