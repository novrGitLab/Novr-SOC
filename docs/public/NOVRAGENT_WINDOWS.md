# NovrAgent on Windows: architecture, supervisor, install/upgrade/repair/uninstall

Applies to NovrVMS agent 1.1.0 and the NovrAgent supervisor 1.0.0. Windows remediation is **not** supported: findings carry a manual remediation path.

## Components (independent)

| Component | What it is | Owns | Health source |
|---|---|---|---|
| Wazuh agent | Vendor service `WazuhSvc` | Detection / alerts | Service state + registry version; manager-side status via NovrSOC sync |
| NovrVMS agent | `novrvms_agent.py run` (scheduled task `NovrVMS Agent`) | Package/program inventory, assessments | Process + `status.json` liveness (`alive_at`) |
| NovrAgent supervisor | `novragent-supervisor.ps1` (scheduled task `NovrAgent Supervisor`) | Observing/recovering the two above, heartbeat | Its own `supervisor.json` (`last_cycle`) |
| Greenbone / SOAR | Server side only | Network scans / cases | not on the endpoint |

No component reads another's state to decide its own. A processed NovrVMS assessment never creates a Wazuh alert, a SOAR case or a Greenbone scan; a Wazuh failure never changes a NovrVMS report (covered by tests).

## Decision: scheduled task, not a Windows service

The supervisor and agent run as **SYSTEM scheduled tasks** (boot trigger + repeating trigger, `MultipleInstances=IgnoreNew`, restart on failure, no time limit). Reasons: a real service needs a service host. Plain PowerShell and the Python standard library cannot be one, so it would mean shipping an unsigned compiled binary or a dependency (pywin32/NSSM). Either widens the supply-chain surface and fails the "manifest SHA-256 over plain files" model. Limitation: the tasks are not listed in `services.msc` (use Task Scheduler or `install-windows.ps1 -CheckOnly`). Revisit if a signed service host becomes available.

## Task definition (repair of the former behaviour)

The earlier task used Windows defaults: `DisallowStartIfOnBatteries` and `StopIfGoingOnBatteries` were on, so on a laptop on battery the task stayed `Queued`. Now: `AllowStartIfOnBatteries`, `DontStopIfGoingOnBatteries`, `StartWhenAvailable`, `RestartCount 999 / 1 min`, `ExecutionTimeLimit 0`, `IgnoreNew`; principal `SYSTEM`, highest. NovrVMS: boot + 10 min repeat (a second copy exits at once because of the agent's file lock). Supervisor: boot + 5 min repeat (a second copy exits at once because of mutex `Global\NovrAgentSupervisor`).

## Supervisor lifecycle

Each cycle (every 60 s while running): probe Wazuh, probe NovrVMS (independently), recover, then POST `NovragentHeartbeat` to `/api/v1/novragent/heartbeat` with the device credential as `Authorization: Bearer` (never in the body or logs; HTTPS required, `-AllowHttp` is for isolated labs only).

* Recovery is bounded: at most 3 start attempts per component per 15 minutes with exponential back-off (30 s, 60 s…); then the component is reported `failed/recovery_exhausted` and left alone.
* A NovrVMS process alive but with no liveness for 15 minutes is restarted (bounded); duplicate agent processes are pruned.
* A revoked NovrVMS agent is never restarted. A 401 on the heartbeat pauses reporting 15 minutes.
* Network loss: reporting fails as `offline`, back-off up to 300 s, supervision continues; the first success resets the counter.
* Logs: `C:\ProgramData\NovrAgent\logs\supervisor.log` (rotated at 2 MB). State: `C:\ProgramData\NovrAgent\state\supervisor.json`.
* Read-only diagnostics: `novragent-supervisor.ps1 -Print` (starts/stops nothing), `-Once -NoRecover`.

## Install / upgrade / repair / uninstall

* **Install**: the NovrAgent installer (generated per organization) detects an existing Wazuh agent: same version kept, older upgraded, newer **never downgraded** (installer stops, nothing changed). The Wazuh MSI Authenticode check and the manifest SHA-256 check of every downloaded NovrVMS/supervisor file are retained. Defender and SmartScreen are untouched.
* **Upgrade / repair**: run `install-windows.ps1` again (or `-Update` to fetch the current files, verified against the manifest). It stops the old copies, replaces files, re-registers both tasks with `-Force` (no duplicates), forces `remediation_enabled=false`, re-applies ACLs and prints per-component `[ OK ]/[FAIL]` lines. `-CheckOnly` changes nothing.
* **Uninstall**: `uninstall-windows.ps1` (supervisor first, then agent). Leaves the Wazuh agent and the device credential. `-Purge` also removes NovrVMS configuration and supervisor state/logs. Findings already in NovrSOC are kept; revoke the endpoint in NovrSOC to stop it being accepted.
* Python: a machine-wide Python 3.8+ is discovered (PATH and `HKLM\SOFTWARE\Python`), skipping the Microsoft Store stub and per-user installs.

## Credential and permission model

`C:\ProgramData\NovrAgent` (device credential), `C:\ProgramData\NovrVMS` (config, state, spool, logs): SYSTEM + Administrators only, inheritance removed. `C:\Program Files\NovrVMS` and `C:\Program Files\NovrAgent` (code SYSTEM executes): SYSTEM/Administrators full, Users read+execute only. The installer verifies after applying (`Test-NoUserWrite`) and fails otherwise.

## Tests

Real-host tests: `apps/api/tests/windows/Test-NovrAgentWindows.ps1` (elevated PowerShell 5.1). Uses temp directories and task suffix `-NVTEST`; never touches the real tasks, `C:\ProgramData\*`, Wazuh or enrollment (it asserts the real task's state/LastRunTime are unchanged). 40 checks: heartbeat contract/auth header, independence, offline back-off and recovery, 401, non-TLS refusal, single supervisor, bounded recovery, agent single-instance and kill-restart, task settings (battery, triggers, principal), idempotent install, repair, ACLs, uninstall/purge.
**Not exercised**: a real reboot, a physical battery transition, a real network cable loss, Wazuh service stop/start on the canary.

## Canary validation (manual, on the enrolled PC; endpoint identity is not changed)

1. Back up nothing needed; do not re-enrol. Run elevated: `install-windows.ps1 -CheckOnly` (baseline).
2. Run the new `install-windows.ps1` (repairs the existing `NovrVMS Agent` task in place, adds the supervisor).
3. Unplug power: confirm the task still runs (`Get-ScheduledTask 'NovrVMS Agent'` state `Running`, `status.json` `alive_at` advancing).
4. Reboot: both tasks start; within ~5 min the portal shows both components.
5. `Stop-Service WazuhSvc`: supervisor restarts it within a cycle; stop the agent process: restarted within bounds.
6. Portal: Wazuh status leaves `never_connected` after the next asset sync (see below).

## Deployment prerequisites and rollback

* The server must be upgraded **first**: agent 1.1.0 sends new fields (`started_at`, `hostname`, `collection`) and the contracts forbid unknown fields; older servers reject it. Server steps: rebuild api/jobs/web images, back up, run migration `0033_novrvms_reports`, recreate api, jobs and web.
* Rollback: restore images; migration `0033` downgrade drops report history tables/columns (assessment findings themselves stay). Endpoint rollback: re-run the previous installer; the supervisor can be removed with `uninstall-windows.ps1`.
