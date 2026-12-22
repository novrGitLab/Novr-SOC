# NovrVMS Agent, vulnerability findings and remediation

NovrVMS is NovrSOC's own endpoint vulnerability assessment engine. It is **not** a fork of, or a client for, any Greenbone agent, and nothing
here depends on Greenbone. Wazuh, NovrVMS and Greenbone run independently; one being offline never stops the others.

Status: implemented in source; **not yet applied to a database, not run on a real endpoint and not tested**. See "Verification status".

## What the agent does (and does not)

| Does | Does not |
|---|---|
| Collects the installed package inventory (dpkg, rpm, apk on Linux; installed programs and hotfix KBs on Windows) | Match CVEs itself. NovrSOC matches the inventory against the organization's intelligence, so there is one source of truth |
| Reports OS, architecture, agent version, health, local capabilities | Name its own asset or tenant. The device credential decides both |
| Submits full or incremental inventories, queues them offline and retries with back-off | Open a remote shell. The only remote operation is `package_upgrade` of one validated package |
| Polls for `assess` and `remediate` commands | Run a remediation unless the **local** config says `"remediation_enabled": true` (default false) |
| Stops (does not retry-storm) when its credential or component is revoked | Support remediation on Windows (findings show a manual path) |

Identity: the endpoint is identified by the NovrAgent **device credential** issued once at enrollment (stored server-side only as a SHA-256).
The server binds it to one canonical asset (hardware UUID, serial, MACs; never IP or hostname alone). A cloned image or conflicting durable
identifiers become an identity conflict for a person to resolve, not a silent merge (see `NOVRAGENT_ARCHITECTURE.md`).

## Install

1. In NovrSOC, create an enrollment link (Onboarding). Tickets are short-lived, organization-bound and use-limited.
2. On the endpoint, as root (Linux) or in an elevated PowerShell (Windows), run the generated installer. It installs the Wazuh agent,
   registers the device with NovrSOC (sending hardware evidence), writes the device credential to a root-only file, then downloads the
   NovrAgent supervisor and the NovrVMS Agent from `/api/v1/install/novrvms/`, **verifies each file against `/api/v1/install/novrvms/manifest`
   (SHA-256)** and installs them. A failure installing NovrVMS never undoes Wazuh.
   - Linux: `sudo sh novragent.sh`. Needs `python3` 3.8+, systemd. Installs `/opt/novrvms`, `/etc/novrvms/agent.json`, unit `novrvms-agent.service`,
     and `novragent-supervisor.timer` (one report a minute).
   - Windows: `.\novragent.ps1`. Needs `python.exe` 3.8+ on PATH. Installs `C:\Program Files\NovrVMS` and a SYSTEM scheduled task (start at boot,
     restart on failure). The Windows installer does not install a supervisor: the NovrVMS agent reports its own health.
3. The asset appears in NovrSOC; its page shows component health, the last assessment (received vs processed) and finding counts.

Check an endpoint: `python3 /opt/novrvms/novrvms_agent.py diagnostics` (never prints the credential).
Remove: `sh uninstall-linux.sh [--purge]` / `uninstall-windows.ps1 [--purge]`. Revoke the endpoint in NovrSOC so the server also refuses it.

## From inventory to finding

1. `POST /api/v1/novrvms/agent/assessments` (device credential, rate limited, 8 MiB cap, idempotent per `assessment_id`; the same id with different
   content is a 409). The ack's `state` is `queued`, `processed` or `failed`: **accepted is not processed**. Up to 1,500 packages are processed
   inline; larger inventories stay `queued` for the jobs worker. A failed processing keeps the payload and can be retried from the UI.
2. The inventory updates `asset_packages` (full = authoritative, incremental = changes plus removals). An assessment older than one already
   processed is stored but does not roll the inventory back.
3. The asset's whole present inventory is matched against `vuln_advisories` using ecosystem-specific version comparison (dpkg, rpm, generic;
   never string comparison). Confidence is recorded:
   - **high**: distribution advisory for this distribution and package (backports already accounted for);
   - **medium**: advisory without a distribution constraint;
   - **low**: an upstream (NVD-style) range applied to a dpkg/rpm package. Recorded as an unconfirmed `open` finding, never raises priority; an analyst must confirm it.
   - Uncomparable versions are counted as *uncertain* and unsupported ecosystems as *unsupported*; neither becomes a finding.
4. Findings are one per (asset, CVE, package): deduplicated, detection sources merged, history kept in `asset_vulnerability_events`.
   Severity comes from CVSS (NVD data in `ti_cve_records` when present). **Priority is separate**: CVSS, CISA KEV, EPSS, asset criticality and
   internet exposure where known; signals that are not available are listed in the event as missing, not invented.
5. A finding that no longer matches is closed **only on evidence**: `remediated` when the package is gone or its version changed to an unaffected one;
   `false_positive` (with an automatic justification) when only the intelligence changed. A remediated finding that matches again becomes `reopened`.

### Vulnerability intelligence

`POST /api/v1/novrvms/advisories` (own format) and `POST /api/v1/novrvms/advisories/osv` (OSV records for Debian, Ubuntu, Rocky Linux, AlmaLinux;
other ecosystems are skipped and counted). Importing re-matches inventories already held. Nothing is fetched automatically yet: **no feed
is scheduled**, so without an import there are no distribution matches. Existing NVD data only supplies CVSS/EPSS/KEV for severity and priority.

## Remediation lifecycle

`propose` (preview of exactly what will run) -> `awaiting_approval` -> `approve` (needs `response:approve`, optional schedule up to 30 days) ->
agent collects the command (delivered once) -> `running` -> result -> `verification_pending` and an automatic `assess` command ->
`verified` (finding `remediated`) or `verification_failed` (finding `failed`).
Failure, timeout and never-collected commands are visible; a retry is a new proposal that needs approval again (attempt limit 2).
Remediation is offered only for dpkg and rpm findings with a published fixed version, a confirmed finding, a healthy agent, and **local remediation
enabled**; otherwise the UI shows the manual path and the reason. Finding statuses: open, confirmed, prioritised, remediation_recommended,
awaiting_approval, approved, scheduled, in_progress, failed, verification_pending, remediated, accepted_risk, false_positive, reopened.

## Wazuh and SOAR

The existing Wazuh to alert to case to playbook to approval path is unchanged and independent. The only link is a read-only investigation context:
`GET /api/v1/novrvms/cases/{case_id}/vulnerabilities` lists unresolved package findings on the assets of a case's alerts. A finding never creates a case,
an alert never creates a finding, and neither status overwrites the other.

## Verification status (be explicit)

**Verified (automated, DB-backed):** migrations 0031/0032 upgrade from 0030, RLS and policies on every new table, tenant isolation, downgrade and
re-upgrade; version comparison (dpkg/rpm/generic), matching and priority logic, OSV parsing; the full API lifecycle (enrol, inventory, assessment,
finding, risk acceptance, false positive, remediation proposal, approval, command delivery, result, reassessment, verification, reopen), revocation,
idempotency, case context read-only, command expiry sweep. Self-approval of a remediation proposal is refused (409 `self_approval`).

**Verified (runtime, disposable Debian/Rocky/Alpine containers against a real API process):** Linux install/uninstall scripts, credential and state
permissions, dpkg/rpm/apk inventory, full and incremental assessment, offline spool and flush, revocation (daemon stops, no retry storm), remediation
with a real local apt repository (success, failed execution, never-collected), local package validation (no shell, no downgrades), generated installer
syntax, manifest SHA-256 verification and tamper rejection. The systemd unit uses `Restart=on-failure` so a revoked agent does not restart-loop; agent
files are served LF-normalised.

**Verified on a Windows 11 host (not installed):** inventory (registry programs and hotfixes), submission, matching with manual remediation path;
PowerShell parser checks of the installer scripts.

**Not verified:** real systemd registration (stubbed in the container), elevated Windows install, the Windows scheduled task (it is a scheduled task,
not a Windows service), Windows credential ACLs, Windows remediation (unsupported by design), supervisor heartbeat over real TLS, live Greenbone scans,
browser/E2E UI tests.

**Production advisory feed:** OSV import exists as an operator-triggered import. Scheduling it in production still needs a scheduled fetcher,
a decision on per-organisation versus shared advisory storage, ETag/rate-limit handling, and failure monitoring. It is not scheduled today.
