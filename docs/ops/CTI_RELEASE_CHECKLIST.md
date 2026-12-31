# CTI platform release checklist (migrations 0048 to 0053)

Branch `feature/cti-platform`. Production today runs `ae1839b` (`feature/private-networks`, migrations to 0047).
The release diff against production is 133 files: 84 web, 28 API, 9 contracts, 6 database, release scripts and two documents.
There is no change to the VMS worker, the compose files, the Dockerfiles, the dependency locks, NetBird or any firewall setting.

## Migration review

The chain is linear: 0047 -> 0048 -> 0049 -> 0050 -> 0051 -> 0052 -> 0053. There is a single head and no branch.

| Revision | What it does | Lock and data impact | Rollback |
| --- | --- | --- | --- |
| 0048 remove range approval | Deletes the `networks:approve` permission and its role grants | Two small DELETEs on reference tables. Existing ranges are untouched; a range still `pending` stays pending. | Downgrade re-inserts the permission for `super_admin` and `soc_manager`. |
| 0049 CTI foundation | Creates the global CTI tables and seeds the sources, all `enabled=false`, rights `denied` unless reviewed | New tables only. No lock on an existing table. | Drops the tables. |
| 0050 exposure | Tenant tables with RLS (findings, watches, advisories, notifications) | New tables only. | Drops the tables. |
| 0051 investigation | Entities, edges, indicators, phishing submissions | New tables only. | Drops the tables. |
| 0052 reporting | Reports, exports, schedules. Sets `export_allowed=false` on every source | The UPDATE touches only the new `cti_sources` rows. | Downgrade sets export back on for permitted sources. |
| 0053 ownership verification | `vms_ownership` (RLS) and a nullable `vms_scopes.ownership_id` | ADD COLUMN with no default is a metadata change; the lock is brief. | Drops the column and the table. |

Compatibility notes:
- Every new column is nullable or defaulted, and every other change adds tables. The previous API image still starts against the new schema.
- If the code is rolled back but the schema is not, the old `networks:approve` endpoint has no permission to check, so it fails closed. Ranges registered by the old code as `pending` would then need to be re-registered. Rolling the schema back to 0047 restores the permission.
- Rolling back past 0053 or 0052 drops customer-created rows (ownership claims, reports). Take a backup before the upgrade and treat a schema downgrade as a data-losing step that needs approval.
- Migrations run as the owner role. The application role receives only the grants written in each revision.

## Release checks run (all on the branch, before the pull request)

Passed: the API suites for CTI, VMS, platform contracts, migrations and architecture, web `tsc`, lint, nav check and build,
the contract compatibility check, and the release preflight (8 of 8, after the reviewed exceptions in the last release commit).
Left to CI on the pull request: the full API suite, `export.py --check`, `api:types:check`, bandit, pip-audit, the image builds and the browser test.

## Feature state at release

| Area | State |
| --- | --- |
| All external CTI sources | Disabled. CVE Program and NVD are permitted but disabled; ATT&CK, Infoblox, Invictus IR and Carpathian are denied. |
| CTI exports | Off for every source. |
| Infoblox, Invictus IR and Carpathian adapters | Not configured (`endpoint_not_configured`). |
| Threat matching | Matches imported indicators against stored data only. It is not a live telemetry integration; the event connector does not exist yet. |
| Scheduled reports | Code present; production schedules stay off until a scheduled run is verified. |
| Ownership verification | Enabled for organisation-owned domains and single public IPs. Third-party and unverified targets keep the explicit authorization reference. |

## Before the merge (needs the production hosts)

1. A fresh production database backup, with its checksum recorded.
2. A restore of that backup into an isolated database, and a row-count comparison.
3. A rehearsal of 0048 to 0053 against the restored copy, with timings.
4. A check of the production environment file for the names the release reads. It is read by name only; no value is printed.
5. A confirmed rollback path: the previous images (`ae1839b`) are present on the host and a restore command is written down.
6. A green CI run on the pull request.

## After the deploy

Smoke checks: login and organisation access, tenant isolation, the 11 CTI pages, CVE and vulnerability intelligence, ownership verification (create a claim and read the instructions only; no verification against a third party), report creation and its permissions, the SIEM and VLM pages, API, worker and database health, and the public customer site.
No scans of external targets.
