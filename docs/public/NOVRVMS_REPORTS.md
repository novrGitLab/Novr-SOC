# NovrVMS scan reports, Wazuh status reconciliation and API

## Scan processing and report data model (migration 0033_novrvms_reports)

Every assessment keeps its own facts, so a later scan never rewrites an earlier report.

* `novrvms_assessments` gains: `started_at`, `hostname`, `duration_ms`, `outcome` (`completed`, `completed_with_warnings`, `partial`, `failed`, `interrupted`), `collection` (agent step log), `coverage`, `warnings`, `errors`, `inventory_delta`, `findings_summary`, `previous_assessment`. Legacy rows are backfilled `completed_with_warnings` (legacy warning) / `failed`.
* `novrvms_assessment_packages` (inventory snapshot with change `added|changed|unchanged|removed`) and `novrvms_assessment_findings` (finding snapshot with change `new|continuing|resolved|reopened`, severity and previous severity, versions, status then, evidence). Both are tenant-isolated by row-level security.
* Outcome rules: a failed collection step ⇒ `partial` (never clean); no advisory data for the OS ecosystem ⇒ coverage `vulnerability_matching: not_assessed` and report conclusion `not_assessed`; old agents without step detail ⇒ warning; unsupported/uncertain packages ⇒ warnings; stuck `processing` > 1 h ⇒ `interrupted`. Processing is idempotent (duplicate submission of the same `assessment_id` is acknowledged, not re-recorded).
* Conclusions: `vulnerabilities_found`, `no_vulnerabilities_detected`, `not_assessed`, `incomplete`, `failed`, `interrupted`, `pending`.

## API (`/api/v1/novrvms`)

* `GET /assessments` (filters `asset_id`, `outcome`, `kind`, `state`; paging; `total`, `by_outcome`), `GET /assessments/{id}` (full report), `GET /assessments/{id}/packages?change=`, `GET /assessments/{id}/export?format=json|csv&section=findings|inventory` (audited `NOVRVMS_REPORT_EXPORTED`; CSV cells are guarded against formula injection). Permission `vms:read`.
* `POST /agent/assessments/failed` (device credential): agent reports a collection that failed entirely.
* `GET /vulnerabilities` gains `assessment_id` and `q`; the detail includes `observations` (the finding across scans).
* PDF: not generated server-side (no PDF library in the runtime); the report page is print-friendly (browser Print → Save as PDF); JSON/CSV exports are provided.

## UI

`/app/vms/endpoint` (filters: status, severity, search, asset via `?asset_id=`, scan via `?assessment_id=`; detail with "Seen in scans", history and evidence), `/app/vms/endpoint/reports` (history), `/app/vms/endpoint/reports/{id}` (report). Remediation page `/app/vms/endpoint-remediation` is unchanged; Windows remediation is disabled.

## Wazuh status reconciliation

Root cause of the canary's permanent `never_connected`: `apply_wazuh_status` was never called outside a test. `sync_wazuh` now applies the manager's own status, keepalive and version per listed agent (org-filtered), and marks an enrolled agent the manager no longer lists as `failed` (`manager_record_missing`) **only** after a successful listing. Unknown manager status ⇒ `failed/unknown_manager_status`; a manager outage never marks anything healthy or failed. Coverage shows: active, disconnected, never_connected, pending (enrolment pending), missing, unknown. The portal updates at the next Wazuh asset sync after deployment; no manual DB change or re-enrolment is needed.

## Tests

`pytest tests/modules/portal/test_novrvms_reports.py tests/modules/assets/test_novragent_components.py tests/test_migrations_novrvms.py tests/novrvms` (needs the dev Postgres container), plus `tests/windows/Test-NovrAgentWindows.ps1` (see NOVRAGENT_WINDOWS.md).
