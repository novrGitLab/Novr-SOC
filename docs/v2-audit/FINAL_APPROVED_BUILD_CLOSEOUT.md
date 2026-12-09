# NovrSOC V2: final approved product build, closeout

Date: 2026-12-08. Scope: the owner's "Final approved product build phase" directive (workstreams A to D). Everything
below is in the working tree only: **nothing was committed, pushed, deployed or migrated**, no server was contacted, no
`.env` or secret file was read, and no external network call was made (tests use fixtures and fake transports).

Status words used here:

- **Implemented and tested**: code exists and automated tests that exercise it were run in this pass, with the result
  stated.
- **Implemented, not tested**: code exists; no automated test covers it.
- **Partial**: part of the request is done; the rest is listed.
- **Deferred**: the owner deferred it, or it is out of this directive's scope.
- **Blocked**: it waits for a credential or an approval.
- **Not deployed**: applies to everything in this document.

## 1. Locked decisions, as implemented

| Decision | How the code respects it |
|---|---|
| Independent multi-tenant MSSP; Cybernovr an ordinary, paused customer | No Cybernovr-specific code or data was added. |
| Legacy TI migration on hold; CTI built on V2 | All CTI work is on the V2 tables, API and pages. Nothing was imported from the legacy system. |
| All 16 Wazuh rules approved | Register records approval; catalogue files are unchanged; a staged catalogue was added (section 4). Wazuh was not modified. |
| KEV is evidence only | Unchanged behaviour; two new regression tests (section 2). |
| Email Security alert/case linkage | Implemented (section 3). |
| VMS accepted, not expanded | No VMS file was changed. |
| No artificial AI token caps | The daily per-organization budget was removed from code, settings, API, UI and docs; usage is still metered (section 5). |
| MFA enforcement deferred | `NOVRSOC_MFA_REQUIRED_ROLES` defaults to empty; not changed. |
| NIM prepared, external inference disabled | Gate closed, allow-list empty, no key in the repository, Ollama kept (section 5). |
| Live SOAR containment disabled | The email flow uses the standard playbook as a dry run; no live path was added. |

## 2. Workstream A: CTI experience

| Item | Status |
|---|---|
| Source catalogue (`ti_sources`): provider, kind, runner, enabled (off by default), credential reference only (path, variable name or vault id; secret-looking config refused), polling, licence, cursor, last attempt/success, consecutive failures, sanitized error, counts, computed state, run history | Implemented and tested |
| Catalogue gating: disabled source refused at the API (`409 source_disabled`, audited); edge feeder skips it and reports failures (best effort); jobs-worker KEV/EPSS sync respects it; operator retry | Implemented and tested (API and feeder unit tests) |
| Advisories: reference, publisher, dates, severity, confidence, CVEs (joined to CVE intelligence), products, notes, references, TLP, status, provenance, revision history; links to indicators and actors | Implemented and tested |
| Provider-managed vs tenant intelligence: platform records shared read-only, shared advisories TLP clear/green only (DB check), tenants cannot edit shared records | Implemented and tested |
| Threat actor detail: indicators, advisories, history (history only for the owner) | Implemented and tested |
| STIX derivation of advisories (`report`) and actors (`intrusion-set`, `threat-actor`): preview by default, idempotent, never overwrites an analyst profile | Implemented and tested |
| Actor/advisory change history (`ti_revisions`, append-only with SHA-256) | Implemented and tested |
| Web: Threat advisories and Intelligence sources pages; actor drawer with indicators, advisories, history and STIX import preview | Implemented; typecheck, lint, nav check and production build pass; **no browser test** of the new pages |
| KEV regression tests (no alert/case/SOAR/response writes; no bypass of case qualification) | Implemented and tested |
| NVD and MISP runners | Deferred (MISP by directive). They can be catalogued so the gap is visible. |
| TAXII server, dark web, unapproved enrichment | Deferred by directive |
| Enabling any real feed (abuse.ch, TAXII collections) | Blocked: licence acceptance and credentials (DEC-10) |

## 3. Workstream B: Email Security linkage

| Item | Status |
|---|---|
| `high`/`critical` + `new` events promoted to one canonical alert each (metadata only), then through the standard SOAR qualification (class A, group `email-threat`, one case per recipient in 24 h, escalation, reopen within 3 days), standard playbook as dry run | Implemented and tested |
| Alert and case written back to the event (`alert_id`, `case_id`, status `investigating`); shown on the Email page | Implemented and tested (API); page change not browser-tested |
| Medium, low, informational retained, never promoted; processed and manually cased events not promoted | Implemented and tested |
| Duplicate delivery and re-run idempotency (including `google_workspace`) | Implemented and tested |
| Tenant isolation | Implemented and tested |
| Failure recorded (attempts, error class) and retried, bounded at 5 | Implemented and tested |

Note: alerts are created for every organization; a case opens only where the organization has managed cases on. On the
first cycles after migration, existing `new` high/critical events are promoted (at most 200 per organization per cycle).
See DEPLOYMENT.md section 5b.

## 4. Workstream C: 16 rules

| Item | Status |
|---|---|
| Register updated: all 16 rows approved 2026-12-08 (owner directive); approval is not activation | Done |
| Rule IDs checked offline between the register and the catalogue files | Done: **no discrepancy** found |
| Rule IDs checked against the live Wazuh ruleset | **Not done** (no server access in this phase). Blocked on owner access. |
| Staged catalogue `deploy/catalogue/approved-rule-catalogue-stage1.json`: identical to the approved file except 92213 `enabled: false` (pending tuning); SHA-256 `753cdce5676e17a805aa859dff66aeb9debc61782d16fc735f9f9d7b6925b44e` | Implemented and tested (hash and content tests) |
| Loading procedure (verify, import stage 1, import full after 92213 tuning; rollback to the proposed file) | Documented in RULE_APPROVAL_REGISTER.md |
| Fixtures: every rule recorded as approved; resolved case reopened by a recurrence within the window | Implemented and tested |
| Catalogue import into any environment | Not done (deployment action) |
| Wazuh rules or decoders | Not modified (by directive) |

Limitation: the CLI catalogue import writes no audit record of who imported which file. The register carries the
verification reference per row instead.

## 5. Workstream D: NVIDIA NIM and AI usage

| Item | Status |
|---|---|
| NIM adapter, closed gate (`NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=false`), empty allow-list (`NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES`), no key in the repository, Ollama fallback | Implemented and tested (`test_nim.py`, including closed-gate and empty-allow-list tests) |
| No AI token caps: removed `NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY`, the budget check in the worker and the budget exception; usage stays metered per organization and provider; status page and docs updated | Implemented and tested (`test_usage_is_metered_per_organization_and_never_capped`, `test_no_token_cap_exists_anywhere`) |
| Activation steps | Documented: NOVR_INTELLIGENCE.md, "Provider onboarding" |
| Live NIM calls | Blocked: DEC-2 (what evidence may leave) and owner authorization |

## 6. Database changes

One new migration, **not applied anywhere** (run only against disposable local test databases):
`packages/db/migrations/versions/0029_cti_sources_email.py` (`0028_retention_dry_runs` → `0029_cti_sources_email`).
Additive: four new tables with row-level security (`ti_sources`, `ti_advisories`, `ti_advisory_links`, `ti_revisions`),
new defaulted columns on `ti_feed_runs` and `email_events`, and `google_workspace` added to the alert source check.
Prerequisites, rehearsal, backlog decision and rollback: DEPLOYMENT.md section 5b. The downgrade refuses while any
`google_workspace` alert exists. Tested: `test_0029_is_additive_keeps_existing_rows_and_its_downgrade_refuses_to_drop_google_alerts`.

## 7. Tests executed in this pass (actual results)

| Check | Result |
|---|---|
| Full API suite, first run | 15 failed, 494 passed, 1 skipped. Cause: the contract `StoredAlert.source` allowed only `wazuh`/`local_fixture`, while the database already allowed `microsoft_graph` (since 0025). The new email tests stored such alerts and later alert listings failed validation. The 15 tests passed in isolation. Fixed by widening the contract (section 8). |
| Full API suite, second run | 1 failed, 508 passed, 1 skipped. `test_soc_api.py::test_alert_list_detail_filters_and_isolation` took the first critical alert of the shared test organization and expected a Wazuh agent group; after the email tests that alert can be an email alert. The test now picks the fixture alert explicitly and accepts email sources in the list. |
| Full API suite, third (final) run, local disposable Postgres | **509 passed, 1 skipped, 0 failed** (10 min 5 s) |
| Edge TI feeder (`unittest`) | 21 tests OK |
| Contracts export and compatibility | 25 files, 254 paths, 562 schemas; compatibility OK, no breaking change |
| Web types (`api:types:check`) | Both generated files match |
| Web typecheck, lint | Pass (exit 0) |
| Web unit tests | 15 pass, 0 fail |
| Navigation check | 40 live routes resolve |
| `next build` (local, `NOVRSOC_API_ORIGIN=http://127.0.0.1:8000`) | Succeeded; advisories and sources pages built |
| Bandit, CI gate (`-r apps/api/app services/edge -ll`) | Exit 0, no findings |
| Bandit, wider (including migrations, low severity) | 0029: one B608 on the f-string, which interpolates only the module constant `TLP` (same pattern as earlier migrations, outside the CI scope). The feeder's B110 (silent `except: pass`) was fixed by logging the exception type. |
| Gitleaks 8.30.1 (`dir` mode, repository config, redacted; no Git used) on `apps/api/app`, `apps/api/tests`, `apps/web/src`, `packages/contracts`, `packages/db`, `services/edge`, `deploy`, `docs/public` | Source clean after one change: two synthetic test values (a 32-character hex `auth_ref` in `test_cti_platform.py`, an `AKIA…` masking fixture in `test_provider_policy.py`) were rewritten so no secret-shaped literal remains; tests re-run and pass. Remaining hits: `deploy/dev/.env` (local development file, not read, not published) and a stale `__pycache__` file (not published). |
| Publication manifest (`scripts/release/publication.py`, then `--check`) | Regenerated: 551 files, 0 content problems, manifest current. New public files included; `.env` and this report excluded. |
| Browser or end-to-end tests of new pages | Not run |

## 8. Security and tenant findings

- **Fixed in this pass:** contract/database mismatch on `StoredAlert.source` (pre-existing since 0025, made visible by
  email alerts). Without the fix, an organization's alert list fails with a server error once it holds an email alert.
- Every new table has row-level security on the active organization; shared reads only for the platform organization;
  shared advisories limited to TLP clear/green by a database check.
- Credential values never reach the API: `auth_ref` is validated as a reference; configuration keys that look like
  secrets are refused; errors are sanitized before storage and display.
- The feeder identity can only read its own organization's catalogue and report runs; source management is
  operators-only.
- `ti_revisions` is append-only for the application role.
- Email alerts carry metadata only (no message body).
- Not verified: the 16 rule IDs against the live Wazuh ruleset.

## 9. Environment variables

- **New:** none.
- **Removed:** `NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY` (ignored if still set; settings ignore unknown keys).
- **Relevant, unchanged:** `NOVRSOC_TI_CVE_SYNC_HOURS` (24), `NOVRSOC_TI_KEV_CORRELATION_MINUTES` (0 = off),
  `NOVRSOC_NHAI_BACKEND`, `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED` (false), `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` (empty),
  `NOVRSOC_NHAI_NIM_API_KEY_FILE`, `NOVRSOC_NHAI_NIM_ALLOWED_HOSTS`, `NOVRSOC_NHAI_NIM_TIMEOUT_SECONDS`, `NP_LLM_BASE_URL`,
  `NIM_BASE_URL`, `NP_BULK_MODEL`, `NOVRSOC_MFA_REQUIRED_ROLES` (empty).

## 10. Disabled by default

Every catalogued source registered by an operator; abuse.ch and TAXII feeds in the Server 1 example; KEV correlation;
external AI inference (NIM); MFA enforcement; live SOAR containment; managed cases (per organization); retention
deletion (dry run only); rule 92213 in the stage 1 catalogue.

## 11. Owner actions

1. Review and commit the working tree (no Git command was run in this pass).
2. Rehearse migrations `0027` to `0029` on a restored copy (DEPLOYMENT.md 5a, 5b); decide about the email backlog first.
3. Verify the 16 rule IDs against the live Wazuh ruleset, then import the stage 1 catalogue; import the full one after
   92213 tuning.
4. For each real feed: accept the licence, place the credential file on Server 1, catalogue and enable it (DEC-10).
5. Decide DEC-2 before any external inference; then follow the NIM onboarding steps.
6. Browser-check the Advisories, Sources, Actors and Email pages on the test environment.

## 12. Files changed in this pass

API: `app/insights/cti.py` (new), `app/protection/email_cases.py` (new), `app/modules/insights/__init__.py`,
`app/soar/automation.py`, `app/jobs.py`, `app/nhai/worker.py`, `app/nhai/usage.py`, `app/core/config.py`,
`app/modules/nhai/__init__.py`.
Contracts: `v1/insights.py`, `v1/mssp.py`, `v1/nhai.py`, `v1/soc.py`; regenerated OpenAPI/JSON contracts.
Database: `0029_cti_sources_email.py` (new).
Edge: `services/edge/threat_intel/novrsoc_ti/feeder.py`, `tests/test_taxii.py`.
Tests: `tests/modules/insights/test_cti_platform.py` (new), `tests/modules/protection/test_email_cases.py` (new),
`tests/modules/insights/test_kev_correlation.py`, `tests/modules/soar/test_rule_catalogue_fixtures.py`,
`tests/test_migrations_v2.py`, `tests/test_v2_closeout.py`, `tests/modules/soc/test_soc_api.py`,
`tests/test_provider_policy.py` (one literal split, behaviour unchanged).
Web: `insights/advisories/page.tsx` (new), `insights/sources/page.tsx` (new), `insights/actors/page.tsx`,
`insights/layout.tsx`, `email/EmailLive.tsx`, `nhai/status/page.tsx`, `foundation/api/modules.ts`,
`foundation/navigation.ts`, regenerated `schema.gen.ts` and `contracts.gen.ts`.
Catalogue: `deploy/catalogue/approved-rule-catalogue-stage1.json` (new).
Deploy examples: `deploy/server2/api.env.example`, `deploy/server2/nhai-worker.env.example`.
Docs: `docs/public/CTI_PLATFORM.md` (new), `RULE_APPROVAL_REGISTER.md`, `ARCHITECTURE.md`, `DEPLOYMENT.md`,
`NOVR_INTELLIGENCE.md`, `ENVIRONMENT_CONFIGURATION.md`, this report; release manifest regenerated.
