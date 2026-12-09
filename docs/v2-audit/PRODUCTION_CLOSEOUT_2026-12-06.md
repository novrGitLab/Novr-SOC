# NovrSOC V2 production closeout: consolidated report (2026-12-06)

Everything below was done in the working tree. **No Git command was run.** Nothing was deployed, restarted, migrated in
production, scanned, contained or purged; no firewall, SSH, sudo or routing setting was changed; no real customer content was
sent to NVIDIA (no call to NVIDIA was made at all); CNII was not touched.

## 1. Rules observed

| Rule | Observed |
|---|---|
| No Git | No Git command was run. `apps/api/tests/test_platform_contracts.py` is a known modified file and was not inspected through Git. |
| No production change | No migration, deployment, image replacement, restart, firewall or routing change, live containment, scan, purge. |
| No secret printed | No key, password or token value was read into output, logs or documents. |
| Additive migrations only | **No new migration was written.** 0027 and 0028 remain unapplied and unchanged. |
| CNII | **Unchanged.** No file with `cnii` in its path was modified today (newest: 2026-11-26), and the regenerated contracts left the CNII schema as it was. |
| PDF | Not claimed. The report screens now say NovrSOC does not generate PDF files. |

## 2. Legacy Threat Intelligence: capability map

[LEGACY_TI_CAPABILITY_MAP.md](LEGACY_TI_CAPABILITY_MAP.md). V2 already had most of the capability; what was missing is
either ported (KEV-to-alert correlation, Feodo Tracker) or parked with a reason and a prerequisite (keyed and
customer-data providers, TAXII server, archive, MITRE and map pages, URL scan).

## 3. Threat Intelligence delivered

* **KEV-to-alert correlation** (`insights/kev.py`, `engine.TEXT_CVE`, `jobs.correlate_kev`): evidence only, idempotent,
  tenant-isolated, creates no alert, case or action. **Ships off** (`NOVRSOC_TI_KEV_CORRELATION_MINUTES=0`). *Your
  2026-11-26 decision said "no new CVE/KEV/EPSS features"; this directive asked for the correlation, so it is built, but it
  is disabled until you confirm.* A KEV indicator's age is measured from the organization's latest confirmation, so a
  long-listed CVE is not discounted. 7 tests.
* **Feodo Tracker** added to the Server 1 feeder: keyless, fixed address, disabled by default. 3 tests (plus 3 unittest
  wrappers).
* **Retention:** the dry run and its audit exist (migration 0028). The non-destructive **archive is not implemented**: its
  period is DEC-12, and a new migration would extend the unrehearsed 0027/0028 rollout. The design is in the capability map.
* **TAXII:** client present. **Server: documented block** (it is a new outbound data path with no approver yet).

## 4. NVIDIA NIM for NOVR INTELLIGENCE (DEC-1)

Adapter `connectors/nim.py`, registered in the provider policy, wired in the NHAAI worker (`NOVRSOC_NHAI_BACKEND=nim`).
Strict structured output (`json_schema` request, `validate.py` decides), citations, redaction and identifier masking
(egress), per-provider usage rows, retry classification, and fallback external to local only, never after `refused` or
`bad_response`. The key is read from a 0400 file named by `NOVRSOC_NHAI_NIM_API_KEY_FILE` (variable names in
`ENVIRONMENT_CONFIGURATION.md` and `nhai-worker.env.example`). **The gate is closed and DEC-2 is open, so nothing can go
to NVIDIA**: jobs run on Ollama or fail `external_disabled`. Ollama and Server 3 are untouched. Worker count unchanged (one).
Not verified: that the saved key file exists with the right mode on the host (it was not read), that the model name
`nvidia/nemotron-3.5-bolt-e4b` exists in NVIDIA's catalogue (as supplied by the developer), and whether the worker can reach
`*.nvidia.com` (needs an approved egress change).

## 5. Wazuh to alert to rule to case to SOAR

Verified by reading `automation.py` and by tests: only a **verified and enabled** catalogue rule can open a case, class B
needs its threshold, the dedup key is `incident_group|endpoint` (`|user` for one rule), cases join, escalate and reopen,
suppressions are honoured, and the standard playbook is a dry run that waits for a second person.
[RULE_APPROVAL_REGISTER.md](../public/RULE_APPROVAL_REGISTER.md) documents **all 16 rules individually** (id, source
event, logic, severity, MITRE, false positives, dedup key, case behaviour, fixture, approval). **None is approved.** One
synthetic fixture per rule runs through the real engine (17 tests, all pass): disabled stays an alert; enabled opens one case
at the catalogue severity. The shipped `proposed` file is inert; the `approved` file would activate all 16 at once and should
not be imported as it stands (the register gives the order). Rule 92213 needs its tuning rule installed on the manager
first. The catalogue file SHA-256 values are in the register; a test fails if a file changes without re-review.

## 6. Email Security

Implemented: Microsoft 365 and Google Workspace event collection (per-organization consent, per-connector `auth_state`,
`last_error`, `last_success_at`, cursor that moves only on success, retry on the next 15-minute cycle, no backoff), SPF, DKIM,
DMARC and MX checks through DoH, explainable event risk with Threat Intelligence hits, and Brevo for outbound notification
(`NOVRSOC_MAIL_PROVIDER`). **Not implemented: event-to-alert correlation** (email events are not linked to Wazuh alerts); it
needs a new link model and screen, and no SOAR containment is involved in any case. Nothing was verified against a live
tenant: needs the checklist in section 12.

## 7. Brand Protection

The production resolver exists: `NOVRSOC_BRAND_RESOLVER=rdap` (RDAP registration and crt.sh certificate transparency; DoH
for mail exchangers). The API's own example configuration said `unconfigured` and "development/test only"; **corrected** to
`rdap` with `NOVRSOC_DOH_URL` (`deploy/server2/api.env.example`). It needs outbound HTTPS to rdap.org and crt.sh and discloses
the public candidate names and the brand label to them. Not re-run live in this pass; `ENVIRONMENT_CONFIGURATION.md` carries
the earlier live check on `novrsoc.com`.

## 8. VMS

Scanning stays disabled (`NOVRSOC_VMS_SCANNING=disabled`; no authorised scope exists). VMS worker unit tests: 148 pass.
Greenbone feed update, rollback and recovery are now written in `DEPLOYMENT.md`: the feed is delivered as pinned data images
with no network, so a feed is as new as its pinned digests, and `--greenbone-check` reports each feed's age.

## 9. Cybernovr Contabo assets

**Not inspected.** The SSH configuration holds aliases only for the three NovrSOC servers; no Cybernovr host is recorded, and
trying keys against hosts guessed from `known_hosts` would be looking for access, not using it. SSH, sudo, firewall and routing
are unchanged. [CYBERNOVR_ASSET_ONBOARDING.md](CYBERNOVR_ASSET_ONBOARDING.md) states what to provide and how to inspect, and
`scripts/ops/readonly-host-inventory.sh` is a read-only, no-sudo, no-secret inventory script to run through access already
granted.

## 10. SOAR operational readiness

The documents disagreed: the policy allowed pre-authorised automatic dispatch, while your posture is independent human
approval. **Resolved** in `SOAR_POLICY.md` section 0 (and `README.md`, `ARCHITECTURE.md`): dry run is the default and only
mode in use; consequential steps wait for a second person; pre-authorization is a software capability that no organization
uses and that needs your approval first; live containment is off (bridge `allow_live: false`, `simulated` adapter); nothing
is initiated by AI, by a Threat Insights match or by a KEV match. The behaviour is already covered by the existing SOAR tests
(approval, emergency stop, protected targets, tenant isolation); no code was changed for it.

## 11. Reporting and dashboards

Reports download as JSON or CSV with a verified SHA-256 and print from the browser. No PDF is generated; the two screens that
said "save as PDF" no longer do. (`jspdf` and `html2canvas` are in the web `package.json` but nothing imports them; left as
they are.) Dashboard figures come from records, and the API tests for reports pass. Not verified visually in a browser.

## 12. Publication and security closeout

| Command | Outcome |
|---|---|
| Bandit 1.7.10, Python 3.12.10: `python -m bandit -r apps/api/app services/edge -ll -q` | exit 0, **0 findings** |
| Same with `--ignore-nosec` | 81 findings (every suppression covers a real finding), 81 `nosec` lines, **0 orphans**; no blanket B608 |
| API tests (`apps/api`, full, no `-x`, no deselection) | **482 passed, 1 skipped, 0 failed** (17 min 18 s). The skip is a POSIX file-mode check that cannot run on Windows |
| Contract tests (`packages/contracts/tests`) | 34 passed |
| Contract export check and compatibility | up to date (241 API paths, 542 schemas); no breaking change against the v1 baseline |
| Edge forwarder / response bridge / threat-intel feeder tests | 32 / 7 / 19 (unittest) pass; the feeder also 24 under pytest |
| VMS worker tests | 148 pass |
| Web `api:types:check`, `typecheck`, `lint`, `test`, `check:nav` | all pass (15 web tests; 38 live routes) |
| Web `next build` (with `NOVRSOC_API_ORIGIN` set, as its config requires) | passes (57 pages) |
| Docker builds (`api`, `web` images, local tags, not deployed) | `api` and `web` build, exit 0 (tags `closeout-verify`, local only); `vms-worker` unaffected and not rebuilt |
| `python scripts/release/publication.py` (last) | 542 files allowlisted, **0 content problems**, manifest current (`--check` also exit 0) |
| `python scripts/release/preflight.py --no-gitleaks` | **8 of 8 checks without failure** (publication, compose, templates, Dockerfiles, dependencies). **gitleaks was not run**: the command used `--no-gitleaks` |

The three publication findings from the earlier pass were fixed (a test e-mail address on a reserved domain; two public docs
that linked to unpublished documents).

## 13. Four states per module

Statuses: **C** Complete and verified; **IC** Implemented, awaiting configuration; **IO** Implemented, awaiting operational
verification; **B** Blocked by owner decision; **N** Not implemented; **P** Explicitly parked.

| Module | Source | Local verification | Credentials and configuration | Operational |
|---|---|---|---|---|
| Threat Intelligence: KEV correlation | C | C (7 tests) | IC (off; needs your confirmation) | N (never run in production) |
| Threat Intelligence: Feodo feed | C | C (3 tests) | IC (disabled; DEC-10; org token) | N |
| Threat Intelligence: TAXII client, abuse.ch | C (existing) | C | IC (disabled; DEC-10) | N |
| Threat Intelligence: keyed providers, TAXII server, archive, MITRE/map pages | P (documented) | N/A | B (DEC-10, DEC-12, consent) | N/A |
| NOVR INTELLIGENCE on NVIDIA NIM | C | C (fake transport) | IC (key file, URL, model, egress path) | B (DEC-2 gate closed; never called) |
| Wazuh to case to SOAR pipeline | C | C (16 rule fixtures + engine tests) | B (16 rules await your approval) | IO (production catalogue was empty on 2026-11-27; not re-checked) |
| Email Security | C for collection, checks, risk; N for event-to-alert correlation | C (existing tests) | IC (per-organization consent; Brevo sender) | IO |
| Brand Protection | C | C (existing tests) | IC (`rdap` in API config; egress) | IO |
| VMS / Greenbone | C | C (148 worker tests) | IC (scope, scan policy, pinned feeds) | IO (scanning disabled) |
| Cybernovr assets | N (inspection not done) | N/A | IC (hosts, access, authorization reference) | N |
| SOAR readiness | C (policy resolved) | C | IC (pre-authorization stays unused) | IO (live containment off) |
| Reporting and dashboards | C (JSON/CSV; no PDF) | C | C | IO (not viewed in a browser) |
| Publication and security | C | see section 12 | C | N/A |

## 14. Decision register

| ID | Controls | Safe default now | Config / code | Consequence of waiting |
|---|---|---|---|---|
| DEC-1 | Hosted AI provider | **Decided: NVIDIA NIM** | `NOVRSOC_NHAI_BACKEND`, `connectors/nim.py` | none; adapter ready |
| DEC-2 | Evidence categories that may leave | none | `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=false`, `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES=` (empty), `nhai/egress.py` | NIM is never used; jobs run on Ollama |
| DEC-4 | Token budgets and plan limits | `0` = unlimited | `NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY`; a global cap and atomic reservation need a later migration | no spend cap before the gate opens |
| DEC-7 | MFA enforcement and recovery policy | enforcement off | `NOVRSOC_MFA_REQUIRED_ROLES=` | MFA is optional |
| DEC-12 | Retention periods, archive, purge | dry run only, periods 0 | `NOVRSOC_RETENTION_*`, `insights/retention.py` | indicators accumulate; no archive or purge |
| DEC-14 | Off-site backup and vault key custody | undefined | vault key file, backup timer | do not enforce MFA for administrators |
| (DEC-10) | Feed licences and provider terms | every feed disabled | `ti-config.json` | no external feeds |
| (unnumbered) | SOAR pre-authorization | unused | `soar_policies.auto_actions` | every consequential step needs a second person |
| (unnumbered) | KEV correlation on | off | `NOVRSOC_TI_KEV_CORRELATION_MINUTES=0` | no KEV evidence on alerts |

## 15. New unapplied migrations

None added. Still unapplied in production and unchanged: `0027_ai_usage_mfa`, `0028_retention_dry_runs`. A future `0029`
(archive columns) and a budget-reservation table are designed, not written.

## 16. Credentials and consents needed

| Item | Where | Mode |
|---|---|---|
| NVIDIA API key (already saved by the owner; location not checked) | `NOVRSOC_NHAI_NIM_API_KEY_FILE`, for example `/run/novrsoc-nhaai/nim.key` | 0400, uid 10001 |
| NIM URL and model | `NP_LLM_BASE_URL` or `NIM_BASE_URL`; `NP_BULK_MODEL` | environment |
| Per-organization feeder token for each TI source | `/etc/novrsoc-ti/<organization>.token` | 0400 |
| abuse.ch Auth-Key (ThreatFox, URLhaus; not Feodo) | `/etc/novrsoc-ti/abusech.key` | 0400 |
| Microsoft 365 app and per-tenant admin consent | `NOVRSOC_M365_CLIENT_ID`, `NOVRSOC_M365_CLIENT_SECRET_FILE` | 0400 |
| Google Workspace service account and domain-wide delegation | `NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE` | 0400 |
| Brevo API key and verified sender | `NOVRSOC_BREVO_API_KEY_FILE`, `NOVRSOC_MAIL_FROM` | 0400 |
| Written authorization and scope for any scan or monitored host | organization records | n/a |

## 17. Production prerequisites and rollback

Prerequisites: apply 0027 and 0028 on a copy first and rehearse them (DEPLOYMENT.md); an approved egress rule for the NHAAI
worker only, before any NIM use; DEC-2 and DEC-4 recorded before the gate opens; rule approvals recorded in the register.
Rollback of everything in this pass: nothing here changes production, so rolling back is not deploying it. If deployed:
`NOVRSOC_NHAI_BACKEND=ollama`, `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=false`, `NOVRSOC_TI_KEV_CORRELATION_MINUTES=0`, remove
the `feodo` source; KEV indicators (source `cisa_kev`) can stay or be expired (nothing deletes them).

## 18. Owner next actions (one list)

1. Decide DEC-2 (evidence categories; start with `alert` and `finding`, redacted) and DEC-4 (budgets); until then NIM stays unused.
2. Review `RULE_APPROVAL_REGISTER.md`; approve rules in small groups; install the 92213 tuning rule on the manager first.
3. Confirm whether KEV correlation may be switched on (it reverses your 2026-11-26 note, so it ships off).
4. Confirm the NVIDIA key file's location and mode, and the model name; approve an egress rule for the NHAAI worker.
5. Give the Cybernovr host list, the access already authorised for each and the authorization reference, then run the inventory script.
6. Decide DEC-12 (retention period) so the archive can be built; decide DEC-7 and DEC-14.
7. Decide DEC-10 (feed licences) before enabling any feed; decide whether a TAXII server is wanted and under what sharing policy.
8. Collect per-organization consent and credentials for Microsoft 365, Google and Brevo; decide whether email-to-alert correlation is wanted.
9. Rehearse migrations 0027 and 0028 on a copy of production, then deploy.
10. Confirm that pre-authorized SOAR dispatch stays unused.
