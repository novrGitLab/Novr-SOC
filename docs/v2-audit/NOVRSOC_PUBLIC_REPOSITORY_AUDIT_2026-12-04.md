# NovrSOC V2: Current Repository Audit and Outstanding Task Register

**Date:** 4 December 2026
**Audit target:** `C:\Users\USER\Novr-SOC-Public` (branch `feature/historical-alert-backfill`, HEAD `f0b7a48`)
**Reference only:** `C:\Users\USER\NovrSOC` (previous repository; branch `main`, HEAD `6fdc0cd`)
**Method:** read-only inspection of source, migrations, tests, CI, deployment files and documentation. No tests, builds, linters, migrations, deployments or service changes were run. No secret values were opened or printed.
**Status:** Audit only. No implementation has been started. This report is the single file written.

---

## 1. Executive Summary

NovrSOC V2 is substantially built. The database is consistent (26 migrations, one Alembic head), tenant isolation is tested at database level, the NHAAI pipeline is evidence-grounded and human-gated, and CI runs seven gate groups. The gaps are in control, operation and completion, not in the core design.

The repository is **not production-ready**. The headline findings:

1. **The work is not in version control.** The working tree holds 115 modified tracked files and 27 untracked files. Among the untracked files are migrations `0025_mssp_operations.py` and `0026_client_admin_role.py`, and the MSSP, vault, integrations, notification, email-provider and live-protection modules. CI only tests committed code, so most of the new platform is not gated.
2. **No multi-factor authentication exists anywhere in the code.** Login has per-account lockout but no per-address rate limit.
3. **AI runs only on a self-hosted Ollama model.** The hosted-provider adapter present in the previous repository (NVIDIA API Catalog) was not carried over. The provider migration therefore needs a new adapter, and the local-model footprint is wide (Section 7).
4. **Threat intelligence is built but not operated.** KEV, EPSS, STIX import and the TAXII client are implemented. ThreatFox and URLhaus exist only in the Server 1 edge feeder and ship disabled. There is no TAXII server, no indicator retention or purge job, and no KEV-to-alert correlation.
5. **Several documented product behaviours are missing.** Email events do not create alerts or cases automatically. Reports produce JSON and CSV only, with no PDF. There is no global search.
6. **Operational controls are unverified or absent.** There is no off-site backup, no RPO or RTO, no external alert routing, no Python dependency vulnerability scan in CI, and no log shipping. The CODEOWNERS file still contains placeholder team handles.
7. **Documentation contradicts the code and the owner's notes in several places.** These include the NHAAI worker's host, the default model, the DMARC endpoint path, and the README's statement that every response action needs a second person's approval, which the SOAR policy's pre-authorised automatic runs contradict.
8. **A git ignore rule hides the audit deliverable.** `.gitignore` ignores `/docs/*` except `docs/public/`, so this report and `docs/v2-audit/` will not be tracked unless the rule changes or the file is force-added.

**Task count:** 87 tasks. P0: 6. P1: 40. P2: 28. P3: 13. The full register is in Section 11.

**Immediate actions:** commit or reconcile the working tree (R-01), add MFA and login rate limiting (SEC-01, SEC-02), and take the provider decision gate (AI-01) before any provider code is written.

---

## 2. Scope, Method and Limits

| Item | Detail |
|---|---|
| Git state | 115 modified tracked files, 27 untracked (see Section 9). No staged changes. |
| Commits | Feature branch is ahead of `main` (`main` at `4431e0d`). |
| Inspected | Application code (`apps/api`, `apps/web`, `services/edge`, `services/vms-worker`), contracts, migrations, tests, CI workflow, deployment and documentation. |
| Not run | Tests, builds, lint, migrations, deployment, service inspection. PostgreSQL-backed tests and Playwright or e2e smoke were not executed, so every runtime claim below is marked as code-level only. |
| Not read | `.env` files (gitignored), secret files, and any production host. |
| Owner notes | The owner's project notes record a 26 November 2026 deployment, a 27 November NHAAI end-to-end check, and pending owner actions. These are **not verifiable from the repository**. They are used only to flag where the repository and the recorded decisions disagree. |
| Legacy source | The reuse map `docs/NOVRSOC_LEGACY_REUSE_MAP.md` cites `C:\Users\USER\New folder` as its legacy source. That folder is different from `C:\Users\USER\NovrSOC`. Its "identical" claims were not checked. |

---

## 3. Current Repository Architecture

### 3.1 Components

| Component | Location | Runs on (per repo docs) | Status |
|---|---|---|---|
| API (FastAPI, SQLAlchemy, Pydantic v2) | `apps/api/app` (25 module packages) | Server 2, Compose | Implemented |
| Jobs worker (60-second loop) | `apps/api/app/jobs.py` | Server 2 | Implemented, operationally unverified |
| Connector worker (15-minute loop; protection daily) | `apps/api/app/connectors/worker.py` | Server 2, profile `connectors` | Implemented, needs credentials |
| NHAAI worker | `apps/api/app/nhai/worker.py` | Server 2, profile `nhaai` (compose). Server 1 unit also exists and is disabled per owner notes. | Implemented; **placement contradicted by docs** (AUD-DOC-1) |
| VMS worker and Greenbone | `services/vms-worker`, compose profiles `vms`, `greenbone` | Server 2 | Implemented; scanning disabled by default |
| Edge services: alert forwarder, response bridge, TAXII/abuse.ch feeder | `services/edge/*` (Python standard library) | Server 1 | Implemented; feeder disabled until configured |
| Inference host (Ollama behind mTLS nginx) | `deploy/server3/*` | Server 3 | Implemented for current design |
| Web (Next.js, 61 page routes) | `apps/web` | Server 2, behind nginx | Implemented |
| PostgreSQL 16 with RLS | `packages/db/migrations` | Server 2, internal network only | Implemented |
| Backup and restore drill | `apps/api/app/backup.py`, compose profiles `ops` | Server 2, systemd timer 02:30 Africa/Lagos | Implemented; **no off-site copy** |
| Contracts | `packages/contracts` (Pydantic, OpenAPI, JSON Schema, TypeScript) | Build time | Implemented; compatibility gate in CI |

### 3.2 Architectural strengths confirmed in code

- **Tenant isolation at the database.** Every organisation-owned table with `org_id` must have row-level security keyed on `novrsoc.app_org()`. `apps/api/tests/test_platform_contracts.py` asserts this for all such tables. `apps/api/tests/test_database_isolation.py` asserts that the runtime role is neither superuser nor `BYPASSRLS` and owns no tables.
- **Single Alembic head.** Migrations `0001` to `0026` form one chain ending at `0026_client_admin_role`.
- **Contract-first API.** Pydantic models generate OpenAPI and JSON Schema. CI checks generation is current and runs a v1 compatibility check.
- **Background work is claimed safely.** Job tables use `SKIP LOCKED` with leases (`novrsoc.nhai_claim_job` and related functions, migration 0008).
- **Response is human-gated in the contracts.** A consequential recommendation requires `requires_human_approval`. `executes_automatically` is a `Literal[False]` (`packages/contracts/python/novrsoc_contracts/v1/nhai.py`, around lines 180 to 185).

### 3.3 Known inconsistencies in architecture documentation

- `docs/public/ARCHITECTURE.md` places the NHAAI worker on Server 1. The compose file, the DEPLOYMENT guide and the owner notes place it on Server 2.
- `ARCHITECTURE.md` describes the NHAAI worker as "local model runtime".

---

## 4. Comparison with the Previous Repository

Classification key: **Carried over**, **Reimplemented**, **Improved**, **Partially carried over**, **Missing from current**, **Replaced**, **Not applicable**, **Unable to verify**.

| Capability | Previous repository (`C:\Users\USER\NovrSOC`) | Current repository | Classification |
|---|---|---|---|
| Hosted AI provider (NVIDIA API Catalog, OpenAI-compatible, schema-enforced output, evidence-reference check) | `backend/src/services/nvidia.ts`, `ai.ts` | Not present | **Missing from current** |
| Local model (Ollama) | `services/ollama.ts` | `connectors/inference.py` `OllamaBackend`, behind mTLS on Server 3 | **Carried over**, to be replaced by the migration |
| AI evidence grounding and citation checks | `ai.ts` (checks references against records sent) | `nhai/validate.py` (strict JSON, schema, citation grounding, salvage, counted drops), `nhai/evidence.py` (org-scoped, redacted, bounded) | **Improved** |
| NHAAI / NovrChat | `novr-ai.ts`, `routes/ai.ts` | `modules/nhai`, `modules/chat` with citations and job linkage | **Reimplemented**, Improved |
| CISA KEV and EPSS | `services/cisa.ts`, `services/cveIntel.ts` | `insights/feeds.py`, scheduled in jobs | **Reimplemented** |
| NVD CVE lookup | `services/nvd.ts` | Not present (field-path mentions only) | **Missing from current** |
| ThreatFox | `services/threatfox.ts` | `services/edge/threat_intel/novrsoc_ti/abusech.py`, Server 1 only, disabled by config | **Reimplemented**, Partially carried over (not operated) |
| URLhaus | `services/urlhaus.ts` | As above | **Reimplemented**, Partially carried over (not operated) |
| MISP | `services/misp.ts` | Not present | **Missing from current** |
| GreyNoise, AbuseIPDB, LeakIX, FOFA, MaxMind, RIPEstat, Serper, urlscan.io, VirusTotal | Various `services/*.ts` | Not present | **Missing from current** |
| Feodo Tracker, CIRCL | `feodo.ts`, `circl.ts` | Not present | **Missing from current** |
| STIX 2.1 normalisation and store | `services/stix.ts`, `tiStix.ts` | `packages/contracts/.../stix21.py`, `insights/stix_store.py`, `insights/engine.py` | **Improved** (single shared validator) |
| TAXII 2.1 **server** (read-only, `/taxii2/`) | `routes/taxii.ts` | Not present. Only a TAXII **client** and an ingest endpoint. | **Missing from current** |
| TAXII 2.1 client and feeder | Not present in previous repository | `services/edge/threat_intel/novrsoc_ti/taxii.py`, `feeder.py` | **New** (Improved relative to legacy) |
| Threat actor catalogue | `services/threatActors.ts` | `ti_threat_actors`, `ti_actor_links`, CRUD in `modules/insights` | **Carried over** |
| MITRE ATT&CK mapping | `routes/mitre.ts` | Present in alerts and insights UI and code | **Carried over** (not diffed) |
| Brand protection: RDAP, certificate transparency | `routes/brand.ts`, `services/rdap.ts`, `crtsh.ts` | `protection/live.py` (RDAP, crt.sh, DoH), `protection/ops.py`, `modules/protection` | **Reimplemented** |
| Email security connectors (Microsoft 365, Google Workspace) | `services/emailsec/connectors/` | `connectors/email_providers.py` | **Carried over** (ported) |
| DMARC aggregate parsing and lookalike domains | `protection/engine.py` (per reuse map) | `protection/engine.py` | **Carried over** (per reuse map; not diffed) |
| Email events to alerts or cases | Not stated in previous repository | Events stored with risk; no automatic alert or case | **Missing from current** (see MOD-EMAIL-1) |
| Mailgun inbound webhook | `EMAIL_*`, `MAILGUN_WEBHOOK_SIGNING_KEY` | Not present. Outbound transactional mail uses Brevo. | **Replaced** (Brevo, outbound only) |
| Wazuh integration (live, groups, vulnerability sync) | `services/wazuh*.ts`, `wazuhGroupMap.ts` | `connectors/wazuh_live.py`, `wazuh_group_mappings`, response bridge `WazuhAdapter` | **Reimplemented** |
| SOAR playbooks and approvals | `playbooks.ts`, `responseApprovals.ts`, `responseActions.ts` | `modules/soar`, `soar/automation.py`, policy and emergency stop | **Reimplemented**, Improved (second-person approval, pre-authorisation, emergency stop) |
| VMS (scanning, findings, policies, reports) | `vms*.ts` (about 12 files) | `modules/vms`, `services/vms-worker`, Greenbone compose profile | **Reimplemented**, Improved (policy and verification history) |
| Credential vault | Not present | `app/vault.py` (AES-256-GCM, key in file, AAD binding), `modules/vault` | **New** |
| Shift handover | `handover.ts` | `shift_handovers`, `modules/soc` | **Carried over** |
| Data recovery | `dataRecovery.ts` | `modules/continuity`, `recovery_*` tables | **Reimplemented** |
| Exports | `exportApi.ts`, `exportClients.ts` | `modules/admin` exports, `data_exports` | **Reimplemented** |
| Reports, PDF | No PDF generation found | JSON and CSV only (`modules/reports`) | **Not applicable** to legacy; **Missing** as a product output (see RPT-1) |
| Global search | `search.ts` | Only user lookup (`/admin/users/search`) | **Missing from current** |
| Dark web monitoring | `darkweb.ts` | Not present | **Missing from current** |
| Breach checks | `breachCheck.ts` | Not present ("breach" matches SLA breaches only) | **Missing from current** |
| Social media monitoring | `socialMonitor.ts` | Not present | **Missing from current** |
| Phishing URL check | `phishCheck.ts` | Phishing URL intelligence stored via email events; no URL scanner | **Partially carried over** |
| CNII passive sensing, intake, national view | `cniiPassive.ts`, `cniiIntake.ts`, `cniiNational.ts` | Not present. CNII is designation and authorisation only (pilot). Owner decision: CNII unchanged. | **Missing from current** (by owner decision) |
| CNII designations and authorisations | `cnii.ts` | `modules/cnii` (16 routes) | **Carried over** |
| Portals | `portal.ts` | `modules/portal`, organisation portals, onboarding | **Reimplemented** |
| NovrChat | `novr-ai.ts` | `modules/chat` (citations, NHAAI job linkage) | **Reimplemented** |
| Compliance mapping | `compliance.ts` | Not diffed | **Unable to verify** |
| Notifications (in-app) | `notifications.ts` | Email notifications via Brevo only | **Partially carried over** |
| Geo enrichment | `geo.ts`, `geoEnrichment.ts` | Not present | **Missing from current** |
| Presence and sessions | `presence.ts` | `modules/presence` | **Reimplemented** |

---

## 5. Existing Functionality Worth Retaining

1. **NHAAI evidence and validation pipeline**: server-side bundles (`nhai/evidence.py`), redaction (`core/redact.py`), strict schema and citation validation with counted drops (`nhai/validate.py`), and draft-only output with a review endpoint.
2. **Database isolation and its tests** (Section 3.2).
3. **Contract-first generation with compatibility gates** (`scripts/contracts/export.py --check`, `compat.py`).
4. **Credential vault design** (`app/vault.py`): AES-256-GCM, key outside the database, associated data binding ciphertext to organisation, row and purpose, write-only secrets, and a worker-only decrypt path.
5. **Encrypted backups and a restore drill** that never restores over the live database (`app/backup.py`).
6. **SOAR safety model**: approved playbook versions, second-person approval, policy pre-authorisation with limits, emergency stop, dry-run default, and the simulated response adapter with `allow_live=false` (`services/edge/response_bridge`).
7. **Public endpoint rate limiting** with counters in PostgreSQL shared across API workers (`core/ratelimit.py`).
8. **Login hardening**: bcrypt cost 12, account lockout after configurable failures, secure cookies enforced in production by configuration validation (`core/config.py`).
9. **Email security parsers**: DMARC aggregate parsing with XXE protection and size bounds, lookalike domain generation.
10. **STIX 2.1 validator shared** between the API and the Server 1 feeder.
11. **TLS and header hardening at the edge**: TLS 1.2 and 1.3 only, HSTS, `X-Frame-Options: DENY` (`deploy/server2/nginx-novrsoc.conf`).
12. **CI breadth**: API tests, contract tests, forwarder tests, OpenAPI check, compatibility check, runtime lock check, container build and preflight, VMS worker tests on Python 3.12 and 3.14, edge tests on Python 3.9 and 3.12, web type-check, lint, unit tests, build and production `npm audit`, an e2e foundation smoke test, and gitleaks over history.

---

## 6. Module-by-Module Audit

Each module lists: **Exists**, **Complete**, **Partial**, **Missing**, **Integration needed**, **Verification needed** and **Tasks**. "Complete" means present in code. Runtime behaviour is unverified for all modules.

### 6.1 Threat Intelligence

See Section 8 for the full assessment.

- **Exists:** KEV, EPSS, STIX store and import, TAXII client and feeder, ThreatFox and URLhaus adapters, indicator matching, CVE records, threat actor records, insights UI (overview, CVEs, actors, workspace).
- **Partial:** ThreatFox and URLhaus only in the edge feeder. Retention is confidence-based only.
- **Missing:** TAXII server, indicator purge, KEV-to-alert correlation (deferred by owner decision).
- **Tasks:** TI-1 to TI-10.

### 6.2 NHAI / AI-Assisted Investigations

See Section 7.

- **Exists:** Job API (alerts, findings, assets, cases, chat, posture), worker, gateway policy layer, validator, evidence builders, review endpoint, activity records, Ollama backend.
- **Partial:** The AI Gateway is an in-process policy layer. Its HTTP endpoints and key issuance are not built (its own docstring says so). Quotas apply only to key-authenticated callers, and the worker calls it without a key.
- **Missing:** Hosted provider adapter, usage metering stored in the database (usage is only logged), per-organisation token budgets on the worker path.
- **Tasks:** AI-1 to AI-17.

### 6.3 Vulnerability Management System (VMS)

- **Exists:** 31 routes; findings; scan policies; scopes; enrollments; schedules; remediation tasks; verification requests; KEV and criticality enrichment; Greenbone integration (compose profile `greenbone`, `vms-worker`).
- **Complete:** Policy enforcement and scanning gate in code. Scanning is disabled by default and gated by `NOVRSOC_VMS_SCANNING` (`disabled`, `local_test_targets` for development only, `authorized_scopes`).
- **Partial:** Four dedicated test files. `services/vms-worker` tests sit at the top level of the folder.
- **Operational verification needed:** Scanning in an authorised scope with the Greenbone feed update path, which is not documented.
- **Tasks:** VMS-1, CLN-7.

### 6.4 SIEM and Wazuh Integration

- **Exists:** Wazuh live connector (`connectors/wazuh_live.py`), fixture connector, group mappings, log sources and syslog attribution, alert forwarder (`services/edge/forwarder`), response bridge with Wazuh adapter.
- **Complete:** Alert forwarder and bridge tests run in CI on Python 3.9 and 3.12.
- **Partial:** Live response adapter exists but is kept off (`allow_live=false`, simulated adapter). This matches the owner's recorded decision to keep live containment off.
- **Operational verification needed:** Forwarder TLS and the Server 1 to Server 2 path. Detection rule catalogue is empty by design and awaits owner approval (`deploy/catalogue`).
- **Tasks:** SIEM-1, SIEM-2.

### 6.5 Alerts and Incident Cases

- **Exists:** 14 SOC routes, correlation and reopen windows (`correlation.py`, `soar/automation.py`), suppression, SLA policies and breach status, shift handover, alert quarantine, DMARC report to case promotion.
- **Complete:** Correlation key and case lifecycle logic in code. Five SOC test files.
- **Partial:** Automatic case creation depends on a verified rule catalogue that is empty after migration 0025 by design, so **no automatic cases are created until the catalogue is loaded**.
- **Missing:** KEV-to-alert and email-to-alert correlation.
- **Tasks:** CASE-1, CASE-2.

### 6.6 SOAR and Response Workflows

- **Exists:** 20 routes, playbooks with approved versions, approvals with expiry, runs and steps, policy with emergency stop, AI activity centre, rules, automation settings.
- **Complete:** Second-person approval is enforced in code, and self-approval is refused by the database (per `docs/public/SOAR_POLICY.md`).
- **Conflict:** `README.md` says "Response actions always need a second person's approval". `docs/public/SOAR_POLICY.md` section 11 and `soar/automation.py` allow automatic runs under organisation pre-authorisation. This is a decision, not a bug (DEC-6).
- **Partial:** Three SOAR test files. Automatic execution path needs operational verification with dry-run and emergency stop.
- **Tasks:** MOD-SOAR-1 to MOD-SOAR-4.

### 6.7 Asset and Endpoint Management

- **Exists:** Asset inventory (15 routes), asset identifiers and services, reconciliation with sync runs and events, endpoints and enrollment (5 routes), collectors and discovery (disabled), sites, agent groups.
- **Complete:** Reconciliation and agent enrollment in code. Enrollment is rate limited (`enroll` group, 120 per 600 seconds per address).
- **Partial:** One dedicated assets test file. Two endpoint test files.
- **Operational verification needed:** Discovery and collector configuration, which must be authorised before enabling.
- **Tasks:** ASSET-1, ASSET-2.

### 6.8 Brand Protection

- **Exists:** Watch subjects, monitoring runs and findings in `modules/protection`, RDAP and certificate-transparency lookups (`protection/live.py`), daily connector scheduling (`protection_interval_hours`, default 24), a test adapter for development.
- **Complete:** Monitoring and record-keeping in code.
- **Partial:** Production resolver `NOVRSOC_BRAND_RESOLVER` defaults to `unconfigured`. The `rdap` mode needs public network access to RDAP and crt.sh, and their rate limits and availability are unverified.
- **Tasks:** BRAND-1, BRAND-2.

### 6.9 Email Security

- **Exists:** Email domains, DMARC aggregate upload and parsing, DMARC report to case, live checks for SPF, DKIM, DMARC and MX over DNS-over-HTTPS (`NOVRSOC_DOH_URL`), Microsoft 365 and Google Workspace connectors, email event storage with risk and signals.
- **Complete:** Parsing and live checks in code, with tests in `protection`.
- **Partial:** Microsoft 365 and Google Workspace need tenant consent and credentials. Other providers are listed as "not implemented" in the integrations UI.
- **Missing:** Automatic email event to alert and case correlation. The status document listed this as a code task and it is confirmed absent.
- **Tasks:** EMAIL-1 to EMAIL-4.

### 6.10 CNII Asset Intelligence

- **Exists:** CNII designations, authorisations, monitored assets, checks, schedules and organisation profiles (16 routes). Owner decision: CNII is unchanged.
- **Partial:** One test file. Passive sensing, intake and national view from the previous repository are not carried over.
- **Tasks:** CNII-1.

### 6.11 Reporting and Dashboards

- **Exists:** Report requests, JSON and CSV generation and download, posture aggregates, executive overview, command centre, platform health.
- **Complete:** Reports refuse PDF with a clear error (`format_unavailable`), so nothing misleading is produced.
- **Missing:** PDF output (no legacy PDF generator was found either, so this is a product decision). Global search.
- **Tasks:** RPT-1 to RPT-3.

### 6.12 Organisation and User Management

- **Exists:** Login, logout, sessions with TTL 720 minutes, account lockout (5 failures, 15 minutes by default), bcrypt, role and permission catalogue (`authz/catalog.py`), organisation directory and management, invitations, organisation portals, onboarding, service identities, admin health and analytics, client admin role (migration 0026).
- **Missing:** Multi-factor authentication (no code found). Per-address rate limit on login. Single sign-on is also absent, but no requirement was found in the repository.
- **Partial:** Invitations need outbound mail (Brevo), which is disabled by default.
- **Tasks:** SEC-1, SEC-2, SEC-6, SEC-9.

### 6.13 Integrations and Background Workers

- **Exists:** Jobs worker (SLA escalation, asset sync, CVE and KEV enrichment, approval expiry, SOAR automation, presence cleanup), connector worker (Microsoft 365, Google Workspace, Brand Protection, Email Security), NHAAI worker, VMS worker, Greenbone, backup timer, restore-drill.
- **Partial:** Integrations page lists Cisco APIs as not implemented. Connectors need credentials that the owner notes record as pending.
- **Operational verification needed:** Every worker's health, restart behaviour and logging on Server 2.
- **Tasks:** WORK-1, WORK-2.

---

## 7. NHAAI External AI Provider Migration Requirements

### 7.1 Current state (code-verified)

| Aspect | Current implementation | Reference |
|---|---|---|
| Provider | Self-hosted Ollama only. `NOVRSOC_NHAI_BACKEND` accepts `unconfigured`, `test_adapter` (development only) or `ollama`. | `core/config.py` lines 46 to 59 and 178 |
| Default model | `qwen2.5:3b` in config and gateway allow-list. `qwen2.5:1.5b` in `deploy/server3/setup-nhaai.sh` and the `ENVIRONMENT_CONFIGURATION.md` example. | Section 7.4 |
| Transport | mTLS and bearer token through nginx on Server 3. Ollama bound to loopback. | `deploy/server3/nginx-nhaai.conf`, `setup-nhaai.sh` |
| Worker | `app/nhai/worker.py`: claims one job at a time per replica, builds a backend, wraps it in the gateway, validates, writes the result. | `worker.py` lines 82 to 104 and 127 to 217 |
| Gateway | `app/ai_gateway/core.py`: key verification, lane authorisation, model allow-list, input size, rate limit, daily token quota, concurrency, timeout, usage event. HTTP endpoints and key storage are **not built**. The worker's caller has **no key**, so the key-level rate and token limits do not apply on this path. | `core/` and `worker.py` line 169 |
| Usage monitoring | Usage events are written to the application log only. Not stored, not metered per organisation. | `worker.py` line 96 |
| Structured output | Requested via Ollama JSON schema (`format`). Response validated against `ModelOutput`. One repair attempt. Malformed items salvaged and counted. | `nhai/validate.py`, `connectors/inference.py` |
| Citations | Every statement, recommendation and severity assessment must cite evidence identifiers that exist in the bundle. Uncited items are dropped and counted. | `nhai/validate.py` lines 142 to 205 |
| Evidence scoping | Builders take `org_id`, run under the organisation's RLS context, redact, and bound size. | `nhai/evidence.py` |
| Redaction | Pattern-based, never raises; failed redaction drops the value. | `core/redact.py` |
| Human approval | Draft only. `requires_human_approval` is always true for recommendations. `executes_automatically` is fixed to `False`. Review endpoint `POST /nhai/jobs/{id}/review` requires `nhai:review`. | `modules/nhai`, `contracts/.../nhai.py` |
| Failure handling | States `queued`, `running`, `succeeded`, `failed`, `timed_out`. Retries up to `max_attempts`. Job deadline 1800 seconds by default. Inference timeout capped at 300 seconds. Failures written to AI activity and audit. | `worker.py`, migration 0008 |
| Key storage | None. Ollama needs a proxy token and client certificate, delivered as files. | `deploy/server2/compose.yaml` lines 137 to 160 |

### 7.2 Local model dependencies to change

| # | Location | Dependency |
|---|---|---|
| 1 | `apps/api/app/connectors/inference.py` lines 80 to 172 | `ollama_worker_endpoint`, `OllamaBackend` (`/api/chat`, `/api/tags`, `/api/ps`, `/api/generate`, `/api/version`), keep-alive and warm-up calls |
| 2 | `apps/api/app/nhai/worker.py` lines 82 to 104 | `backend_for` (Ollama branch), `gateway_for` (policy sized for local model) |
| 3 | `apps/api/app/core/config.py` lines 46 to 59 | `nhai_backend` literal, `nhai_num_thread` and `nhai_num_ctx` (Ollama options), `nhai_model` default |
| 4 | `apps/api/app/nhai/worker.py` line 64 (`nhai_budget`) | Budget derived from a local context window |
| 5 | `apps/api/app/nhai/diagnose.py` lines 53 to 119 | Inference health check calls Ollama `available_models` |
| 6 | `apps/api/app/ai_gateway/core.py` lines 31 to 40 | `DEFAULT_POLICIES` allow-lists `qwen2.5:3b`, `qwen3:4b` |
| 7 | `packages/contracts/python/novrsoc_contracts/v1/ai_gateway.py`, `nhai.py`, `endpoints.py` | Model names and any provider fields. Regenerate OpenAPI and TypeScript after change. |
| 8 | `apps/api/app/modules/admin/__init__.py`, `apps/api/app/routers/platform.py` | Platform health probes naming Ollama |
| 9 | `apps/web/src/foundation/ui/sources.tsx`, `nhai.ts` | UI wording referencing local models |
| 10 | `deploy/server2/compose.yaml` lines 137 to 160 and `deploy/server2/nhai-worker.env.example` | `OLLAMA_URL`, `OLLAMA_CA_CERT`, `OLLAMA_CLIENT_CERT`, `OLLAMA_CLIENT_KEY`, `OLLAMA_PROXY_TOKEN`, file mount `files/nhaai` |
| 11 | `deploy/server1/nhai-worker.env.example`, `deploy/server1/novrsoc-nhai-worker.service` | Ollama-era unit and environment (disabled per owner notes) |
| 12 | `deploy/server3/*` | Ollama install, nginx mTLS, token generation. Retire after cutover, keep until rollback window closes. |
| 13 | `apps/api/tests/modules/nhai/test_ollama_backend.py`, `tests/test_ai_gateway.py`, `tests/test_connectors.py` | Tests written against Ollama semantics |
| 14 | `ENVIRONMENT_CONFIGURATION.md` lines around 51 and 213; `docs/public/ARCHITECTURE.md` line 15; `docs/public/DEPLOYMENT.md` lines 509 to 510 | Documentation |
| 15 | `scripts/release/publication.py` | Mentions a local model; review for release checks |

### 7.3 What must change (summary)

1. Add a provider backend behind the existing `InferenceBackend` protocol. Keep the protocol and the gateway call site.
2. Add provider configuration: provider identifier, base URL (HTTPS only), model identifier pinned by version, timeout, retry policy, output token cap, and API key file path.
3. Store the provider API key as a file mode 0400 outside the database, consistent with the existing secret pattern, or in the credential vault. Decide which (AI-9).
4. Map provider errors (authentication, rate limit, server error, timeout, content refusal, schema failure) to the existing job error codes. Do not expose provider messages to users.
5. Persist usage per organisation, model and day in the database, with tokens and latency. Add per-organisation token budgets on the worker path, because the key-based quota does not apply there.
6. Apply provider-specific structured output (JSON schema mode) and keep the existing validator as the authority. Test that the validator still rejects uncited output.
7. Egress control: an allow-list of evidence fields sent to the provider, size limits, redaction before sending, and no secrets in prompts. Record what was sent by bundle identifier, not by content.
8. Update contracts, UI wording, health probes, configuration templates and documentation.
9. Retire Server 3 and the Ollama units only after the rollback window, and keep the rollback path documented until then.

### 7.4 What must remain (non-negotiable)

- **Evidence-grounded output.** Every statement, recommendation and severity assessment must cite evidence present in the bundle (`nhai/validate.py`).
- **Organisation isolation.** Bundles are built from one organisation's rows under its RLS context (`nhai/evidence.py`). Add a test that an organisation's evidence never appears in another organisation's provider request (AI-6).
- **Citation validation** and **structured output validation** as the authority, independent of the provider.
- **Human review.** Results stay drafts until `nhai:review` accepts them. Review and rejection stay audited.
- **Approval controls.** `executes_automatically` stays `False`. Consequential recommendations keep `requires_human_approval`.
- **No autonomous containment by AI.** The AI worker never calls the response bridge.
- **Redaction before any outbound use.**
- **Job lifecycle, leases and deadlines** (migration 0008) and the `novrsoc_nhai` least-privilege role (migration 0016).

### 7.5 Model configuration inconsistencies (must be resolved in the migration)

| Source | Value |
|---|---|
| `core/config.py` default | `qwen2.5:3b` |
| `deploy/server1/nhai-worker.env.example` | `qwen2.5:3b` |
| `deploy/server2/nhai-worker.env.example` | placeholder |
| `deploy/server3/setup-nhaai.sh` default | `qwen2.5:1.5b` |
| `ENVIRONMENT_CONFIGURATION.md` example | `qwen2.5:1.5b` |
| `ai_gateway/core.py` allow-list | `qwen2.5:3b`, `qwen3:4b` |

### 7.6 Hosted provider in the previous repository (reference only, not a selection)

The previous repository's `services/ai.ts` and `services/nvidia.ts` implemented a hosted, OpenAI-compatible adapter with schema-enforced output and evidence-reference checks, selected by `AI_PROVIDER`, with `AI_MODEL`, `AI_FALLBACK_MODEL` and `AI_TIMEOUT_MS`. The current repository does not contain this. Its request and response handling is a useful reference for the new adapter. No provider is selected in this audit (Section 12, DEC-1).

---

## 8. Threat Intelligence Outstanding Work

### 8.1 Capability status

| Capability | Status | Where | Gap |
|---|---|---|---|
| CISA KEV | **Implemented**, scheduled | `insights/feeds.py` `kev_catalog`, `sync_org`; `jobs.py` `enrich_cves` | Operational verification. Owner decision: no new KEV features. |
| EPSS | **Implemented**, scheduled | `feeds.py` `epss_scores` (batches of 100) | Operational verification. |
| ThreatFox | **Implemented in edge feeder only** | `services/edge/threat_intel/novrsoc_ti/abusech.py`; `feeder.py` `poll_abusech` | Needs abuse.ch Auth-Key and licence review. Disabled. The example config (`ti-config.json.example`) does not show an abuse.ch source. |
| URLhaus | **Implemented in edge feeder only** | As above | As above. |
| STIX 2.1 normalisation and storage | **Implemented** | `stix21.py`, `stix_store.py`, `engine.py` | None material. |
| STIX provenance, expiry and deduplication | **Partial** | `ti_indicators.source`, `stix_id`, `tlp`, `valid_until`; `engine.py` `upsert_indicators` | Expiry lowers confidence only (`engine.py` around line 137). Rows are never removed. |
| TAXII 2.1 client | **Implemented in edge feeder** | `taxii.py`, `feeder.py`; CI tests against a local TAXII test server | Needs a vetted source and credentials. Feeder disabled. |
| TAXII 2.1 server | **Missing** | Previous repository had `routes/taxii.ts` | Read-only server not in V2. |
| Indicator storage and expiry | **Partial** | `ti_indicators` (RLS) | No purge, archive or retention job. |
| Intelligence source provenance | **Implemented** | `ti_feed_runs`, `ti_snapshots`, indicator `source` | Verify analyst UI displays it. |
| IOC matching | **Implemented** | `engine.match_alerts`, called from `soar/automation.py` step 0 for every new alert | Batch limit 5000 per cycle. Verify throughput. |
| Alert correlation | **Implemented** | `engine.correlate` | None material. |
| KEV to alert correlation | **Missing** | No KEV reference in correlation, engine or automation | Deferred by owner decision (no new CVE, KEV or EPSS features). |
| CVE enrichment | **Implemented** | `ti_cve_records`, `insights/cve.py`, `/cves/import-stix` | NVD lookup not present. |
| Threat actor intelligence | **Implemented**, manual | `ti_threat_actors`, `ti_actor_links`, `modules/insights` | Owner decision: maintained centrally. Verify the central workflow and the `shared` flag. |
| Analyst workflow | **Implemented** | `insights/ThreatWorkspace.tsx` (**untracked**), `actors/`, `cves/`, `page.tsx` | Commit and test. |
| Threat intelligence dashboard | **Implemented** | `insights/page.tsx` | Verify with live data. |
| Additional providers | **Missing** (see legacy list in Section 4) | Not present | Owner guidance: operationalise existing sources first. |

### 8.2 Reuse versus new development

- **Reuse:** KEV and EPSS sync, STIX store and validator, matching and correlation engine, TAXII client and feeder, abuse.ch adapters, threat actor records, insights UI.
- **New development:** indicator purge or archive job, TAXII server if required, KEV-to-alert correlation if the owner reverses the deferral, additional providers if approved.
- **Priority order (owner guidance):** operationalise ThreatFox, URLhaus and one TAXII source first, then consider new providers.

---

## 9. Production Readiness Findings

### 9.1 Blockers

| # | Finding | Evidence |
|---|---|---|
| B1 | Most of the platform is uncommitted. Migrations 0025 and 0026 and the MSSP, vault, integrations, notify, email-provider and live-protection modules are untracked. CI cannot gate them. | `git status` |
| B2 | No multi-factor authentication. | No `mfa`, `totp` or `webauthn` in `apps/api` or `apps/web` |
| B3 | No per-address rate limit on `/auth/login`. | `core/ratelimit.py` covers only portal, invitation, installer and enrollment groups |
| B4 | The NHAAI worker has no per-organisation token budget on the provider path. | `ai_gateway/core.py` `_admit` applies key quotas only |
| B5 | No off-site backup, RPO or RTO. | `backup.py`, `novrsoc-backup.timer`, `docs/public` |
| B6 | No external alert routing for failures. Health endpoints exist (`/healthz`, `/readyz`, admin `/health`) but nothing consumes them. | `main.py`, compose healthchecks |

### 9.2 Unverified requirements

| # | Requirement | Why unverified |
|---|---|---|
| U1 | All PostgreSQL-backed tests pass on the committed revision. | Tests not run. |
| U2 | Migrations 0025 and 0026 applied in every environment. | Requires environment access. Owner notes record 0025 applied on 26 November. 0026 not recorded. |
| U3 | Deployed code equals a committed revision. | The image tag is a git SHA (`NOVRSOC_IMAGE_TAG`), but the SHA must exist in the repository. Currently it does not for the uncommitted work. |
| U4 | Restore drill runs and records success. | Drill tooling exists. Results are not in the repository. |
| U5 | Edge services on Server 1 (forwarder, bridge, TI feeder) are healthy. | Requires access. |
| U6 | TLS certificate issuance and renewal. | Not in the repository. |
| U7 | Microsoft 365 and Google Workspace consent and credentials. | Owner notes record as pending. |
| U8 | Brevo sender domain with SPF, DKIM and DMARC. | Owner notes record as pending. |
| U9 | Greenbone feed update and scanner health. | Not documented. |
| U10 | Rule catalogue approval and Wazuh verification. | Owner notes record the catalogue as deliberately empty and pending approval. |

### 9.3 Environment, secrets and access

- **Environment configuration.** Templates (`*.env.example`) hold placeholders. Production validators refuse unsafe combinations, such as `test_adapter` outside development and a production database host outside production mode (`core/config.py` lines 148 to 182).
- **Secrets.** File-based: API key, vault key, Brevo key, Ollama token, Greenbone credentials and Postgres passwords are files with restricted modes (`ENVIRONMENT_CONFIGURATION.md`, `docs/public/DEPLOYMENT.md`). No secret manager and no rotation procedure beyond the vault's key-ID rotation.
- **Gitleaks** runs in CI over history, with reviewed false positives in `.gitleaksignore`.
- **Dependency audit.** `npm audit --audit-level=high --omit=dev` runs in CI. **No Python dependency audit runs in CI.**
- **Edge.** nginx listens on 80 and 443 as `default_server`, which the owner notes list as a pending action. The nginx TLS and header configuration is otherwise sound.

### 9.4 Logging, monitoring and backups

- **Logging.** Container logs use the `json-file` driver with rotation (20 MB, 5 files). No log shipping, central retention or alerting is defined.
- **Audit.** Audit events are written to `audit_events` for administrative and security actions.
- **Retention.** Only `user_presence` rows older than 30 days are deleted (`jobs.py`). No retention rule covers alerts, audit, AI activity, chat, email events, indicators or backups.
- **Backups.** Encrypted logical dump (AES-256-GCM) written to a local directory, timer at 02:30 Africa/Lagos. Restore drill restores into a disposable database. The key file must be kept outside the server and outside the backup target. No off-site copy is defined.

### 9.5 Operational ownership

- `.github/CODEOWNERS` contains **placeholder team handles** (`@novrsoc/...`) and states they must be replaced before the first push.
- No on-call, escalation or runbook ownership is documented.

---

## 10. Repository Cleanup Requirements

| # | Finding | Action |
|---|---|---|
| C1 | 115 modified and 27 untracked files on the feature branch. | Review and commit in logical groups (Section 11, REP-1). |
| C2 | `.gitignore` line 69 (`/docs/*` with `!/docs/public/` exception) hides `docs/v2-audit/` and `docs/NOVRSOC_*.md`. | Decide whether internal documents are versioned. Adjust the rule or move documents to `docs/public/`. |
| C3 | `docs/AUDITREPORT.MD` is 0 bytes and gitignored. | Delete or populate after review. |
| C4 | Root-level `ENVIRONMENT_CONFIGURATION.md` is untracked; `docs/public/DEPLOYMENT.md` is tracked. | Decide one location and link from README. |
| C5 | `ARCHITECTURE.md` NHAAI placement and "local model runtime" wording are stale. | Update with the migration. |
| C6 | `ENVIRONMENT_CONFIGURATION.md` example model `qwen2.5:1.5b` disagrees with config default `qwen2.5:3b`. | Align. |
| C7 | Status document (`docs/NOVRSOC_BRAND_EMAIL_CTI_STATUS.md`) gives DMARC path `/api/v1/protection/email/dmarc`. Code route is `/email/dmarc-reports`. | Correct. |
| C8 | Duplicate deployment: Server 1 `novrsoc-nhai-worker.service` and Server 2 `nhai-worker` compose service. Owner notes say the Server 1 unit is disabled and its files kept. | Remove or document as disaster fallback. |
| C9 | Naming: `modules/protection` and `app/protection`; `modules/nhai` and `app/nhai`; `connectors/worker.py` alongside `jobs.py`. Customer-facing "NHAAI" is applied in the web UI. Internal identifiers keep "nhai" (env names, tables, role). | Keep internal identifiers unless renaming is justified. Document the mapping. |
| C10 | `services/vms-worker/test_*.py` sit at the top level of the worker folder. | Move into a tests folder when the worker is next touched. |
| C11 | Development-only adapters (`FakeInferenceBackend`, `TestInferenceAdapter`, brand `test_adapter`, VMS `local_test_targets`) live in production modules. | Guarded by validators. Keep, and add a test that each is rejected in production configuration. |
| C12 | `CODEOWNERS` placeholders. | Replace before the first public push. |
| C13 | Integrations UI lists unimplemented providers (Cisco). | Keep as "not implemented" or remove. Decision only. |
| C14 | Model names differ across config, scripts and docs (Section 7.5). | Align during the migration. |

---

## 11. Consolidated Outstanding Task Register

**Columns:** ID, task, priority, current status, classification, dependency, and the description and reason.

**Classifications:** EXISTING (complete existing work), NEW (new implementation), CLEANUP, CONFIG (configuration), OPS (operational verification), DECISION (management approval).

### 11.1 P0: Critical

| ID | Task | Status | Class | Depends on | Description and reason |
|---|---|---|---|---|---|
| REP-1 | Commit, review and reconcile the working tree | Uncommitted (142 entries) | CLEANUP | None | Migrations 0025 and 0026 and most new modules are untracked. CI gates only committed code. Deployment traceability requires a committed revision. Commit in logical groups: migrations, MSSP and vault, integrations and email, protection, web, deploy, docs. |
| SEC-1 | Add multi-factor authentication for privileged accounts | Missing | NEW | DEC-7 | No MFA exists. Platform, operator and client-admin accounts can see cross-organisation data. Requires an approach decision (TOTP or WebAuthn). |
| AI-1 | Provider decision gate and data-processing approval | Not started | DECISION | None | No provider is selected in this audit. Approve provider, data-processing terms, residency, retention and the list of data categories allowed to leave the platform (DEC-1, DEC-2). |
| AI-2 | Implement the provider adapter behind the existing backend protocol | Missing | NEW | AI-1 | Add a provider backend beside `OllamaBackend`. Keep the gateway call site and the validator. Use HTTPS, timeouts, bounded retries and version-pinned model identifiers. |
| AI-3 | Egress minimisation and redaction for provider payloads | Missing | NEW | AI-1, AI-2 | Allow-list evidence fields, cap size, redact before sending, never send secrets, and record bundle identifiers rather than content for each request. |
| AI-6 | Tenant isolation test for the provider path | Partial | EXISTING | AI-2 | Extend the evidence scoping tests so an organisation's evidence never appears in another organisation's provider request. Required before cutover. |

### 11.2 P1: Essential

| ID | Task | Status | Class | Depends on | Description and reason |
|---|---|---|---|---|---|
| SEC-2 | Add a per-address rate limit to `/auth/login` | Partial (account lockout only) | EXISTING | None | Extend `core/ratelimit.py` with a login group. Account lockout alone allows spraying across accounts from one address. |
| SEC-3 | Remove the default TLS server on ports 80 and 443 | Partial | CONFIG | None | Owner notes list this as pending. The `default_server` directive in `deploy/server2/nginx-novrsoc.conf` should go or be restricted. |
| SEC-4 | Add a Python dependency vulnerability scan and SAST to CI | Missing | CONFIG | None | Only `npm audit` runs. Add `pip-audit` against the runtime lock and a static analyser. |
| SEC-5 | Align the README and SOAR policy on approval rules | Conflict | DECISION | DEC-6 | README says response actions always need a second person's approval. SOAR policy allows pre-authorised automatic runs. Decide, then align both documents. |
| SEC-6 | Verify session and cookie settings in the production environment | Implemented, unverified | OPS | None | Production validator enforces secure cookies. Confirm on the deployed host. |
| AI-4 | Persist usage per organisation, model and day | Missing (logs only) | NEW | AI-2 | Store prompt and completion tokens, latency and outcome in the database. Required for cost control and for budgets. |
| AI-5 | Per-organisation token budget on the worker path | Missing | NEW | AI-4 | The key-based quota does not apply to the worker caller (`worker.py` line 169). Add a budget keyed on organisation. |
| AI-7 | Provider error mapping and failure handling | Partial (generic timeout and retry) | EXISTING | AI-2 | Map authentication, rate limit, server error, timeout, refusal and schema failure to job error codes. Do not expose provider messages. Verify retries respect the job deadline. |
| AI-8 | Provider structured output with the existing validator as authority | Partial (Ollama JSON schema) | EXISTING | AI-2 | Use provider schema mode. Test that the validator still drops uncited items and rejects invalid output. |
| AI-9 | Decide and implement API key storage and rotation | Missing | DECISION + CONFIG | AI-1 | Choose file mode 0400 (current pattern) or the credential vault. Define rotation and revocation. |
| AI-10 | Retire Server 3 and the Ollama units after the rollback window | Not started | OPS | AI-2, AI-8 | Keep the Ollama path as a documented rollback until the provider path is verified in production. Then remove units, certificates and proxy tokens. |
| AI-11 | Update configuration templates and environment documentation | Partial | CONFIG | AI-2 | Replace `OLLAMA_*` variables and `nhai_num_thread` and `nhai_num_ctx` with provider settings. Update the diagnose tool. |
| MOD-SOAR-1 | Operational verification of SOAR dry-run, approval expiry and emergency stop | Implemented, unverified | OPS | None | Verify approval settlement by the worker, expiry, dry-run receipts and emergency stop on the deployed system. Live adapter stays off. |
| MOD-SOAR-2 | Confirm the standard playbook is case-triggered only and dry-run | Implemented, unverified | OPS | None | Owner decision: one built-in standard playbook, case-triggered, consequential steps need an independent person. Verify. |
| MOD-SOAR-3 | Keep live containment off and document the switch-over criteria | Implemented (off) | DECISION | DEC-6 | Owner decision: live containment stays off. Document the conditions under which it could be enabled. |
| MOD-SOAR-4 | Add a rule-catalogue load procedure with verification references | Partial | CONFIG | Owner approval | `alert_rule_policies` is empty by design. Provide a reviewed load procedure with verification references per rule. |
| SIEM-1 | Load and verify the detection rule catalogue | Pending owner approval | CONFIG + OPS | Owner approval, Wazuh verification | 16 proposed rules in `deploy/catalogue` are disabled. Without verified rules no case is opened automatically. |
| SIEM-2 | Verify forwarder TLS and the Server 1 to Server 2 path | Implemented, unverified | OPS | None | Run the forwarder and bridge tests on the target platform. Confirm mutual TLS or equivalent. |
| CASE-1 | Operational verification of case correlation and reopen windows | Implemented, unverified | OPS | SIEM-1 | Verify with the loaded catalogue. |
| CASE-2 | Add email event to alert and case correlation | Missing | NEW | DEC-15 | Owner decision: email security is a first-class deliverable. Email events with `risk` high or critical and status new do not create alerts or cases. |
| EMAIL-1 | Microsoft 365 and Google Workspace consent and credentials | Pending owner action | CONFIG + OPS | Tenant approval | Configure per organisation with admin consent. Verify sync cursors and idempotency. |
| EMAIL-2 | Brevo sender and DNS (SPF, DKIM, DMARC) for the sending domain | Pending owner action | CONFIG | Owner action | Required for invitations and notifications. Without it, invitations cannot be delivered. |
| EMAIL-3 | Operational verification of DMARC upload and promotion to case | Implemented, unverified | OPS | None | Verify parsing limits and the case promotion path. |
| BRAND-1 | Configure the production brand resolver and verify RDAP and crt.sh behaviour | Partial | CONFIG + OPS | Network access | `NOVRSOC_BRAND_RESOLVER` defaults to `unconfigured`. Verify rate handling and availability. |
| VMS-1 | Operational verification of scanning in an authorised scope | Implemented, disabled | OPS | Scope approval, Greenbone feed | Enable only with an authorised scope policy. Verify the Greenbone feed path and scanner health. |
| TI-1 | Operationalise ThreatFox and URLhaus through the edge feeder | Implemented, disabled | CONFIG + OPS | Auth-Key, licence decision (DEC-10) | Provision the abuse.ch Auth-Key file, enable one source, verify indicators and provenance. Owner guidance: operationalise existing sources first. |
| TI-2 | Configure and verify one vetted TAXII 2.1 source | Implemented, disabled | CONFIG + OPS | Vetted source, credentials | Enable one source with organisation tokens. Verify STIX validation and the cursor. |
| TI-3 | Indicator retention and purge job | Missing | NEW | DEC-12 | Indicators are never removed. Define retention, add a purge or archive job, and keep provenance for audit. |
| TI-4 | Operational verification of KEV and EPSS sync | Implemented, unverified | OPS | None | Verify the scheduled sync and per-organisation matching on the deployed system. No new features (owner decision). |
| OPS-1 | Off-site encrypted backup copy and key custody | Missing | NEW + CONFIG | DEC-14 | Define the off-site target, copy schedule and key storage, separate from the server and backup target. |
| OPS-2 | Run and record a restore drill | Tooling implemented, evidence missing | OPS | OPS-1 | Record the result, date and duration. Required before go-live. |
| OPS-3 | Define RPO and RTO | Missing | DECISION | DEC-13 | Document targets per data class. Use them to set backup frequency. |
| OPS-4 | External alert routing for worker and health failures | Missing | NEW | DEC-16 | Consume `/readyz`, worker heartbeats and backup status. Route to the on-call channel. |
| OPS-5 | Define and enforce data retention | Partial (presence only) | DECISION + NEW | DEC-12 | Define periods for alerts, audit, AI activity, chat, email events, indicators and backups. Enforce by job. |
| OPS-6 | Confirm migrations 0025 and 0026 are applied in each environment | Unverified | OPS | REP-1 | Record the applied revision per environment. |
| OPS-7 | Run the full test suite on the committed revision | Unverified | OPS | REP-1 | Include PostgreSQL-backed isolation tests and the e2e smoke test. |
| OPS-8 | Verify the Server 1 edge services are running and monitored | Unverified | OPS | None | Forwarder, bridge and feeder units. Confirm restart policy and logs. |
| OPS-9 | TLS certificate issuance and renewal procedure | Unverified | OPS | None | Document and verify renewal on Server 2 and Server 3. |
| OPS-10 | Replace CODEOWNERS placeholders and document operational ownership | Placeholder | CONFIG + DECISION | DEC-18 | Name real owners per area. Document on-call and escalation. |
| OPS-11 | Verify each worker's health, restart behaviour and logging on Server 2 | Unverified | OPS | None | Jobs, connector, NHAAI, VMS, Greenbone, backup. |

### 11.3 P2: Important

| ID | Task | Status | Class | Depends on | Description and reason |
|---|---|---|---|---|---|
| SEC-7 | Vault tests: key rotation, associated-data binding, decrypt path | Implemented, no dedicated tests | EXISTING | None | `modules/vault` has no test directory. The design is sound. Add tests. |
| SEC-8 | Verify development-only adapters are refused in production | Validators exist, tests unverified | EXISTING | None | Covers `test_adapter`, `local_test_targets`, brand `test_adapter`. |
| SEC-9 | Add test coverage for organisations, invitations and presence | No dedicated test directories | EXISTING | None | Modules `integrations`, `onboarding`, `presence`, `install`, `invitations`. |
| AI-12 | Model configuration consistency | Inconsistent | CONFIG | AI-11 | Align the default, the gateway allow-list, the setup script and the documentation (Section 7.5). |
| AI-13 | Provider path tests replacing Ollama-specific tests | Missing | NEW | AI-2 | Replace `test_ollama_backend.py` with provider-equivalent tests, including fixture responses for each error class. |
| AI-14 | Update documentation for the provider architecture | Stale | CLEANUP | AI-2 | `ARCHITECTURE.md`, `DEPLOYMENT.md`, `ENVIRONMENT_CONFIGURATION.md`. |
| AI-15 | Update UI wording and platform health probes | Partial | CLEANUP | AI-2 | `sources.tsx`, `nhai.ts`, admin and platform health probes. |
| AI-16 | Verify no prompt or completion content is logged | Unverified | OPS | AI-2 | Confirm logging uses identifiers and sizes only. |
| ASSET-1 | Test coverage for reconciliation | One test file | EXISTING | None | Add tests for merge, conflict and sync runs. |
| ASSET-2 | Verify collector and discovery settings before enabling | Disabled | OPS | Authorisation | Enabling discovery needs an authorisation (per the module). Verify the approval path. |
| BRAND-2 | Brand protection test coverage | One test file | EXISTING | None | Add tests for monitoring runs and findings. |
| CNII-1 | CNII coverage and workflow verification | One test file | EXISTING + OPS | None | 16 routes. Verify designation and authorisation workflow end to end. |
| RPT-1 | Decide on PDF report output | Missing | DECISION + NEW | DEC-8 | Reports are JSON and CSV only. The error for PDF is explicit. |
| RPT-2 | Verify dashboards and reports with live data | Implemented, unverified | OPS | None | Posture, overview and command centre. |
| TI-5 | Verify provenance is shown in the analyst workflow | Unverified | OPS | TI-1 | Source, feed run and TLP in the UI. |
| TI-6 | Verify threat actor central maintenance workflow | Implemented, unverified | OPS | DEC-11 | Owner decision: maintained centrally. Confirm the `shared` flag and approval path. |
| TI-7 | Verify IOC matching throughput under real volume | Unverified | OPS | TI-1 | Batch limit 5000 per cycle. |
| EMAIL-4 | Verify email risk scoring explainability | Implemented, unverified | OPS | None | Risk signals should be shown to the analyst. |
| WORK-1 | Connector worker backoff and failure visibility | Partial | OPS | EMAIL-1 | Verify retry and failure reporting per connector. |
| WORK-2 | Verify Greenbone feed update procedure | Undocumented | CONFIG + OPS | None | Document and test the feed update. |
| OPS-13 | Log retention and shipping | Missing | NEW | DEC-16 | Container logs rotate. No central retention. |
| OPS-14 | Secrets rotation procedure | Partial | CONFIG | None | File-based secrets have no rotation runbook. |
| OPS-15 | Web test coverage | Two test files | EXISTING | None | Add component and page tests for the high-risk pages. |
| CLN-1 | Commit the documentation decision (gitignore) | Hidden deliverable | CLEANUP | DEC-17 | See Section 10, C2. |
| CLN-2 | Correct stale documentation | Stale | CLEANUP | None | Section 3.3 and Section 10, C5 to C7. |
| CLN-3 | Retire the Server 1 NHAI worker unit or document it as fallback | Duplicate | CLEANUP | AI-10 | Section 10, C8. |
| CLN-4 | Replace placeholder integration entries or keep them explicitly "not implemented" | Partial | CLEANUP | None | Section 10, C13. |
| CLN-5 | Delete or populate `docs/AUDITREPORT.MD` | Empty | CLEANUP | None | Section 10, C3. |

### 11.4 P3: Later

| ID | Task | Status | Class | Depends on | Description and reason |
|---|---|---|---|---|---|
| TI-8 | Read-only TAXII 2.1 server | Missing (legacy had one) | NEW | DEC-9 | Publish shared intelligence to partners. Not required by the current product. |
| TI-9 | Additional intelligence providers | Missing (legacy had many) | NEW | DEC-10 | NVD, MISP, GreyNoise, AbuseIPDB, LeakIX, urlscan.io, FOFA, MaxMind, RIPEstat, Serper and others. Owner guidance: operationalise existing sources first. |
| TI-10 | KEV-to-alert correlation | Missing | NEW | DEC-11 | Deferred by owner decision (no new KEV features). Revisit only if the decision changes. |
| RPT-3 | Global search | Missing (legacy had one) | NEW | DEC-17 | Only user lookup exists. |
| SCOPE-1 | Decide whether legacy-only capabilities belong in V2 | Missing | DECISION | DEC-17 | Dark web monitoring, breach checks, social media monitoring, CNII passive sensing, intake and national view, geographic enrichment, URL scanning. |
| AI-17 | Build the AI Gateway HTTP interface and key issuance | Not built | DECISION + NEW | DEC-5 | Only needed if external callers are to use the gateway. Not needed for the worker path. |
| SOAR-LIVE | Live containment through the Wazuh adapter | Implemented, off | DECISION | DEC-6 | Owner decision: stays off. Revisit only with formal approval. |
| REP-2 | Rename feature branch and reconcile with main | Branch ahead of main | CLEANUP | REP-1 | Choose a merge strategy after commit. |
| CLN-6 | Consolidate duplicated module naming | Duplicate | CLEANUP | None | Section 10, C9. |
| CLN-7 | Move VMS worker tests into a tests folder | Misplaced | CLEANUP | None | Section 10, C10. |
| CLN-8 | Remove dev-only adapters from production modules | Guarded | CLEANUP | None | Keep, but prove the guard with tests (SEC-8). |
| CLN-9 | Remove Ollama-era environment and tests after rollback window | Pending | CLEANUP | AI-10 | Final removal step. |
| OPS-16 | Off-site log archive | Not defined | NEW | OPS-13 | Optional, after log shipping. |

**Counts:** P0: 6. P1: 40. P2: 28. P3: 13. Total: 87. Duplicates were removed and each task appears once.

Note: the register numbering uses a single list of tasks. Where a task appears under more than one area in Section 6, it is listed once here.

---

## 12. Recommended Implementation Order

**Phase 0: Stabilise (before any new feature).**
REP-1, SEC-3, OPS-6, OPS-7 (commit, run the suite, confirm migrations), then REP-2 and CLN-2 to CLN-5.

**Phase 1: Access and transport security.**
SEC-1 (MFA, after DEC-7), SEC-2, SEC-4, SEC-6, SEC-7, SEC-8.

**Phase 2: NHAAI provider migration.**
AI-1 (decision gate), then AI-2, AI-3, AI-6, AI-8, AI-7, AI-4, AI-5, AI-9, AI-11, AI-12, AI-13, then cutover and AI-10 after rollback window, then AI-14, AI-15, AI-16, CLN-9.

**Phase 3: Threat intelligence operations.**
TI-1 and TI-2 (existing sources), TI-4, TI-5, TI-7, then TI-3 (purge), then TI-6.

**Phase 4: Protection and response enablement.**
SIEM-1 (after approval), SIEM-2, CASE-1, MOD-SOAR-1 to MOD-SOAR-4, EMAIL-1, EMAIL-2, EMAIL-3, EMAIL-4, CASE-2, BRAND-1, BRAND-2, VMS-1, ASSET-1, ASSET-2, CNII-1.

**Phase 5: Operations and recovery.**
OPS-1, OPS-2, OPS-3, OPS-4, OPS-5, OPS-8, OPS-9, OPS-10, OPS-11, OPS-13, OPS-14, WORK-1, WORK-2.

**Phase 6: Product completion.**
RPT-1, RPT-2, SEC-9, OPS-15, CLN-1, CLN-3, CLN-4, CLN-6, CLN-7, CLN-8.

**Phase 7: Later.** P3 items only after the decisions in Section 13.

**Critical path:** REP-1 gates everything. AI-1 gates the migration. DEC-7 gates SEC-1. DEC-14 and DEC-13 gate OPS-1 and OPS-3.

---

## 13. Dependencies and Decisions Requiring Management Approval

| ID | Decision | Why it matters | Recommended default |
|---|---|---|---|
| DEC-1 | Which external AI provider, and under what terms | Not selected in this audit. Gates AI-1 and AI-2. | Choose after the data-processing review. |
| DEC-2 | Which data categories may leave the platform for inference | Customer log lines and asset details are sensitive even after redaction. Gates AI-3. | Allow only redacted, bounded evidence the analyst already reviewed. |
| DEC-3 | Whether Server 3 is retired or kept as fallback | Affects AI-10 and CLN-9. | Keep until the provider path is proven in production. |
| DEC-4 | Per-organisation token budget and monthly cost ceiling | Gates AI-5. | Set per plan. |
| DEC-5 | Whether external callers need the AI Gateway HTTP interface | Gates AI-17. | Not needed unless a client integration requires it. |
| DEC-6 | Approval model: automatic pre-authorised runs against "second person" wording | Conflicting documents (SEC-5, MOD-SOAR-3). | Keep pre-authorisation for the standard playbook only, and state it in the README. |
| DEC-7 | MFA approach (TOTP, WebAuthn or identity provider) | Gates SEC-1. | TOTP first, with WebAuthn later. |
| DEC-8 | Whether PDF reports are a product requirement | Gates RPT-1. | Defer unless a customer requires it. |
| DEC-9 | Whether V2 must publish a TAXII server | Gates TI-8. | Defer. |
| DEC-10 | Which additional intelligence providers, and licence terms for abuse.ch | Gates TI-1 and TI-9. | Operationalise existing sources first. |
| DEC-11 | Whether KEV-to-alert correlation is reinstated | Reverses the owner decision. | Keep deferred. |
| DEC-12 | Retention periods for alerts, audit, AI activity, chat, email events and indicators | Gates OPS-5 and TI-3. | Set per data class with legal review. |
| DEC-13 | RPO and RTO | Gates OPS-3 and backup frequency. | Set and record before go-live. |
| DEC-14 | Off-site backup location and key custody | Gates OPS-1. | Separate provider and separate custody of the key. |
| DEC-15 | Automatic email event to alert and case rules | Gates CASE-2. | Start with high and critical events, human review of cases. |
| DEC-16 | Alert routing and log retention tooling | Gates OPS-4 and OPS-13. | Choose an existing on-call tool. |
| DEC-17 | Which legacy-only capabilities belong in V2, and whether internal documents are versioned | Gates SCOPE-1, RPT-3 and CLN-1. | Explicit scope list per release. |
| DEC-18 | Real GitHub owners for CODEOWNERS | Gates OPS-10. | Name owners per area. |

**Owner actions recorded in project notes, not verifiable here:** approval of the 16-rule catalogue, Brevo key and sender, Microsoft 365 and Google Workspace app credentials, and the nginx default-server change. Each maps to SIEM-1, EMAIL-1, EMAIL-2 and SEC-3.

---

## Appendix A: Documentation Discrepancies Found

| # | Document | Statement | Actual | Severity |
|---|---|---|---|---|
| AUD-DOC-1 | `docs/public/ARCHITECTURE.md` line 15 | NHAAI worker on Server 1 | Compose service on Server 2 (`profiles: [nhaai]`). Server 1 unit exists and is disabled. | Medium |
| AUD-DOC-2 | `README.md` | Response actions always need a second person's approval | Automatic pre-authorised runs (`SOAR_POLICY.md` section 11) | High |
| AUD-DOC-3 | `docs/NOVRSOC_BRAND_EMAIL_CTI_STATUS.md` | DMARC at `/api/v1/protection/email/dmarc` | Route is `/email/dmarc-reports` (`modules/protection`) | Low |
| AUD-DOC-4 | `deploy/server3/setup-nhaai.sh` | Default model `qwen2.5:1.5b` | Config default `qwen2.5:3b` | Medium |
| AUD-DOC-5 | `deploy/server2/compose.yaml` comment | "Runs NEXT TO the database" | Consistent with Server 2; ARCHITECTURE disagrees (AUD-DOC-1) | Low |
| AUD-DOC-6 | `docs/NOVRSOC_LEGACY_REUSE_MAP.md` | Legacy source is "`C:\Users\USER\New folder`" with "identical" implementations | Not verified. That folder is not the previous repository audited here. | Medium |
| AUD-DOC-7 | `docs/NOVRSOC_BRAND_EMAIL_CTI_STATUS.md` | "KEV-to-Finding matching existing" | Confirmed (`feeds.sync_org`) | Info |
| AUD-DOC-8 | `docs/NOVRSOC_BRAND_EMAIL_CTI_STATUS.md` | Email-to-case "NOT IMPLEMENTED" | Confirmed | Info |
| AUD-DOC-9 | `docs/public/ARCHITECTURE.md` | Tenant isolation through RLS | Confirmed by tests | Info |

---

## Appendix B: Verification Log

| Check | Method | Result |
|---|---|---|
| Git state | `git status`, `git log`, `git branch` | 115 modified, 27 untracked, branch ahead of main |
| Migration chain | Parsed `revision` and `down_revision` in `packages/db/migrations/versions` | 26 files, single head `0026_client_admin_role` |
| RLS coverage | Read `test_platform_contracts.py` and `test_database_isolation.py`. Grep for `ENABLE ROW LEVEL SECURITY` (missed loop-enabled tables, so the tests were used as authority). | Test asserts RLS on every `org_id` table |
| AI provider | Grep for provider and local-model names across code, deploy and docs | Ollama only in V2. NVIDIA and Ollama in previous repository. |
| AI gateway | Read `ai_gateway/core.py`, `nhai/worker.py`, `connectors/inference.py` | In-process policy layer, no HTTP endpoints, no key store, worker calls without key |
| Approval model | Read `contracts/.../nhai.py`, `soar/automation.py`, `SOAR_POLICY.md`, `README.md` | Human-gated drafts. SOAR pre-authorised automatic runs conflict with README. |
| Threat intelligence | Read `insights/feeds.py`, `insights/engine.py`, `services/edge/threat_intel/novrsoc_ti/*`, `deploy/server1/ti-config.json.example` | Implemented as Section 8 |
| Email-to-case | Grep for email event references in `connectors/worker.py`, `ops.py`, `modules/protection` | Stored only. Manual DMARC-to-case action exists. |
| Authentication | Read `routers/auth.py`, `core/security.py`, `core/ratelimit.py`, `core/config.py`; grep for MFA terms | Lockout and bcrypt present. No MFA. Rate limit covers public groups only. |
| Vault | Read `app/vault.py` and migration 0025 | AES-256-GCM, key file, AAD binding |
| CI | Read `.github/workflows/ci.yml` | Seven job groups, committed code only, no Python dependency audit |
| Deployment | Read compose, nginx, systemd units, backup timer, env examples | Section 9 |
| Legacy comparison | Read previous repository's `backend/src/routes` and `services` listings and header comments | Section 4 |
| Test execution | None | Not run (per audit rules) |

---

*End of report. No source, configuration, infrastructure or database was changed. Implementation has not begun and awaits approval of the plan.*
