# NovrSOC platform architecture and product audit (read-only)

Date: 2026-12-24. Code audited: `main` at `d2d1031` (also what Server 2 runs). Nothing was changed: no code, schema, migration, deployment, endpoint 017, credential or test run.

**Method and limits.** Source, migrations, configuration and Git history were read. To establish facts that code cannot show, I ran *read-only* SQL counts and read non-secret setting values on Server 2 (counts, statuses, setting names/values such as the NHAI backend; no secrets, no tenant record contents beyond aggregate counts and a few private-IP/hostname *values* that collide). The screenshots referred to in the brief were **not attached to the message**, so the UI defects below are derived from the code that renders those screens; each is labelled accordingly. No test was run.

Legend: **VERIFIED** = observed in code and/or production data. **HYPOTHESIS** = inferred, needs confirmation. **RECOMMENDATION** = design proposal.

---

## 1. Executive summary

1. **There are three separate vulnerability stores plus live Wazuh counts, and the UI presents them as unrelated products.** `vms_findings` (Greenbone, nmap/nuclei, *and* Wazuh), `asset_vulnerabilities` (NovrVMS agent) and Wazuh live counts on the endpoint/asset pages. VERIFIED.
2. **Wazuh vulnerabilities are already copied into `vms_findings`** (source `wazuh_agent`) by the asset sync. In production: **21,651 findings, all `open`, 0 ever resolved, 217 not seen for >2 days**. Nothing ever closes them, and the existing verification path cannot (it only verifies findings whose `source` equals the scan activity). VERIFIED.
3. **The NovrVMS agent assesses nothing in production**: `vuln_advisories` has **0 rows** in both organizations, and `asset_vulnerabilities` is empty. It is a second, competing endpoint matching engine whose data source is empty. VERIFIED. Recommendation: reduce, don't extend (section 9).
4. **Greenbone is barely used and heavily gated.** 5 scan jobs ever (3 completed, 2 failed); all 4 approved scopes are **expired**; 0 Greenbone findings. A scan needs: platform mode, approved scope (kind/value/activities/authorization reference/validity), organization policy, per-asset enrollment evaluation, then a scan form (scope, targets, activity, method). VERIFIED.
5. **The "identifier conflict" root cause is verified**: weak identifiers (private IPs, generic hostnames) are used as org-wide unique keys, and every Wazuh sync re-appends an `identifier_conflict` event for each already-bound identifier with no de-duplication or resolution state. Production holds **2,944 conflict events from only 16 distinct identifiers**, e.g. hostname `mac` (839), `192.168.1.x` private addresses shared by 2–4 assets each. It also makes `vms_enrollments` mark hosts `shared_address`. VERIFIED. (Section 13.)
6. **NHAI is configured for NVIDIA NIM in production, but the code still carries a local Ollama fallback path, qwen defaults, and an egress gate that currently blocks most tasks.** Production allows only evidence types `alert,indicator` externally, and has no Ollama configured, so finding explanation, asset summary, chat and posture analysis jobs most likely fail closed with `external_disabled` (HYPOTHESIS for the exact job outcome; the gate logic is VERIFIED). (Section 11.)
7. **Tenant isolation is sound at the database layer**: RLS enabled with policies on all 93 org-scoped tables, application role is not superuser and cannot bypass RLS, all background jobs set `app.org_id` per organization. Gaps are defence-in-depth only (RLS not `FORCE`d; Wazuh agent identity unique per org, not globally). VERIFIED. (Section 12.)
8. **A Greenbone endpoint-agent design is partly built** (`greenbone_controllers`, component `greenbone_agent`, `agent_controller.py`, `agent_sync.py`). Production has 0 rows. It contradicts the locked architecture. Recommend removal after approval. VERIFIED.
9. **UI**: connector state pills ("Connected", "Live") are rendered from the *manager/indexer* connection, not the endpoint, which is exactly the contradiction described (section 14). The onboarding installer command is an unbounded `<pre>`.

Overall: the platform core (tenancy, auth, SOAR, SIEM ingest) is solid. The vulnerability area needs consolidation of *presentation and finding model*, not new scanners.

---

## 2. Current architecture map

```
Endpoints ──Wazuh agent──► Wazuh manager/indexer (Server 1) ──forwarder──► /soc/ingest/alerts ─► alerts ─► SOAR cases
   │   └─ NovrAgent supervisor (Win ps1 task / Linux sh)  ──► /novragent/heartbeat ─► asset_components
   └─ NovrVMS agent (python) ─► /novrvms/agent/* ─► asset_packages ─► (match vs vuln_advisories) ─► asset_vulnerabilities
                                                                       └─ remediation actions (Linux only, approval-gated)
Server 2 API ◄─ sync_wazuh (manual only) ─ reads wazuh-states-vulnerabilities-* ─► vms_findings(source=wazuh_agent)
Server 2 vms-worker ─ GMP ─► Greenbone CE (17 containers) + nmap/nuclei/subfinder/dnsx/httpx ─► /vms/worker/* ─► vms_findings(source=vuln_openvas|vuln_nuclei|ports|discovery)
NHAI worker ─► gateway ─► NVIDIA NIM (prod) | Ollama (code fallback)
```

Components: API (FastAPI, RLS Postgres), jobs worker, web (Next.js), vms-worker, vms-greenbone, connector-worker, nhai-worker, Greenbone stack, Postgres.

## 3. Current vulnerability data flows (VERIFIED)

| Flow | Producer | Store | Status model | Resolution |
|---|---|---|---|---|
| Greenbone / nuclei / nmap | vms-worker (scan job) | `vms_findings` (`source` = activity) | open → acknowledged → in_progress → fixed_pending_verification → verified; reopened/risk_accepted/false_positive | manual transition, then verified by a later *same-source* scan of that host |
| Wazuh | `sync_wazuh` → `ingest_agent_vulnerabilities` (`modules/assets/__init__.py:243`) | `vms_findings` (`source='wazuh_agent'`, key `wazuh_agent:{agent}:{cve}:{pkg}`) | same enum; ingest only sets `last_seen_at`, reopens fixed/verified | **none**: never marked "no longer detected"; verification (`modules/vms/__init__.py:687`, `source = :activity`) can never match `wazuh_agent` |
| Wazuh live counts | `vulnerability_counts` (`connectors/wazuh_live.py:276`) | none (live query) | critical/high/medium/low | n/a; returns *None* when the index has no documents, so "not scanned" and "no findings" are not distinguished |
| NovrVMS agent | agent submission | `asset_packages`, `asset_vulnerabilities`, `novrvms_assessment_*` | own enum incl. remediation | resolves by reassessment of installed version |

Wazuh sync is **manual only** in production (`jobs` shows `asset_syncs: 0` every cycle; the scheduled interval is off). So Wazuh vulnerability freshness depends on someone clicking Sync. VERIFIED.

## 4. Target architecture recommendation (RECOMMENDATION)

* **Sources (independent, never merged at record level):** `wazuh` (agent inventory-based), `greenbone` (network scan). Each keeps its own *observation* records with its own first/last seen, evidence, source IDs and its own "still detected / not detected / not assessed" state.
* **NovrVMS = the unified layer only:** a **finding** = (asset, vulnerability[CVE or source id], component/package/port). A finding has **source attributions** (≥1: wazuh, greenbone) and one lifecycle (open → remediation in progress → fixed-pending-verification → verified/closed; risk accepted; false positive).
* **Closure rule:** a finding is closed only by (a) an operator action with evidence, or (b) a *verification observation from a source that is capable of observing it* (a fresh, successful, in-scope assessment by **that** source). A source that stops reporting only changes that source's attribution to `not_detected_since <ts>`; the finding stays open while any other attribution is current or until someone verifies. This also covers "do not close because another source reports resolved".
* **Wazuh**: keep as the endpoint assessment source. **Greenbone**: keep as the network scan source. No Greenbone endpoint agent.
* **NovrVMS agent**: retire as an *assessment engine* (no advisory data, duplicates Wazuh); optionally keep as a thin remediation executor on Linux **only if** product-owner wants approval-gated package upgrades (decision D2).
* **NovrAgent**: installer + supervisor + health for Wazuh (and optionally NovrVMS remediation executor).
* **NHAI**: NVIDIA only, one central provider config, no cross-provider fallback.

## 5. Complete route / page inventory

Classification: KEEP / UPDATE / MERGE / REMOVE / INVESTIGATE. APIs are the module clients used by the page. "VMS-x" = `vmsxApi`.

### 5.1 Vulnerability, endpoint and asset area (inspected in detail)

| Route | Purpose (as built) | APIs | Data source | Problems | Decision |
|---|---|---|---|---|---|
| `/app/vms` | VMS overview: scan state, open findings, riskiest assets | VMS-x report/risk/status | `vms_findings`, scan jobs | Reports only `vms_findings` (so mostly Wazuh); excludes NovrVMS agent findings | UPDATE: unified overview |
| `/app/vms/findings` | Findings list + drawer (CVE intel, retest, NHAI explain, transitions) | VMS-x findings/finding/transition/retest/explain | `vms_findings` | Does not show source attribution clearly; no per-source status; Wazuh findings can't be retested meaningfully | UPDATE → becomes the single Findings page |
| `/app/vms/endpoint` | NovrVMS agent findings, filters, detail, history | novrvmsApi | `asset_vulnerabilities` | Second findings list for the same kind of thing; empty in production (no advisories) | MERGE into Findings (source filter) |
| `/app/vms/endpoint/reports` and `/[id]` | NovrVMS agent scan reports (new) | novrvmsApi report/packages | `novrvms_assessment_*` | Only meaningful if the NovrVMS agent is retained | INVESTIGATE (depends on D2); fold into "Assessments" |
| `/app/vms/endpoint-remediation` | Approval-gated Linux package upgrades + submission processing | novrvmsApi | `agent_commands`, remediation actions | Duplicates `/vms/remediation`; Windows unsupported | MERGE into Remediation (or REMOVE with agent) |
| `/app/vms/remediation` | Remediation tasks per finding | VMS-x remediation/updateTask | `vms_remediation_tasks` | Tracks only `vms_findings` | UPDATE (single remediation page) |
| `/app/vms/scans` | Scopes, scan request, schedules, workers | VMS-x scopes/scans/schedules/status, onboarding deviceRequests | scope/job tables | Three forms (scope, scan, schedule) + per-scan activity/method choice; expired scopes block everything | UPDATE → "Run assessment" (assets/ranges + default profile) |
| `/app/vms/policy` | Scan policy and enrollment (windows, protected networks, rate limits, auto-enroll evaluation) | VMS-x policy/enrollments | `vms_scan_policies`, `vms_enrollments` | 12+ fields; auto-enrollment hides assets behind `outside_scope`/`shared_address` | MERGE into one scan-settings drawer; keep protected networks + authorization |
| `/app/vms/risk` | Risk prioritisation view | VMS-x risk | `vms_findings` | Overlaps VMS overview | MERGE into overview |
| `/app/vms/reports` | Vulnerability reporting and audit trail | VMS-x report/audit | `vms_findings`, audit | Overlaps `/app/reports` and `/vms/endpoint/reports` | MERGE (reports under Reports; audit tab) |
| `/app/vms/surface` | Attack surface: exposure + services | assetsApi.list, VMS-x services | assets, `asset_services` | Fine; services come from nmap scans | KEEP (as an Overview/Assets tab) |
| `/app/endpoints` and `/[agentId]` | Wazuh endpoint inventory and detail (health, OS, vuln counts, SCA) | endpointsApi | Wazuh manager/indexer (live) | Status model defects (section 14); not linked to Asset page | MERGE into Asset detail (one asset/endpoint page) |
| `/app/assets` and `/[id]` | Canonical asset inventory/detail incl. coverage, VMS findings next to Wazuh detection | assetsApi, novrvms | assets + components | Shows Wazuh live counts *and* VMS findings (same CVEs counted twice since Wazuh findings are copied); conflicts list is event-flood | KEEP + UPDATE |
| `/app/assets/collectors` | Collector and discovery settings | assetsApi | collectors | Network discovery / cloud inventory are "configuration only" (not executed) | INVESTIGATE (REMOVE the non-executing kinds) |
| `/app/onboarding` | Installer commands, device link, syslog sources, progress | onboardingApi, sourcesApi | tickets, components | Full multi-line installer in an unbounded `<pre>`; metrics and sync schedule presentation | UPDATE |
| `/app/integrations` | Source/connector status | msspApi | connectors | Overlaps `/admin/health`, `/admin/agent-groups` | MERGE |
| `/app/admin/agent-groups` | Wazuh group → organization mapping | admin | `wazuh_group_mappings` | Operator-only config page | KEEP (admin) |
| `/app/sites`, `/sites/[id]` | "Phase 2 integration example" | sites api | `sites` | Header says it is a Phase-2 example; sites are real data (network CIDRs used for IP site keys) but page is not in nav | INVESTIGATE (likely MERGE into Assets/Settings) |

### 5.2 Everything else (from page headers; not deeply audited)

| Route | Purpose | Decision |
|---|---|---|
| `/app` | Executive overview | KEEP |
| `/app/posture` | Control areas, SCA compliance, gaps | KEEP |
| `/app/reports`, `/[id]` | Reporting centre | KEEP (absorb VMS reports) |
| `/app/command` | Platform-staff cross-org command centre | KEEP |
| `/app/alerts`, `/[id]` | SIEM alerts, triage, promote to case | KEEP (separate from vulnerabilities) |
| `/app/cases`, `/[id]`, `/playbooks`, `/sla`, `/handover` | SOAR case management | KEEP; fold Playbooks/SLA/Handover under SOAR tabs (MERGE) |
| `/app/soar` (+ `ai`, `approvals`, `automation`, `policy`, `rules`, `runs`, `runs/[id]`) | SOAR operations | KEEP |
| `/app/insights` (+ `actors`, `advisories`, `cves`, `sources`) | Threat intelligence | KEEP; the CVE intel page should be reachable from a finding |
| `/app/nhai`, `/nhai/status`, `/app/chat` | NHAI analysis, admin status, NovrChat | KEEP; UPDATE provider display |
| `/app/cnii` (+ `authorizations`, `designations`), `/email`, `/brand` | Protection modules | KEEP |
| `/app/recovery` | Data-loss recovery | KEEP |
| `/app/admin` (+ `organizations/[id]`, `users`, `billing`, `analytics`, `exports`, `health`), `/audit`, `/account` | Administration | KEEP; `/admin/billing` INVESTIGATE (no payment provider) |
| Public: `/`, `about`, `platform`, `solutions`, `secops`, `vms`, `cnii`, `grc`, `ti`, `cert-csirt`, `regulators`, `integrations`, `trust`, `contact`, `privacy`, `terms`, `login`, `invite` | Marketing/auth | KEEP; marketing `/vms` and `/integrations` copy must be updated to the final architecture |

## 6. Recommended navigation (RECOMMENDATION)

```
Workspace:        Overview · Posture · Reports · Command Center
Security ops:     Alerts · Cases · SOAR (tabs: runs, approvals, automation, policy, rules, playbooks, SLA, handover, AI activity)
Vulnerability management (ONE module):
                  Overview (risk + attack surface)
                  Findings (unified: source filter wazuh/greenbone, asset, severity, status, search)
                  Assessments (history/reports of Wazuh syncs and Greenbone scans)
                  Run assessment (authorised assets/ranges → default profile → run)
                  Remediation
Threat intel:     Insights · Actors · Advisories · CVEs · Sources
Protection:       CNII · Email · Brand
Assets:           Asset inventory (asset page = endpoint, components, findings, alerts) · Sites
Integrations & onboarding: Onboarding (NovrAgent) · Integrations (health) · Collectors (executing kinds only)
Assistant:        NHAI analysis · NovrChat
Administration:   Organizations · Users · Billing* · Exports · Platform health · Audit · Agent groups
```
Removed from sidebar: `Endpoint vulnerabilities`, `Endpoint scan reports`, `Endpoint remediation`, `Scans and schedules`, `Scan policy and enrollment`, `Risk prioritization`, `Reporting and audit`, `Endpoints` (folded in).

---

## 7. Wazuh integration findings

| # | Severity | Finding | Evidence | Recommendation | Risk |
|---|---|---|---|---|---|
| W1 | High | Wazuh findings never leave `open`; no "no longer detected" state | `ingest_agent_vulnerabilities` only upserts; production 21,651 open, 217 unseen >2 days; verification limited to `source = :activity` (`modules/vms/__init__.py:687`) | Per-source observation records with `last_observed_at`/`not_detected_since`; closure per section 4 | Medium (data model) |
| W2 | High | Manual-only sync ⇒ stale Wazuh data and status | `asset_syncs: 0` in every jobs cycle; scheduled sync off | Enable scheduled sync (interval per org) or event-driven ingest | Low |
| W3 | Medium | `vulnerability_counts` returns `None` for "no documents", so *not assessed* ≈ *no findings* | `connectors/wazuh_live.py:283` | Return explicit `no_data` vs `zero` using index/agent state | Low |
| W4 | Medium | Wazuh data counted twice on the asset page (live counts + copied VMS findings) | `modules/assets/__init__.py:46` comment says "never merged", yet copies are stored in `vms_findings` | One presentation; show source attribution | Low |
| W5 | Medium | Finding key `wazuh_agent:{agent}:{cve}:{pkg}` ties a finding to the agent id; re-enrolment (new agent id) creates new findings and orphans the old | key construction in `ingest_agent_vulnerabilities` | Key on asset + vulnerability + package; agent id as attribution | Medium |
| W6 | Low | 11 of 13 `wazuh_agent` assets have no `asset_components` row (legacy), so they have no component status | DB: "assets lacking component row: 11" | Backfill components during sync (idempotent) | Low |
| W7 | Info | Wazuh agent ids are unique per org, not globally (`asset_components_agent` index keyed by `org_id`) | migration 0031 | Add a global uniqueness check at group-mapping time (defence in depth) | Low |

What Wazuh offers (VERIFIED from the query fields): per agent: CVE id, severity, base score, description, package name/version, `detected_at`. Displayed today: counts per severity on the endpoint page; findings (copied) in VMS.

## 8. Greenbone integration findings

| # | Severity | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G1 | High | Too many gates before a scan | `create_scan` requires platform mode, scope (kind/value/activity/ref/validity), org policy enabled, target allowed + not protected, per-asset enrollment; 3 forms on `/vms/scans` + 12-field policy form | Collapse to: authorised assets/ranges (one standing authorisation, kept and audited) → default profile → run. Keep: protected networks, private-range rules, rate limits, audit. |
| G2 | High | Scopes expire and silently block scanning | 4 scopes, 0 valid; 5 jobs ever; 9 of 14 assets `outside_scope` | Standing authorisation with renewal reminders, not per-scope expiry blocking the run button |
| G3 | Medium | Multiple scan engines beside Greenbone: nmap (`ports`), nuclei (`vuln_nuclei`), subfinder/dnsx/httpx (`discovery`) | `KIND_TOOLS` in `services/vms-worker/worker.py:1013` | Keep Greenbone for vulnerabilities; decide per tool: discovery/ports may stay as asset discovery; **nuclei competes with Greenbone** → retire (D4) |
| G4 | Medium | Findings from Greenbone and Wazuh share one table with `source` as the only differentiator; verification is source-scoped (good) but no cross-source model | see section 3 | Section 4 model |
| G5 | Medium | Host/asset matching relies on address; shared private addresses mark assets `shared_address` | `vms_enrollments`: 2 shared_address, 1 stale, 1 no_address | Match on asset identity (hardware/agent/hostname+site) first; address last |
| G6 | Low | Greenbone Agent Controller scaffolding exists (not wanted) | `services/vms-worker/agent_controller.py`, `agent_sync.py`, table `greenbone_controllers`, component `greenbone_agent`; 0 rows | REMOVE after approval (D3) |
| G7 | Info | Connector health/failure handling is thorough (health_report, GMP session errors, redaction) | `worker.py` `health_report`, `gvm_problem` | KEEP |

## 9. NovrVMS assessment

* **Retained (VERIFIED value):** tenancy-safe finding lifecycle, remediation tasks, CVE intelligence join (EPSS/KEV), priority formula, audit trail, retest/verification concept, NHAI explanation, reporting UI.
* **Redundant / competing:** the agent-side *matching engine* (`app/novrvms/matching.py`, `osv.py`, `versions.py`, advisory import) duplicates Wazuh's vulnerability detector and has **no advisory data in production** (0 rows). Its inventory (43 packages from the canary) is stored but never yields findings.
* **Recommendation (RECOMMENDATION, needs approval):** *Reduce* the NovrVMS agent to either (a) nothing, or (b) a Linux-only, approval-gated **remediation executor** for findings that originate from Wazuh/Greenbone. Retire advisory import, matching, per-agent assessments, the Windows agent and the endpoint scan report UI built last week (the reporting concepts — outcome/coverage/comparison — should be re-used for Wazuh/Greenbone assessments).
* **Cost of this decision:** last week's NovrVMS reporting work (migration 0033, report pages) would be partly repurposed. This is the largest product decision (D2).

## 10. NovrAgent assessment

* **Strong (VERIFIED):** per-organization installer with signed-MSI check, manifest SHA-256, existing-Wazuh detection/upgrade/no-downgrade; device credential (SHA-256 stored, `novragent_device_org`); Windows supervisor (tasks, bounded recovery, ACLs) and Linux supervisor; 40 Windows runtime checks; independent component states.
* **Gaps:** (a) Windows tasks are scheduled tasks, not services (documented); (b) there is **no upgrade channel** for the supervisor from the server except re-running the installer; (c) the supervisor reports Wazuh as a service state only — endpoint "online" must come from the Wazuh manager keepalive (section 14); (d) macOS has installer support but no supervisor; (e) `greenbone_agent` component/status exists in the contracts and coverage logic; (f) 11 of 13 assets are missing component rows (W6).
* **Target:** one installer, one supervisor, components = {wazuh, optional novrvms-remediation}. Remove `greenbone_agent` everywhere. HYPOTHESIS: Windows service host is not needed if the task model passes owner acceptance.

## 11. NVIDIA / NHAI provider inventory

**Central configuration today:** `app/core/config.py` (`nhai_backend` ∈ unconfigured|test_adapter|ollama|nim; `nhai_model` default `qwen2.5:3b`; `nhai_nim_*`; `nhai_external_*`), `app/connectors/nim.py` (NIM adapter; default base URL `https://integrate.api.nvidia.com/v1`; default model `nvidia/nemotron-3.5-bolt-e4b`, flagged "not verified against the catalogue"), `app/connectors/provider_policy.py` (registry `ollama` local, `nim` external, `test_adapter`), `app/ai_gateway/core.py` (lanes with allow-listed models **qwen3:4b, qwen2.5:3b**), `app/nhai/worker.py` (`_nim_backend`: NIM primary + optional Ollama fallback), `app/nhai/egress.py` (external-evidence gate).

**Production (VERIFIED, non-secret values):** `NOVRSOC_NHAI_BACKEND=nim`, `NP_LLM_BASE_URL=https://integrate.api.nvidia.com/v1`, `NP_BULK_MODEL=nvidia/nemotron-3.5-bolt-e4b`, `EXTERNAL_PROVIDER_ENABLED=true`, `EXTERNAL_ALLOWED_REF_TYPES=alert,indicator`; NIM API key file present; **no Ollama URL set**.

| Call point | File / function | Provider · model | Purpose | Fallback | State |
|---|---|---|---|---|---|
| NHAI job execution (all tasks) | `nhai/worker.py:242` `gateway.generate(... Lane.SECURITY_ANALYSIS ...)` | NIM · `nvidia/nemotron-3.5-bolt-e4b` | executes queued jobs | `PolicyBackend` → Ollama only if configured (not in prod) | Active |
| Task `alert_explanation`, `investigation_assistance`, `case_note_draft`, `behavioural_insight_summary` | `modules/nhai/__init__.py` routes → `queue_job` | via worker | analyst assist | as above | Active (alerts/indicators allowed externally) |
| Task `finding_explanation` | `modules/nhai/__init__.py` (UI: VMS findings "Explain") | via worker | VMS finding explanation | as above | Active in code; **likely `external_disabled` in prod** (ref type not allowed) – HYPOTHESIS |
| Task `asset_summary` | `modules/nhai/__init__.py:447` | via worker | asset summary | as above | same as above |
| Task `chat_answer` | `modules/chat/__init__.py:453` `queue_job` | via worker | NovrChat prose | as above | same as above |
| Task `posture_analysis` | `nhai/posture.py` | via worker | org-wide combined analysis | as above | same as above |
| SOAR system job | `modules/soar/__init__.py:711` `queue_system_job` + `case_bundle` | via worker | SOAR case note draft | as above | Active |
| Diagnostics | `nhai/diagnose.py:103` | configured backend | latency/health probe | none | Admin tool |
| Embeddings / reranking | — | — | — | — | **None exist** (VERIFIED by search) |
| Other providers | — | OpenAI/Anthropic/Gemini/etc. | — | — | **None found** in code |

Findings:

| # | Severity | Finding | Recommendation |
|---|---|---|---|
| A1 | High | Local Ollama fallback path remains (`_nim_backend`, `OllamaBackend`, `provider_policy.fallback_allowed`, config `ollama`) — the code, not production, can switch provider on NIM failure | Remove Ollama backend, `nhai_model`, `num_ctx/num_thread`, qwen lane allow-lists; fail with an explicit `provider_unavailable` error |
| A2 | High | Egress allow-list `alert,indicator` blocks finding/asset/chat/posture jobs in prod | Product decision D5: which evidence types may reach NVIDIA (with the redaction already built) |
| A3 | Medium | Gateway lane allow-lists contain only qwen models (`ai_gateway/core.py:32-34`); the NIM model passes only because the worker builds a policy with `allowed_models=[model]` | Single provider/model routing table (task → model), with NVIDIA model ids |
| A4 | Medium | Possible display mismatch: `modules/nhai/__init__.py:264,374` reports `settings.nhai_model` (default `qwen2.5:3b`) as the model when configured — may show qwen while NIM runs nemotron | HYPOTHESIS: confirm on NHAAI status page; fix to read the NIM model |
| A5 | Medium | Default NIM model id is documented as unverified against the NVIDIA catalogue | Verify/replace with an approved catalogue model |
| A6 | Low | Naming inconsistency: "NHAI", "NHAAI", "NovrChat", "NOVR INTELLIGENCE" | Pick one name in UI and contracts |

Deterministic logic (VERIFIED independent of LLMs): version matching, severity/risk formula, priority, scan verification, SOAR rules. Keep.

## 12. Multi-tenancy findings

| # | Severity | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| T1 | Info (strong) | RLS enabled on all 93 org-scoped tables, each with ≥1 policy; app role `novrsoc_app` has no BYPASSRLS | live `pg_class`/`pg_policy` query | KEEP; keep the DB-isolation CI test |
| T2 | Low | None of the tables use `FORCE ROW LEVEL SECURITY` (owner bypass) | live query | Add `FORCE` for tenant tables (owner is only used by migrations) |
| T3 | Low | Cross-tenant identifier uniqueness is org-scoped: the same Wazuh agent id can be bound by two orgs if group mappings overlap | index `asset_components_agent` (migration 0031) | Enforce one agent id → one org at mapping/sync time; log and quarantine otherwise |
| T4 | Info | 17 non-tenant tables (users, sessions, orgs, billing plans…) rely on SECURITY DEFINER functions with fixed `search_path` for cross-tenant needs (e.g. `jobs_org_ids`, `novragent_device_org`) | live query | KEEP; review function list when adding any new one |
| T5 | Info | Background jobs consistently call `set_config('app.org_id')` per organization and isolate failures per org | `jobs.py` | KEEP |
| T6 | Info | `vuln_advisories` is org-scoped (0 rows in both orgs) so every org would need its own advisory import | DB | Moot if matching engine is retired |
| T7 | Hypothesis | Org-switch cached state in the web client was not exercised | no runtime test in this audit | Add a UI test for switching orgs while a detail drawer is open |

No cross-organization leakage was found. (Static + live metadata audit only; no penetration test.)

## 13. Identifier conflict: root cause (VERIFIED)

**Data (org#1, 14 assets, 13 Wazuh agents):** 2,944 `identifier_conflict` events, 16 distinct identifiers, 9 assets involved, +58–139 new events per day. Top: hostname `mac` ×839 (1 asset), IP `172.20.10.13` ×564, `192.168.1.2…7` ×78–298 each across 2–4 assets. No `identity_conflicts` rows (the newer NovrAgent identity path) — the flood is all from the older **asset reconcile** path.

**Mechanism (`assets/reconcile.py`):**
1. `asset_identifiers` is `UNIQUE (org_id, kind, value, site_key)` (0012). `ip` identifiers get `site_key` of the matching *site* (CIDR) or `''` if no site exists (`_site_key`). In this org there are no sites for these networks, so `192.168.1.5` from different physical networks gets the *same* key.
2. `hostname`/`ip` are classified **WEAK** (`reconcile.py:28`), yet they are still stored as org-wide unique identifiers. A generic hostname (`mac`) or a home/SMB private IP legitimately appears on different devices.
3. For each sync observation, an identifier already bound to a *different* asset takes the `else` branch (`reconcile.py:200-205`): `out.conflicts += 1` and `_event(..., "identifier_conflict", ...)` — **an append-only event on every sync, never de-duplicated and never resolved** (the Conflicts API just lists the latest 200 events, `modules/assets/__init__.py` `/conflicts`).
4. Side effects: the conflict list is noise; `vms_enrollments` marks hosts `shared_address`; coverage and findings can attach to the wrong asset when an IP is reused.

**Not the cause:** tenant boundaries (uniqueness is per org), device credentials, Greenbone host ids (0 Greenbone data), NovrAgent device ids (unique per credential). Wazuh agent ids are *strong* identifiers and are consistent.

**Identifier ownership recommendation:**
| Identifier | Owner/authority | Scope | Role |
|---|---|---|---|
| `asset.id` | NovrSOC | global UUID, org-bound by RLS | the only cross-source key |
| `novragent_device` / `hardware_uuid` / `serial` | NovrAgent enrolment | org | strong identity |
| `wazuh_agent` (+ manager ref) | Wazuh manager | org (+ enforce global uniqueness) | strong, component identity |
| Greenbone host/target/report ids | Greenbone | org, stored on observations | attribution only, never asset identity |
| `mac` | observation | org | medium |
| `ip` | observation (`asset_ip_observations`, time-bounded) | site-scoped | *evidence*, not a unique key |
| `hostname` | observation | site-scoped | evidence, not a unique key |
Make weak identifiers non-unique observations with `first/last seen`; keep a single dedup'd conflict record per (identifier, assets) with status/resolution; stop appending events for known conflicts.

## 14. UI/UX defects

Status: derived from code; screenshots were not attached. HYPOTHESIS where I say "likely".

| # | Where | Defect | Evidence | Fix |
|---|---|---|---|---|
| U1 | `/app/endpoints/[agentId]` | Pills labelled "Connected"/"Live" describe the **manager/indexer connection**, not the endpoint. The SCA pill reuses the *manager* state, so SCA shows "Connected" even when the agent is disconnected. | `SOURCE_STATE.connected → 'Connected'` (`foundation/ui/sources.tsx`); `ScaSummary(source=manager_state)` (`modules/endpoints/__init__.py:178`) | Separate the model (below); pills only for the data source's own last successful collection |
| U2 | same | "Vulnerability connector connected but no data": when the index has no documents the API returns `source=indexer_state` (still `connected`) with a note; UI shows "Connected" pill and four blank KPI cards | `modules/endpoints/__init__.py:171-173` | State `no_data` / `not_assessed` distinct from `connected` and `0` |
| U3 | same | Header (`SourceBanner`) renders nothing when connected, so "source connected" is the only status in the header while the agent can be disconnected (the contradiction in the brief) | `SourceBanner` returns null when `connected` | Header shows endpoint online/offline + last keepalive first |
| U4 | same | No data-freshness indicators for vulnerabilities or SCA (SCA has `scanned_at`, vulnerabilities none) | page code | Show "last collected" per section; mark stale after threshold |
| U5 | `/app/onboarding` | Generated installer command in an unbounded `<pre className="whitespace-pre-wrap break-all">` plus the full ticket table | `onboarding/page.tsx:133` | Collapsed command (copy button + "show command"), fixed max-height, one-line summary |
| U6 | `/app/vms/scans`, `/vms/policy` | Many inline forms in flex-wrap rows (4+ fields each) | `scans/page.tsx:91-146`, `policy/page.tsx:123-146` | Single "Run assessment" flow; policy into a drawer |
| U7 | `/app/assets` | Conflicts panel lists event spam | root cause section 13 | After fix, one row per conflict |
| U8 | Navigation | 11 items in the VMS group; 4 near-duplicates (Findings/Endpoint vulnerabilities, Remediation/Endpoint remediation, Reports ×2) | `foundation/navigation.ts` | Section 6 |
| U9 | General | `html2canvas` and `jspdf` dependencies are not imported anywhere under `src` | grep | Remove or use for the planned PDF export |
| U10 | Terminology | NHAI / NHAAI / NOVR INTELLIGENCE / NovrChat; "Endpoint" vs "Agent" vs "Asset" | pages | Glossary |

**Recommended status model** (endpoint page, per asset):
1. *Endpoint online* — from Wazuh manager keepalive only (`active | disconnected | never_connected | pending | missing`), plus last keepalive time.
2. *Components* — NovrAgent supervisor, Wazuh service, (remediation executor): installed / running / version, reported by the supervisor, labelled "reported by endpoint, as of <time>".
3. *Collectors* (not shown as endpoint health) — manager API, indexer: connected/disconnected with timestamp.
4. *Data freshness* — per dataset (vulnerabilities, SCA, inventory): last successful collection, row count, stale flag.
5. *Assessment state* — per source: not assessed / assessed (n findings) / failed / stale.
A connector label must never be used to imply the endpoint is online.

General overflow/clipping/modal-sizing checks need a browser pass; not done here (INVESTIGATE with screenshots / Playwright after approval).

## 15. Code duplication and obsolete functionality

Classification: risk (L/M/H) and dependency.

| Item | Why | Risk | Depends on |
|---|---|---|---|
| Greenbone Agent Controller: `agent_controller.py`, `agent_sync.py`, `greenbone_controllers`, `greenbone_agent` in `asset_components`/contracts/coverage UI | Not part of target architecture; 0 data | L (no data) | migration to drop CHECK values/table; contracts; `EndpointCoverage.tsx` |
| NovrVMS advisory matching: `novrvms/matching.py`, `osv.py`, `versions.py`, advisory import API, `vuln_advisories`, `asset_vulnerabilities*`, `novrvms_assessment_*` | Competes with Wazuh; no data | M (just released; remediation path) | D2 |
| NovrVMS agent Windows installers/supervisor | If agent retired/reduced | M | D2; canary 017 has it |
| nuclei engine (`vuln_nuclei`) | Competes with Greenbone | M | D4 |
| Ollama backend/fallback + qwen defaults/allow-lists | Policy: NVIDIA only | M | D5; tests |
| `test_adapter` NHAI backend | Dev/test only; keep behind env guard | L | — |
| Collectors `network_discovery`, `cloud_inventory` | "configuration only; not executed" | L | UI/API |
| `/app/sites` "Phase 2 example" page | Likely vestigial | L | check if sites management is elsewhere |
| `html2canvas`, `jspdf` | Unused | L | none |
| Duplicate API surfaces: `/endpoints` (Wazuh) vs `/assets` vs `/novragent` vs `/onboarding` status; `/vms/remediation` vs `/novrvms/remediation`; `/vms/findings` vs `/novrvms/vulnerabilities` | Same concepts, three APIs | M | frontend consolidation |
| Scheduled sync disabled flag (`asset_sync_interval_minutes=0`) + manual Sync button | In practice stale data | L | W2 |
| Migrations conflicting with target: 0031 (`greenbone_controllers`, `greenbone_agent`), 0032 (NovrVMS tables), 0033 (report tables) | Forward-only fixes preferred over rewriting history | M | add a new migration that drops/renames; never edit applied ones |

## 16. Proposed database and API changes (RECOMMENDATION)

DB (new forward migrations):
* `finding_sources` (finding_id, source, source_ref, first_observed, last_observed, not_detected_since, state) + unified `findings` key (asset, vulnerability, component); migrate `vms_findings` rows (source attribution) and optionally `asset_vulnerabilities`.
* `assessment_runs` (source: wazuh_sync | greenbone_scan, started/finished/outcome/coverage/warnings) replacing separate Wazuh-sync-run and scan-job and NovrVMS assessment histories in the UI.
* `asset_identifiers`: drop uniqueness for `ip`/`hostname` (keep for strong kinds); add `identity_conflicts` dedup (unique open conflict per identifier+assets) and stop `identifier_conflict` events for known conflicts.
* `scan_authorizations` (standing, org-level; replaces per-scope expiry gating) while keeping protected networks.
* Drop `greenbone_controllers`; remove `greenbone_agent` from CHECKs; (later) drop NovrVMS matching tables.
* `FORCE ROW LEVEL SECURITY` on tenant tables.
API:
* `GET /vms/findings` (unified, `source`, `asset_id`, …), `GET /vms/assessments`, `POST /vms/assessments` (assets/ranges + profile), `GET /assets/{id}/status` (the status model of section 14).
* Wazuh ingest: per-source observation updates + not-detected marking; scheduled sync.
* Deprecate `/novrvms/*` operator routes (keep agent routes only while agents are deployed).
* NHAI: single provider routing config, explicit provider errors.

## 17. Implementation sequence (RECOMMENDATION)

0. Approvals (section 19). Freeze new features.
1. **Quick safe fixes (no model change):** conflict-event de-duplication; enable scheduled Wazuh sync; status-model labels on the endpoint page; onboarding command collapse; remove unused deps.
2. **Identity:** weak-identifier model, site-scoped IP/hostname, one open conflict per pair; backfill components (W6); collapse existing 2,944 events into conflict records.
3. **Unified findings model + Wazuh source attribution** (W1, W5): migrate `vms_findings`; "not detected since"; closure rules; verification by capable source.
4. **Greenbone simplification:** standing authorisation + default profile + single "Run assessment"; retire nuclei; remove Agent Controller.
5. **UI consolidation:** navigation, unified Findings/Assessments/Remediation/Overview, asset page as the endpoint page.
6. **NovrVMS agent decision applied** (retire/reduce), canary 017 migrated deliberately (never re-enrolled).
7. **NHAI:** NVIDIA-only routing, remove Ollama, resolve egress policy, correct model display.
8. **Full test pass and release** (single regression, per your sequence).

## 18. Risks and migration considerations

* Data volume: 21,651 Wazuh findings need an idempotent, resumable backfill; keep `vms_findings` readable until cut-over.
* The NovrVMS reporting code released this week is partly superseded; decide before further investment (D2).
* Closing/"not detected" semantics change what SLAs and dashboards count; communicate to analysts.
* Dropping uniqueness on `ip`/`hostname` changes reconcile behaviour; needs a staged rollout with a dry-run report of re-matching.
* Canary endpoint 017: preserve identity throughout (no re-enrol); Windows agent changes only with explicit approval.
* Migrations are forward-only on production; every destructive step needs a verified backup (the current backup process exists and works).
* NHAI egress is a data-protection decision, not an engineering one (D5).

## 19. Decisions requiring product-owner approval

* **D1.** Adopt the unified finding model with per-source attributions and the closure rules in section 4.
* **D2.** NovrVMS agent: (a) retire entirely, (b) keep as Linux-only approval-gated remediation executor, or (c) keep as is. Recommendation: (b).
* **D3.** Remove the Greenbone Agent Controller scaffolding and the `greenbone_agent` component.
* **D4.** Retire the nuclei scan activity; keep nmap/discovery as asset discovery, or retire too?
* **D5.** NHAI: confirm NVIDIA-only (remove Ollama), choose the NVIDIA model catalogue entries per task, and decide which evidence types may leave the platform (findings, assets, chat, posture).
* **D6.** Scanning authorisation model: one standing org authorisation + protected networks (recommended) vs per-scope approvals.
* **D7.** Merge `/endpoints` into the asset page; fold SOAR sub-pages under SOAR tabs.
* **D8.** Enable scheduled Wazuh sync, and choose the interval.
* **D9.** Fate of `/app/sites`, `/admin/billing` (no payment provider) and non-executing collectors.
* **D10.** Windows: keep scheduled tasks or invest in a signed service host.

---

### Appendix: evidence references

* Wazuh → VMS copy: `apps/api/app/modules/assets/__init__.py:243-290`; indexer query `apps/api/app/connectors/wazuh_live.py:276-320`.
* Verification scoping: `apps/api/app/modules/vms/__init__.py:685-690`.
* Scan gating: `apps/api/app/modules/vms/__init__.py:165-352`; frontend forms `apps/web/src/app/(app)/app/vms/scans/page.tsx:91-146`, `vms/policy/page.tsx:123-146`.
* Greenbone controller scaffolding: `services/vms-worker/agent_controller.py`, `agent_sync.py`; `packages/db/migrations/versions/0031_novragent_components.py`.
* Identifier conflicts: `apps/api/app/assets/reconcile.py:27-28, 95-110, 185-205`; schema `0012_asset_inventory.py:82-93`.
* Endpoint status model: `apps/api/app/modules/endpoints/__init__.py:152-183`; `apps/web/src/foundation/ui/sources.tsx:11-26`; `apps/web/src/app/(app)/app/endpoints/[agentId]/page.tsx`.
* NHAI: `apps/api/app/nhai/worker.py:104-140, 242`; `connectors/provider_policy.py:30-75`; `connectors/nim.py`; `ai_gateway/core.py:30-40`; `core/config.py:46-70`.
* Production measurements (read-only, 2026-12-24): findings by source/status, conflict events, RLS metadata, scope/job counts, NHAI settings.
