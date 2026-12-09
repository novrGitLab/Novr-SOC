# Architecture

## Components

| Component | Path | Technology | Runs on |
|---|---|---|---|
| Web app | `apps/web` | Next.js (app router), TypeScript | Server 2 |
| API | `apps/api` | FastAPI, SQLAlchemy, Pydantic v2 | Server 2 |
| Jobs worker | `apps/api/app/jobs.py` | same image as the API | Server 2 |
| Database | `packages/db` (Alembic migrations) | PostgreSQL 16 with row-level security | Server 2 |
| Shared contracts | `packages/contracts` | Pydantic models → OpenAPI and JSON Schema → generated TypeScript | build time |
| Alert forwarder | `services/edge/forwarder` | Python standard library | Server 1 |
| Threat Insights feeder | `services/edge/threat_intel` | Python standard library, TAXII 2.1 / STIX 2.1 | Server 1 |
| Response bridge | `services/edge/response_bridge` | Python standard library | Server 1 |
| NHAAI worker | `apps/api/app/nhai/worker.py` | API code; NHAAI investigation engine (NOVR INTELLIGENCE) through a provider-neutral backend; database role `novrsoc_nhai` (least privilege). Compose profile `nhaai`. | Server 2 |
| VMS worker | `services/vms-worker` | Python, own image; scanning disabled by default | Server 2 (`vms` profile, internal network to the API only) |

The jobs worker does the timed work:

- SLA escalation;
- scheduled VMS scans;
- CNII checks;
- approval expiry;
- asset linking;
- the platform heartbeat.

The browser talks only to the web origin. The web server proxies `/api/` to the API. Workers and edge services
authenticate with machine identities: tokens bound to one organization and one role, revocable, and shown once.

## Tenancy and authorization

- Every tenant table has `org_id NOT NULL` and a row-level security policy keyed on the request's active
  organization. The API's database role cannot bypass that policy.
- Permissions are checked in the API for every route. The interface hides what a role cannot do, but it is not the
  control.
- A machine caller's organization comes from its identity, never from its payload. An alert's organization comes
  from an explicit attribution (see below), never from the alert.
- Machine identity kinds and the scopes each may hold are one definition shared by the API, the operator CLI, the
  contracts and the database: `forwarder` (platform organization only), `vms_worker`, `ti_feeder`, `collector`,
  `email_gateway`, `backup_agent`.
- Cross-organization access by platform staff is explicit. It is recorded in the audit log.
- CNII monitoring needs a CNII designation for the user, as well as the permission. It also needs a recorded
  authorization for each monitored asset, checked on the server.

## Event attribution

Every security event is stored under exactly one organization, or quarantined:

| Event | Attributed by | Quarantined when |
|---|---|---|
| From a Wazuh agent | The organization that maps the agent's groups, collection groups left out. A group maps to at most one organization. | No mapped group, groups of two organizations, or only collection groups (`collection_group_only`) |
| Received by the Wazuh manager itself (agent `000`): remote syslog | The live registration of the sender address that the manager records in `location` | The sender isn't registered, or its registration is disabled |
| Received by the Wazuh manager itself: agentless check | The live registration of the host configured on the manager | Same as remote syslog |
| The manager's own logs and modules | The platform organization (`NOVRSOC_MANAGER_EVENTS=platform`): they describe NovrSOC's own infrastructure, never a client | Only with `NOVRSOC_MANAGER_EVENTS=quarantine` |

Agent `000`'s groups and name are never used, and the hostname inside a syslog message is never trusted.

A source is registered to one organization at a time, across all organizations, with an authorization reference.
Moving it to another organization retires the old registration, which keeps its history and alert links, and only
later events go to the new organization.

Wazuh's `default` group contains every newly enrolled agent, of every organization. It is a **collection group**
(`NOVRSOC_WAZUH_COLLECTION_GROUPS`).

- It never establishes ownership, and it can't be mapped.
- A mapping left from an earlier release is ignored.
- It can't be named as a SOAR response target.

An agent in both `cybernovr` and `default` therefore belongs to the organization that maps `cybernovr`. An agent only
in `default` is quarantined until it is placed in its organization's group. `python -m app.cli attribution-audit` is a
read-only report of mappings and inconsistencies.

Quarantined events are visible to platform administrators, with the unmapped groups and unattributed sources.

## Organization portals

One deployment serves the platform address and every organization portal (`<subdomain>.<portal base domain>`, with
wildcard DNS and TLS).

- **The host chooses branding only.** It selects the branding a page shows (display name, colors, raster logo) and
  restricts who may sign in there. It never grants access; row-level security and permissions do.
- **Who signs in where.** A portal admits only its organization's home members. The platform address admits staff,
  and members of organizations without an enabled portal.
- **Sessions are host-bound.** A session records the portal it was created on, and is refused (and audited) on any
  other host. Cookies are host-only. On a portal, no organization switch is possible.
- **Unknown hosts.** Nested labels, other domains, and unknown or disabled portals are refused.
- **Spoofed hosts.** In production nginx passes only its own server names, and `X-Forwarded-Host` is never trusted.
- **Invitations.** They are single use and expire. They are bound to the organization's portal, and only their SHA-256
  is stored. The token travels in the link's URL fragment. Accepting creates the account and its home membership in one
  statement, and never a second account for an existing email.
- **Server-controlled enrollment.** NovrSOC provisions each organization's agent group and creates it on the
  manager. An installer command carries an enrollment ticket: bound to the organization and an operating system,
  expiring, limited to a number of endpoints, and revocable. The installer verifies the package signature, installs the
  agent, and asks NovrSOC to register the endpoint. NovrSOC registers the agent on the manager with that group as its
  only group, and returns the agent key once. With password enrollment switched off on the manager, no shared
  password and no guessed group name can put an agent into an organization.
- **Version compatibility.** The agent version follows the manager version read from the manager. A configured
  version newer than the manager, or of another major version, is refused.
- **Abuse protection.** Every public endpoint is rate limited per client address. The counters live in PostgreSQL and
  store only a digest of the address.
- **Theme.** An organization's primary color themes its whole portal only when it reaches WCAG AA against white.
  Otherwise only its logo and name are shown.
- **Network senders.** A sender an organization registers stays disabled until NovrSOC verifies it, so no organization
  can claim another organization's device address.

## Command Center

Platform staff see every organization's alerts, assets, vulnerabilities, scans, cases, intelligence matches, NHAAI
analyses, SOAR runs and approvals, and reports in one place (`/api/v1/command`).

- **How records are read.** For each organization in scope, the API switches the transaction's organization context
  and runs the query under that organization's row-level security. It labels each row with its owner, merges, and
  restores the caller's context. Nothing is copied, and there is no database function that unions tenants.
- **Who sees what.** Platform administrators (`platform:monitor`) see every organization. Platform SOC staff see their
  assigned organizations. Each view also needs its own permission, and export needs `exports:manage`.
- **Audit.** Every view and export is audited. CSV exports neutralize spreadsheet formulas.

## VMS scan policy and enrollment

An organization authorizes scanning once, with its **scan policy**, instead of approving each endpoint. The policy
records:

- an authorization reference;
- weekly windows;
- protected networks;
- caps on targets, packet rate and concurrency.

Assets imported from monitoring are enrolled automatically only when all of these hold:

- the address is private;
- it was reported within the age limit, because dynamic addresses move;
- it is unique in the organization;
- the asset comes from a source that establishes ownership;
- the address is inside an approved scope.

Public, carrier-NAT, shared and stale addresses are listed with the reason and never scanned from telemetry. A finding
on an address shared by two assets is linked to neither.

Production scanning (`authorized_scopes`) needs a scanner placed where it has a route to the client network. That is
an explicit deployment decision (gate G-B2).

### Greenbone

Greenbone runs as a separate compose project on Server 2, with its own PostgreSQL and no published port. NovrVMS
reaches gvmd only through its GMP socket, as a dedicated Greenbone user, with a standard-library GMP client. Targets
pass the same route and protected-network checks as every other engine and are handed over as checked addresses; an
unsafe scan configuration is refused before any task exists. The API caps running scans and Greenbone tasks across
all organizations.

## Organizations

A client organization is `active`, `suspended` or `archived`:

- **Suspended:** its members can't sign in, and nobody can switch to it.
- **Archived:** it must have no Wazuh mappings and no live sources first.

The directory and the onboarding progress are computed by the database from real configuration
(`novrsoc.org_directory()`, `novrsoc.org_onboarding()`). Analysts monitor several organizations through `operations`
assignments of their one account. Switching is audited.

## Asset inventory

There is one inventory per organization (`assets`, `asset_identifiers`, `asset_services`, `asset_events`). Every
source reconciles into it:

- Wazuh agents;
- VMS targets and findings;
- email domains;
- brand-protection domains;
- CNII designations;
- manual entry.

Strong identifiers merge records: agent id, MAC address, cloud id, serial number, FQDN, domain, URL. Weak identifiers
(hostname, IP address scoped to a site) only suggest a match. A conflicting identifier is recorded as an event and
never moved silently. Alerts, VMS findings and cases link to assets.

## Security operations flow

```
Wazuh ─▶ forwarder ─▶ alerts ─▶ cases (SLA, assignment, notes) ─▶ SOAR run ─▶ approval or pre-authorization ─▶ bridge ─▶ signed receipt
                         │                                    ▲
                         └─▶ Threat Insights matches ─────────┘   NHAAI drafts (explanations, recommendations: never actions)
```

- **Correlation.** Alerts and VMS findings both point at the canonical asset. A case's page and its NHAAI evidence
  join the open findings of the assets its alerts came from; findings are shown only to callers with `vms:read`.
- **Policy-driven orchestration.** When an organization switches it on, the jobs worker considers each NEW alert:
  it computes a deterministic detection confidence, opens or joins an automation case, and starts approved playbook
  versions marked automatic. A consequential step waits for a second person. The software can let it proceed without
  one only when the organization pre-authorizes the action (not used; see `SOAR_POLICY.md` section 0), the confidence reaches its threshold, the target (from the triggering alert) is
  authorized and not protected, and the hourly automatic dispatch cap allows it. Otherwise a person approves it. Each
  step stores the exact signed request it sent; a retry re-sends the same bytes. Every decision is recorded once per
  alert and playbook.
- **Email Security events (migration 0029, not applied).** Each jobs-worker cycle, before the SOAR engine runs, an
  organization's email events with risk `high` or `critical` and status `new` become one canonical alert each
  (`app/protection/email_cases.py`): source = the provider (`microsoft_graph` or `google_workspace`), rule
  `email-high` / `email-critical`, the recipient as the user, `external_id = email-event:<id>`, and metadata only (no
  message body). Where the organization has managed cases on, the engine then applies its usual qualification with the email policy: class A, incident group
  `email-threat`, one case per recipient within 24 hours (a further threat joins and may escalate it; a recurrence within
  three days reopens it). The standard playbook runs as a dry run, as it does for every case; there is no email-specific
  SOAR engine. The case is written back to the event, which moves to `investigating`. Low, medium and informational
  events are kept and never promoted. Re-runs and duplicate deliveries create nothing twice. A failure is recorded on the
  event (attempt count and error class) and retried for up to 5 cycles. An event an analyst already opened a case for
  by hand is not promoted again.
- **KEV is evidence only.** KEV correlation creates indicators and matches; it never creates an alert, a case, a SOAR
  run or a response action. See [`CTI_PLATFORM.md`](CTI_PLATFORM.md).

SOAR rules are in [`SOAR_POLICY.md`](SOAR_POLICY.md).

## NHAAI and NovrChat

NHAAI tasks are queued in the database and processed asynchronously by the worker:

- alert triage;
- finding explanation;
- asset summary;
- case investigation assistance (with the open findings of the case's assets);
- combined analysis of an organization (aggregates of SIEM, VMS, assets, cases, Threat Insights, SOAR, remediation
  and posture) or, for platform staff with the platform organization active, of every organization in scope, each
  read under its own row-level security;
- chat answer.

Each job carries an evidence bundle built only from the organization's own records. Each output is checked against
that bundle: statements without valid citations are dropped. The model's severity is advisory and never replaces the
authoritative severity; a proposal lower than it is flagged. The output is stored as a **draft** for human review.

NovrChat answers questions with read-only, permission-checked tools over the same records. Each answer cites the
records it used. NovrChat refuses requests to act.

NHAAI readiness is read from records only: the backend setting, the worker's own heartbeat (it can write only its
own row), the queue and recent outcomes. A model under 7B parameters is labelled a limited pilot. A failed job can be
retried with evidence assembled afresh.

Administrators who hold `ai_gateway:manage` also get a read-only status page (`GET /api/v1/nhai/admin/status`, page
`/app/nhai/status`): worker and backend state, queue, metered usage (no token cap) and the external-inference gate. It is
built from records and settings. A component is shown healthy only when the worker's own recent heartbeat says so, and the
page never shows keys, prompts, completions or evidence. Inference is provider-neutral: local Ollama and NVIDIA NIM
(selected under DEC-1; adapter `app/connectors/nim.py`) are implemented, and Ollama stays the fallback
(`app/connectors/provider_policy.py` holds the registry and the retry and fallback rules; a request may fall back from an
external provider to a local one, never the reverse). NIM receives evidence only through `app/nhai/egress.py` (default
deny, with identifier masking), and nothing is approved to leave yet (DEC-2). Usage is recorded per organization in `ai_usage_events` (counts only). See
[NOVR_INTELLIGENCE.md](NOVR_INTELLIGENCE.md).

Sign-in supports TOTP two-factor authentication (secrets encrypted by the credential vault; one session-creating helper
serves both password and second-factor routes). Enforcement by role is off. Recovery is an audited, dual-control operator
procedure: [MFA_RECOVERY.md](MFA_RECOVERY.md).

Threat Insights shows, per source, what the organization actually received (last delivery, 7-day totals, TLP) and a
retention dry-run report. The feeder on Server 1 validates every source against a configuration boundary and skips an
invalid one; the API cannot see a feeder that fails before delivering. No retention purge exists.

NovrChat's team tool counts the organization's members by role. "Online" comes only from presence heartbeats that an
open, visible NovrSOC tab sends every 60 seconds; until one exists, presence is reported as not tracked.

Every AI request, result and review is written to an append-only AI activity log.

## Data honesty

A fresh installation holds only the role and permission catalogues. When a source is not connected, the interface
says so (`unconfigured`, `unavailable`, `not permitted`) instead of showing placeholder figures. Development fixtures
and test adapters label themselves and are refused outside development and test.

## Contracts

The v1 API is additive-only. `scripts/contracts/export.py` regenerates the OpenAPI and JSON Schema documents.
`scripts/contracts/compat.py` fails on any breaking change. The web app's TypeScript types are generated from the
same schema (`npm run api:types`).
