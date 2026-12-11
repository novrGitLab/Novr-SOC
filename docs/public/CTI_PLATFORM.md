# CTI platform: threat actors, advisories, sources and ingestion

This guide covers the Threat Intelligence workspace in NovrSOC V2: what is stored, who can change it, how sources are
catalogued and ingested, and the KEV policy. It describes the code in this repository. **None of it is deployed:** it
needs migration `0029_cti_sources_email`, which, like `0027` and `0028`, has not been applied anywhere (see
[DEPLOYMENT.md](DEPLOYMENT.md), section 5a).

Pages (all under **NHAAI threat intelligence**): Threat Insights, Threat actors, Threat advisories, CVE intelligence,
Intelligence sources. API prefix: `/api/v1/insights`. Permissions: `intel:read` to read, `intel:manage` to change.

## Tenancy

Every CTI table has row-level security keyed on the active organization (`novrsoc.app_org()`). A customer never reads
another organization's indicators, matches, advisories, sources, actor links or history.

Provider-managed intelligence is separate from tenant intelligence. NovrSOC operators keep central records in the
**platform organization**. A platform record marked `shared` can be read by every organization but not changed by them:

| Record | Central (platform, `shared`) | Tenant-owned |
|---|---|---|
| Threat actor profile | Yes. Maintained by NovrSOC operators only. | Operators may also keep a profile inside one client organization. Client staff cannot create or edit profiles. |
| Advisory | Yes, and **TLP clear or green only** (a database check). | Yes. Any `intel:manage` user of the organization. Never visible to another organization. |
| Indicator, match, STIX object, feed run, source | No. | Yes. |
| Actor and advisory history (`ti_revisions`) | Kept in the platform organization. | Kept in the organization. |

Only the platform organization can share. A `shared` flag on a client organization's row has no effect: the shared-read
policy only matches rows of the platform organization.

## Data model

| Table | Holds | Notes |
|---|---|---|
| `ti_threat_actors` (0014, 0025) | Name, aliases, attribution (`verified` needs a cited source; `unknown` has confidence 0), confidence, description, motivations, sectors, regions, ATT&CK techniques, first and last seen, sources, STIX id | Nothing is pre-loaded. NovrSOC never names an actor on its own. |
| `ti_actor_links` | Actor to indicator, CVE, case, alert or asset, `verified` or `suspected`, with a rationale | A verified link needs a verified actor. An actor is "observed in this organization" only through a verified link to the organization's own alert, case or asset. |
| `ti_advisories` (0029) | Reference, title, publisher, source, published and modified dates, severity, confidence, CVEs, affected products, description, analyst notes, external references, TLP, STIX report id, status (`active` / `withdrawn`), revision | Unique per organization, publisher and reference. |
| `ti_advisory_links` (0029) | Advisory to indicator or threat actor, with a rationale | Only records visible in the organization can be linked. |
| `ti_revisions` (0029) | One content snapshot with SHA-256 for every created, updated, linked, unlinked or imported actor and advisory | Append-only for the application. |
| `ti_sources` (0029) | The source catalogue (below) | Holds credential **references** only, never values. |
| `ti_feed_runs` (0010, 0029) | One row per ingestion attempt: counts, `outcome` (`succeeded`, `failed`, `refused`), `error_code` | Rows from before 0029 read as `succeeded`. |
| `ti_indicators`, `ti_matches`, `ti_stix_objects`, `ti_cve_records`, `ti_snapshots` | Unchanged | See NOVR_INTELLIGENCE.md and the Threat Insights pages. |

**Advisories reuse CVE intelligence.** An advisory's CVE list is joined to the organization's `ti_cve_records` (KEV,
EPSS, CVSS) and open VMS findings when it is shown. There is no second CVE pipeline.

## Getting intelligence in

| Path | What it creates | Who |
|---|---|---|
| Indicators: plain list or STIX bundle (`POST /indicators`) | Indicators with provenance | `intel:manage` |
| STIX 2.1 bundle upload (`POST /stix/bundles`) | Validated STIX objects, indicators, relationships, a feed run | `intel:manage` |
| Edge feeder (`POST /ingest/stix`, Server 1) | Same as upload, through the organization-bound `ti_feeder` identity | Machine identity |
| Advisories from STIX `report` objects (`POST /advisories/import-stix`) | Advisories with CVEs (from referenced `vulnerability` objects), links to referenced indicators and actors | `intel:manage` |
| Actor profiles from STIX `intrusion-set` / `threat-actor` (`POST /actors/import-stix`) | Profiles: `suspected` when the object carries a confidence, otherwise `unknown`; techniques from `mitre-attack` references; the delivering feed cited as the source | NovrSOC operators |
| Manual advisory (`POST /advisories`) | One advisory from a cited publication | `intel:manage` |
| CVE records or a KEV catalogue file (`POST /cves/import`) | CVE snapshots | `intel:manage` |
| CISA KEV + FIRST EPSS sync (jobs worker) | CVE snapshots for the CVEs of open findings | `NOVRSOC_TI_CVE_SYNC_HOURS` |

Both STIX derivations default to **preview** (`"preview": true`), which changes nothing and lists what would be created,
updated, left unchanged or skipped. They are idempotent: by STIX id, then by publisher and reference (advisories) or by
name and alias (actors). An analyst's profile with the same name or alias is **never overwritten**: the import reports
`skip` and the analyst links or merges by hand. Re-importing an unchanged report does nothing. A changed report is a new
revision with history.

## Source catalogue

Each source of an organization has one catalogue row (`/app/insights/sources`, `GET /sources`):

- **Identity:** name (the `source` the runner delivers), title, provider (`cisa_kev_epss`, `abusech_feodo`,
  `abusech_threatfox`, `abusech_urlhaus`, `nvd`, `taxii`, `misp`, `stix_upload`, `manual`, ...), kind, runner
  (`edge_feeder`, `jobs_worker` or `manual`).
- **Control:** `enabled` (default **false** when an operator registers a source), polling interval, non-secret
  configuration (collection id, API root, page size), licence note.
- **Credential reference:** `auth_mode` (`none`, `api_key_file`, `basic_file`, `vault`) and `auth_ref`, which must be an
  absolute file path, an environment variable name or `vault:<entry id>`. The API refuses anything else, including
  configuration keys that look like secrets (`key`, `token`, `secret`, `password`, ...) and URLs with user info. The API
  never knows whether the credential exists (`credential_present` is always unknown): the runner holds it.
- **Health:** last attempt, last success, consecutive failures, a fixed error code and a **sanitized** message (no URL
  user info, query strings, bearer tokens, key=value secrets or long token-like strings; at most 300 characters),
  indicator and advisory counts, the cursor, and the run history (successes and failures).

State is computed, never assumed:

| State | Meaning |
|---|---|
| `disabled` | Off. Deliveries are refused; the jobs worker skips it. |
| `configuration_required` | On, but the provider needs a credential reference (ThreatFox, URLhaus, MISP) and none is set. |
| `never_run` | On, no attempt recorded. |
| `healthy` | Last success within max(24 h, two polling intervals) and no failure since. |
| `stale` | No success within that window. |
| `failing` | At least one failure since the last success. |

**Registration and gating.** A source an operator registers starts disabled. A source the runner delivers for that is not
catalogued yet is registered on its first delivery as **enabled** (`registered_by` names the feeder identity or the jobs
worker): the operator already configured it on the runner's host. From then on the catalogue decides:

- The edge feeder asks `GET /ingest/sources` before polling and skips a source the catalogue holds as disabled. The API
  also refuses a disabled source's delivery (`409 source_disabled`, audited `TI_FEED_REFUSED`). An older API without the
  catalogue leaves the local configuration in charge.
- The feeder reports a failed attempt with `POST /ingest/run-report` (a fixed code such as `http_503`, and a message the
  API sanitizes again). Best effort: a report that cannot be sent never stops the feeder.
- The jobs worker skips the `cisa_kev_epss` sync when that row is disabled, and records failures as history.
- **Retry** (`POST /sources/{id}/retry`, operators only) sets a flag the runner sees at its next cycle; the jobs worker
  runs the CVE sync at once. A success clears it.

Source management is limited to NovrSOC operators (platform-home staff). Client users can read their organization's
catalogue.

## Providers and their state in this release

| Source | Runner | Credential | State shipped |
|---|---|---|---|
| CISA KEV + FIRST EPSS | Jobs worker | None | Runs when `NOVRSOC_TI_CVE_SYNC_HOURS` > 0 (default 24): enriches only CVEs of open findings. |
| abuse.ch Feodo Tracker | Edge feeder | None (an Auth-Key is optional) | Adapter present; **disabled** in `deploy/server1/ti-config.json.example`. |
| abuse.ch ThreatFox, URLhaus | Edge feeder | Auth-Key file | Adapters present; **disabled**; needs the key file and licence acceptance (DEC-10). |
| TAXII 2.1 collections | Edge feeder | Basic auth file | Client present; **disabled** until a collection and its terms are approved. |
| NVD, MISP | — | API key | **Not implemented** as runners. They can be catalogued (`configuration_required`) so the gap is visible. |
| TAXII server | — | — | **Not provided.** NovrSOC is a TAXII client only. |
| Customer indicator lookup (sending a customer's indicators to a third party) | — | — | **Not provided.** Needs owner approval and organization consent. |

No provider was called while this was built: tests use fixtures and fake transports.

## IP indicator context: country estimate and stored provider observations

Opening an `ipv4` or `ipv6` indicator (`GET /indicators/{id}/context`) adds two read-only items to the STIX relationship
context. Both are optional fields, so existing consumers are unaffected; other indicator types return neither.

| Item | Source | Leaves the platform? |
|---|---|---|
| `country` (ISO code and edition month) | A **local** DB-IP Country Lite index, `NOVRSOC_TI_COUNTRY_DB` (default `/run/novrsoc/geo/country.sqlite`, the `files` mount of the API). Opened read-only. Private, reserved, documentation and unknown-country (`ZZ`) addresses show "Unavailable". | No. Nothing is sent when the page is opened. |
| `ip_observations` (newest per provider) | Rows already stored in `ti_snapshots` (`kind = ioc`, format `ip-context.v1`, system-captured) for providers `ipregistry`, `afrinic` and `ripestat`. | No. The API only reads them. |

The page links to DB-IP (the data is licensed CC BY 4.0, which requires attribution).

**Keeping the country index current.** `deploy/server2/country/deploy_country_index.py` builds the index atomically and
refuses overlapping, incomplete or invalid data. `novrsoc-country.service` / `.timer` run it during release week each month.
Its only outbound call is the download of the public monthly file from `download.db-ip.com`; no indicator or customer data is
sent. Without the file the API still works and the page shows "Unavailable". The units are provided, not installed.

**Who writes the observations.** The API never does. In the release there is **no writer**, and none is installed on any
server by the repository. Server 2 holds one host-side lookup script (`/opt/novrsoc-cti/ip_context.py`, outside the
repository and not published here). By its own code it can only run for one TLP:CLEAR, globally routable IP indicator that an
analyst names, in an organization listed in an approvals file (`ip-context-approvals.json` in the connector credentials mount),
with a one-day cache. It sends only that public address to the provider: RIPEstat (`stat.ripe.net`), AFRINIC RDAP, or
Ipregistry (which needs a key file). As of 2026-12-11 that table holds **no** snapshot at all, no systemd timer, `/etc/cron.*` entry or deploy file references the
script, and no approvals file is in the mount, so the section above shows country only. Adding a writer to the product, or
turning any of these providers on for an organization, needs the owner's approval (the same rule as any enrichment).

## KEV policy (non-negotiable)

KEV intelligence is evidence. KEV correlation (`app/insights/kev.py`, jobs worker, off unless
`NOVRSOC_TI_KEV_CORRELATION_MINUTES` > 0):

- **may** create or update `cve` indicators from the organization's current KEV records, match them against the
  organization's own alerts as `ti_matches`, record a feed run, expire an indicator when the CVE leaves the KEV list and
  reactivate it if it returns;
- **never** creates an alert, a case, a SOAR run or a response action, and never bypasses case qualification. A KEV match
  raises the detection-confidence factor of an alert the engine already handles; whether a case opens is still decided
  only by the verified rule catalogue.

Regression tests: `test_kev_never_writes_alerts_cases_or_response_records_by_construction` (no write to alert, case or
SOAR tables in the module) and `test_a_kev_match_does_not_bypass_case_qualification` (jobs-worker correlation plus a full
automation cycle leaves an unlisted rule's alert an observation).

## Operating notes

- **Before enabling a feed:** record its licence in the catalogue, place the credential file on the runner host
  (mode 0400, owned by the runner), set `auth_ref`, enable it in the catalogue and in the runner's local configuration.
- **When a source fails:** the sources page shows the code and the sanitized message. `http_401`/`http_403`: the
  credential is wrong or revoked. `http_429`: throttled. `http_5xx` / `provider_error`: the provider; it retries next
  cycle. `sync_failed` (jobs worker): see the jobs worker log for the exception type.
- **To stop a feed at once:** disable it in the catalogue. The API refuses its deliveries immediately, whatever the
  runner's local configuration says.
