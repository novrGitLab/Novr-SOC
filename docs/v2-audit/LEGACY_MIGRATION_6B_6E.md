# Legacy migration, Phases 6B-6E (2026-12-24)

Source reviewed (read only, never run): the legacy NovrSOC tree at commit `6fdc0cd` (`NovrSOC/backend/src`), against the comparison
report `docs/NovrSOC-module-comparison.md` (git-ignored locally). The report cites Public at `425bc93`; this branch is based on
`d2d1031` and does not contain that one perf commit (`perf(soar): bulk link threshold alerts`), which this work does not depend on.
Public owns organizations, users, assets, alerts, cases, indicators, evidence and audit; legacy contributed capabilities only.

## 6B Email Security (migration 0039)
| Legacy capability | Result in Public |
|---|---|
| Message-to-phishing-domain correlation (`messagingService.ts`) | `protection/email_investigations.py`: a tracked lookalike (Brand Protection finding from RDAP/crt.sh) opens an investigation on the first message |
| Suspicious DMARC source correlation | a source IP that failed in one of the organization's DMARC reports opens one |
| Cross-message campaign correlation | the same link domain reaching 2+ recipients groups the messages; shared infrastructure (Microsoft, Google, SendGrid ...) is never a key |
| Per-message and per-recipient evidence | one `email_events` row per recipient is kept and linked; nothing is merged away |
| Investigation timeline, case attach | `email_investigation_timeline`, one case per investigation (row lock + the cases unique key), SOAR-decided cases are adopted |
| Phishing-domain discovery and enrichment | uses Brand Protection discovery (Public); the legacy discovery job is not copied |
| Provider synchronisation | Public's connectors already normalise Microsoft Graph and Google events; unchanged |
| Phish ID workflow | NOT migrated: the legacy workflow has its own store and was to be evaluated separately (open item) |

Case-ownership defect named in the report: every statement here names the organization, the member link and timeline use composite
`(id, org_id)` foreign keys, and a reused case is re-checked against the organization before it is linked.
Lookup outcomes (`confirmed`, `no_result`, `timeout`, `unavailable`) are stored per message, and the connector's status is shown with the
investigation. Message bodies are still never stored.

## 6C Brand Protection (migration 0040)
Legacy watchlists (socials, executives, apps, monitored domains, signatures) were **process memory shared by every tenant**; nothing
persisted, so nothing is recoverable and nothing is migrated. The legacy "predefined" entries (cybernovr.com, novrsoc.com, three
Cybernovr mobile apps) belong to the platform operator's own brand and must be added by hand as subjects of the platform
organization if wanted. Subjects now have an owner, lifecycle (active/paused/retired), platform, watchlist and notes; every finding
is a **lead** until an analyst records evidence (`confirmed_impersonation` / `not_impersonation`). Social, app-store, code-host and
executive-identity searches have **no connected source** in Public: a run records `source_unconfigured` per source. The legacy
searches (Serper-based) send organization names to a paid third party and were deliberately not ported (see the CTI capability map).

## 6D Threat intelligence (migration 0041)
Public stays the system of record (indicators, matching, verdicts, revisions, feeds, STIX/TAXII). Added: `verification` (submitted /
confirmed / rejected) and `origin`; submitted indicators match at a capped confidence (<= 39); manual submissions and Wazuh sightings
persist per organization with an expiry (the legacy maps were process memory). External enrichment is OFF until each organization records
consent and the host has a key file: AbuseIPDB, VirusTotal, GreyNoise (community), URLhaus, ThreatFox, RIPEstat (ASN context, no verdict).
Private values never leave. **Not implemented:** LeakIX (asset reconnaissance), MISP (read through STIX/TAXII), Nigerian and global
collection jobs (`nigerianIntelJob.ts`, `globalIntelJob.ts`), TAXII server (documented block). VirusTotal terms (retention of looked-up
observables) need an owner licence review before anyone consents. No credential exists in any environment; no provider was called.

## 6E CNII
Scope unchanged. Schedule and asset states are now derived (`not_scheduled`, `scheduled`, `unavailable`, `not_run`, `completed`, `stale`;
`attempted`, `running`, `failed` are part of the vocabulary but nothing can produce them until a probe exists). `last_run_at` is documented as
scheduler activity only; evidence freshness is per asset and in the overview. Deferred, as decided: Greenbone CNII scheduling, passive
reconnaissance (`cniiPassiveJob.ts`), availability monitoring.

## Dark-web search: review and recommendation
Legacy `GET /api/brand/darkweb` (`services/darkweb.ts`) searches **one source**: the public Ransomwatch `posts.json` (a GitHub-hosted
file, ~16,000 victim posts) downloaded and matched locally. Ahmia and paste-site sources were found dead and removed by the legacy
authors. No credentials, no Tor access, no tenant data leaves (terms are matched locally), but the feed is third-party maintained, has
stalled before, a title match is not proof of a breach, and every hit is labelled `critical`. It is also an admin-only, in-process,
per-call search with no persistence or tenant model.
**Recommendation: replace, do not migrate as is.** If wanted, add it later as a Brand Protection source `ransomware_listing`: stored
leads (never auto-critical), source freshness shown, a stalled feed reported as unavailable, owner approval of the feed. Kept disabled;
nothing was ported or enabled.

## Migration order and rollback (for the eventual release)
`0034 -> 0035 -> 0036 -> 0037 (irreversible: clears retired credential hashes) -> 0038 -> 0039 -> 0040 -> 0041`, all after a backup. 0039-0041 are
additive and reversible (downgrade drops the new tables/columns; 0041 also deletes `rejected` indicators, 0040 maps the new run outcomes to
`failed`). None has been applied to any database outside the development test database.
