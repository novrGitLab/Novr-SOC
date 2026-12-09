# Legacy Threat Intelligence: capability map and migration plan (2026-12-06)

Scope: the legacy repository (`C:\Users\USER\NovrSOC`, read-only) against NovrSOC V2. The legacy code was read, never run;
no legacy key, database or endpoint was used. V2 stays authoritative: nothing here replaces working V2 behaviour (row-level
security, STIX validation, per-organization indicators, provenance, TLP) with weaker legacy code.

Status words: **Ported** (in V2, tested), **Present in V2** (V2 already had it), **Parked** (not ported; reason and prerequisite
given), **Not ported on purpose** (should not be ported).

## 1. What V2 already has

| Capability | V2 location | State |
|---|---|---|
| Indicator import (plain or STIX 2.1), per organization, unique by organization, type, value and source | `modules/insights`, `insights/engine.py` | Present in V2 |
| STIX 2.1 validation and store, relationship context | `insights/stix_store.py`, `novrsoc_contracts.stix21` | Present in V2 |
| Match indicators against alerts; explainable confidence; analyst verdict; correlation groups | `insights/engine.py` | Present in V2 |
| TAXII 2.1 **client** and feeder (Server 1, separate service, every source disabled) | `services/edge/threat_intel/novrsoc_ti/taxii.py`, `feeder.py` | Present in V2 |
| abuse.ch ThreatFox and URLhaus (Auth-Key file, disabled) | `novrsoc_ti/abusech.py` | Present in V2 |
| CISA KEV and FIRST EPSS enrichment of the organization's open-finding CVEs | `insights/feeds.py`, `jobs.enrich_cves` | Present in V2 |
| CVE intelligence import (records or a KEV file), CVE to open-finding correlation | `insights/cve.py` | Present in V2 |
| Threat actor profiles (manual, nothing pre-loaded) and evidence snapshots | `modules/insights` | Present in V2 |
| Retention dry run with history and audit (never deletes) | `insights/retention.py`, migration 0028 | Present in V2 (unapplied) |
| Feed status and runs per source (what the organization actually received) | `modules/insights` | Present in V2 |

## 2. What this pass added

| Capability | Where | State |
|---|---|---|
| **KEV-to-alert correlation.** The organization's KEV CVEs become its own `cve` indicators (source `cisa_kev`); the existing matcher relates them to its alerts that name the CVE in a decoded field (`data.vulnerability.cve`) or in the log text (new bounded `CVE-YYYY-NNNN` pattern, whole ids only). Evidence only: no alert, case, SOAR run or action is created. Idempotent; never reads another organization; an indicator for a CVE that is no longer KEV is expired, not deleted, and reactivated if listed again. | `insights/kev.py`, `engine.py`, `jobs.correlate_kev` | **Ported, ships OFF** (`NOVRSOC_TI_KEV_CORRELATION_MINUTES=0`) |
| **Feodo Tracker** (abuse.ch botnet C2 list, keyless, fixed address, no URL from configuration; online C2 confidence 90, offline 40; same validation, TTL and provenance as ThreatFox) | `novrsoc_ti/abusech.py`, `feeder.py`, `deploy/server1/ti-config.json.example` | **Ported, disabled by default** |

## 3. Provider adapters: classification

"Sends customer data" means the lookup would put an organization's own indicator (an IP, domain, hash or e-mail address from
its alerts) in a request to a third party. That is a disclosure decision, so such adapters are not enabled by default and need
the owner's approval (DEC-10 for licences and terms) and a per-organization consent.

| Provider | Legacy file | Data sent | Credential | V2 decision |
|---|---|---|---|---|
| CISA KEV | `cisa.ts`, `cveIntel.ts` | none (public catalogue) | none | Present in V2 (`feeds.py`) |
| FIRST EPSS | `cveIntel.ts` | public CVE ids only | none | Present in V2 (`feeds.py`) |
| abuse.ch Feodo Tracker | `feodo.ts` | none (static list) | none | **Ported**, disabled |
| abuse.ch ThreatFox, URLhaus | `iocEnrichment.ts` | none (recent list) | Auth-Key | Present in V2, disabled |
| STIX 2.1, TAXII 2.1 client | (legacy: server only) | none | per source | Present in V2 |
| NVD | `nvd.ts`, `cveIntel.ts` | public CVE ids only | optional key | Parked: V2 stores CVSS from imports; a feed adds the NVD terms and rate limit to DEC-10. Prerequisite: owner approval, key file. |
| OSV | `cveIntel.ts` | public package or CVE ids | none | Parked: V2 findings come from the scanner, which already names CVEs. |
| CIRCL OSINT feed | `circl.ts` | none (public feed) | none | Parked: usable through the TAXII/STIX path once a vetted source is chosen (DEC-10). |
| MISP | `misp.ts` | none outbound if read-only | MISP key | Parked: through STIX/TAXII from the owner's MISP, not a direct adapter. **The legacy file contains a literal public IP address in its comments and configuration examples; do not copy it into V2.** |
| GreyNoise (community, GNQL) | `greynoise.ts` | **customer IPs** | key | Parked: disclosure decision (above); needs per-organization consent. |
| AbuseIPDB | `abuseipdb.ts` | **customer IPs** | key | Parked: same. |
| VirusTotal | `virustotal.ts` (via `iocEnrichment.ts`) | **customer IPs, domains, hashes, URLs** (VirusTotal retains submissions) | key | Parked: same, and a hash or URL lookup can publish a sample. |
| LeakIX | `leakix.ts` | **customer IPs** | key | Parked: same. |
| FOFA | `fofa.ts` | **customer assets** | key | Parked: same, and it is asset reconnaissance, not alert enrichment. |
| urlscan.io | `routes/urlscan.ts` | **submits a URL for a public scan** | key | Parked: a submission is public by default. Not before a private-scan decision. |
| MaxMind | `maxmind.ts` | none (local database file) | licence | Parked: geolocation display only; needs a licence and a file on the host. |
| RIPEstat | `ripeStat.ts` | **customer IPs** (public query) | none | Parked: low risk, no key; still a disclosure of the IP. Candidate for the first approved enrichment. |
| Serper (Google search) | `serper.ts` | **organization names, domains** | key | Parked: used by legacy brand and OSINT searches; a paid third party sees the query. |
| RDAP, crt.sh | `rdap.ts`, `crtsh.ts` | candidate lookalike domains (public) and the brand label | none | Present in V2 (Brand Protection, `protection/live.py`; needs `NOVRSOC_BRAND_RESOLVER=rdap`) |
| Dark-web (Ahmia, ransomwatch), breach lookups (XposedOrNot, BreachDirectory), PhishTank, OpenPhish | `darkweb.ts`, `breachCheck.ts`, `phishCheck.ts` | **e-mail addresses** (breach lookups) or none | some | Not ported on purpose for breach lookups: they send people's e-mail addresses to third parties. The others are parked with DEC-10. |

No adapter above is enabled anywhere. Each parked adapter, if approved, follows the same pattern as the abuse.ch ones: a fixed
provider address, key in a 0400 file, bounded answers, STIX or indicator normalisation, provenance and TLP, a per-source
switch that defaults to off, and a configuration boundary check.

## 4. TAXII server

V2 has the **client** only. The legacy `routes/taxii.ts` is a read-only TAXII 2.1 server (collections, objects, manifest,
versions, with write routes answering 403) with an "exchange clients" table of revocable tokens.

**Decision: documented block, not implemented.** A TAXII server publishes the organization's indicators outside the platform.
That needs, first: an owner decision on what may be shared (TLP policy per organization, written consent of each
organization), a client registry with per-client revocable credentials and an audit of every read, and a place to run it
that is not the API's tenant boundary. None of that exists, and shipping a listener without it would be a new outbound data
path with no approver. When approved, the design is: a separate read-only service on Server 1, TAXII 2.1 collections per
organization built from `ti_indicators` filtered to TLP `clear` and `green`, bearer tokens stored hashed, per-token rate
limit, every request audited, no write routes, no access to any other table.

## 5. Indicator retention, archive and audit

* **Dry run: present and tested** (`insights/retention.py`, migration 0028). It counts, per organization, the indicators whose
  validity ended before the configured period and records one audited history row. Off while every period is 0.
* **Non-destructive archive: not implemented.** The period is DEC-12, still open. The design, for when it is decided: an
  additive migration (0029) adds `archived_at` and `archived_by` to `ti_indicators` (nullable, with a partial index); an
  operator command archives, in one transaction and one audit event, the indicators past the period, and a second command
  restores them; matching and the default listing skip archived rows; nothing is deleted. It is not written now because the
  period is undecided and a new migration would extend the unapplied 0027 and 0028 rollout before they have been rehearsed.
* **Purge: does not exist**, and `retention_apply_enabled` is refused.

## 6. Legacy screens and their V2 plan

| Legacy screen | V2 location | Plan |
|---|---|---|
| CTI platform (lookup, feed, stats) | `/app/insights` workspace | Present: indicators, matches, correlations, feed status. Lookup of an arbitrary value is parked with the enrichment adapters (section 3). |
| Threat advisory, KEV list | `/app/insights/cves` | Present: CVE intelligence with KEV and EPSS, correlated with open findings. |
| Threat actors | `/app/insights/actors` | Present (manual profiles). The legacy reference library is static content with no stated source; not imported. |
| MITRE ATT&CK / D3FEND | alert detail | The legacy page derives ATT&CK data from the alerts' own Wazuh fields; V2 shows the rule's technique ids on the alert. A MITRE page is a presentation feature: parked, no data dependency blocks it. |
| Live IOC feed, global map, Nigeria map | none | Parked: the live feed depended on keyed providers; the maps are presentation of public geolocation and need MaxMind. |
| URL scan, web scan | none | Parked (submission to a public scanner; active scanning is prohibited without an authorised scope). |

Every parked screen is parked for a stated reason, not lost: the legacy source stays in the legacy repository.

## 7. Not done in this pass

* No provider adapter beyond Feodo; the keyed and customer-data providers wait for DEC-10 and per-organization consent.
* No TAXII server, no archive migration, no MITRE or map pages.
* Nothing was run against a live provider: the Feodo and KEV paths were tested with fake transports and synthetic data.
