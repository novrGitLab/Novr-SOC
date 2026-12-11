# Production overlay backport: country estimate, IP context, enrollment installer

Date: 2026-12-11. Scope: bring changes that were applied by hand to Server 2 between 2026-12-10 and 2026-12-11 into the
release source so the production rollout does not remove them. **Source tree only.** Nothing on any server was modified
(only read-only commands were run), nothing was committed, tagged, deployed or migrated, and the disposable-database
migration validation has not been run.

## 1. What production was running (read-only inspection)

| Item | Finding |
|---|---|
| API and web | `novrsoc-api:cti-country-20261210` (`00e11bdd5ed8`) and `novrsoc-web:cti-country-20261210` (`7685d7106c1c`): `mssp20261128` plus overlaid files (below) |
| jobs, migrate | `novrsoc-api:mssp20261128` (`23ba5ee24e5c`) |
| connector-worker, nhai-worker | `novrsoc-api:mssp20261126` (`6ad6542b46b1`) |
| vms-worker, vms-greenbone | `novrsoc-vms-worker:mssp20261126` (`fa63ec8dbefa`) |
| Database | `0026_client_admin_role` |
| Extra override | `compose.web-tag.yaml` bind-mounts `/opt/novrsoc-cti/enrollment-fix/portal-fixed.py` read-only over the API's `app/portal/__init__.py` and adds `env_file: /etc/novrsoc-v2/agent-enrollment.env` |

Overlay on the API image (Dockerfile in `/opt/novrsoc-cti/cti-dec10`): `app/insights/country.py` (new),
`novrsoc_contracts/v1/insights.py` (replaced), `app/modules/insights/__init__.py` (replaced, 42 KB). Overlay on the web image:
`insights/page.tsx`, `insights/cves/page.tsx`, `schema.gen.ts`.

## 2. What was backported (and how it was checked)

| Change | Source of truth | Backported to | Check |
|---|---|---|---|
| Country estimate | overlay `country.py` | `apps/api/app/insights/country.py` (byte-identical copy) | `test_indicator_ip_context.py` |
| `CountryEstimate`, `IpObservation`, `IndicatorContext.country` / `.ip_observations` | overlay contracts | `novrsoc_contracts/v1/insights.py` (additive, optional) | contract export, compatibility check |
| Indicator context endpoint | overlay router edit | `modules/insights/__init__.py`: `_ip_context()`. The overlay's query is kept; values are coerced to short strings so a stray value cannot make the response invalid, and the providers are passed as a parameter | tests (below) |
| Indicator page and CVE page text | overlay web edits | `insights/page.tsx`, `insights/cves/page.tsx` | typecheck, lint, build |
| Country index builder and monthly timer | `/opt/novrsoc-cti/deploy_country_index.py`, `novrsoc-country.{service,timer}` | `deploy/server2/country/deploy_country_index.py`, `deploy/server2/novrsoc-country.{service,timer}` (`ExecStart` points at the checkout path) | builder validation tests |
| Enrollment installer: `chmod 0644` on the keyring, stricter `apt-get update` | `portal-fixed.py` | `apps/api/app/portal/__init__.py` | the file equals the production file (diff, line endings ignored); portal test asserts both lines |

Not done on purpose: the old router overlay is **not** reapplied. It replaces the whole router and would have deleted the
advisories, sources and catalogue routes that migration 0029 needs.

Addition beyond the stated scope, easy to drop: the CVE page text change (NVD attribution notice and the "NVD" source label).
The NVD terms require the attribution wherever NVD data is shown, and production already shows one NVD record.

## 3. The observation snapshots: writers and data flow

```
analyst  -->  host script ip_context.py (Server 2, outside the repository, never run)
                 |  one TLP:CLEAR, globally routable IP indicator of an organization listed in ip-context-approvals.json
                 |  one-day cache per (organization, indicator, provider)
                 v
          RIPEstat (stat.ripe.net) | AFRINIC RDAP | Ipregistry (key file)      <- only the public IP is sent
                 |
                 v
          novrsoc.ti_snapshots  (kind 'ioc', content format 'ip-context.v1', captured_by NULL, label 'CTI connector')
                 |
                 v  READ ONLY
          GET /api/v1/insights/indicators/{id}/context  ->  ip_observations  ->  indicator page
```

Verified on 2026-12-11 (counts and names only): `ti_snapshots` holds **0 rows**; no systemd timer, `/etc/cron.*` entry or deploy
file references `ip_context.py`; the connector credentials mount holds `ipregistry.key` and `nvd.key` but **no approvals file**,
so the script cannot run for an indicator. `ipregistry.key` is staged but unused. The release adds **no writer** and no
provider; behaviour is unchanged. Bringing the writer into the product, or approving a provider for an organization, is an
owner decision.

## 4. Other out-of-band items found on Server 2 (not changed, not in the release)

| Item | Detail | Impact of deploying the release |
|---|---|---|
| NVD enrichment | `novrsoc-nvd@<org>.timer` (daily 06:10 UTC, one organization) runs `docker exec novrsoc-connector-worker-1 python -` with `/opt/novrsoc-cti/nvd.py` on stdin and `nvd.key`. It has stored one NVD CVE record. | Unaffected while the connector worker image is unchanged. Forward-compatible: its calls `cti.ensure_source(...)` / `cti.record_success(...)` match the release signatures and are guarded by a `ti_sources` existence check, so after 0029 it registers an enabled `nvd` source (provider `nvd`, runner `jobs_worker`). It imports `app.core.config` and `app.db.session`, which the release keeps. Check it after the connector worker is upgraded. |
| Marketing publish | `novrsoc-marketing.timer` runs `/opt/novrsoc-cti/publish-marketing.sh` | None known; not inspected beyond the unit |
| GVM egress refresh | `novrsoc-gvm-egress.timer` | None known; not inspected |
| Agent enrollment env file | `/etc/novrsoc-v2/agent-enrollment.env` (key names only inspected): `NOVRSOC_AGENT_MANAGER_ADDRESS/_PORT`, `NOVRSOC_ENROLLMENT_MODE`, `NOVRSOC_ENROLLMENT_TICKET_TTL_MINUTES`, `WAZUH_ENROLLMENT_URL/_USER/_PASSWORD/_CA_CERT/_TLS_SERVERNAME` | All names are read by the release (`Settings` and `connectors/enrollment.py`). The file must stay attached to the `api` service in the new override. |
| Unused image | `novrsoc-api:cti-enrollment-20261211(-verified)` (`1ab8b95a344e`) is not running | Keep until the release is accepted (rollback) |

## 5. Unresolved risks and dependencies

1. The country estimate needs `/etc/novrsoc-v2/files/geo/country.sqlite` (present, 24 MB, 2026-12-10). The `api` service
   already mounts `files` at `/run/novrsoc`; no compose change is needed. The monthly timer on the host still points at
   `/opt/novrsoc-cti/...`; moving it to the checkout path is optional.
2. The web overlay was built on `novrsoc-web:baseline-cti-check` (= `mssp20261128`). The release web image is built from this
   source, so its content differs from the overlay only where this document says.
3. Two files on the server's release checkout differ from the manifest (the rehearsal scripts, edited 2026-12-10). They are
   test tooling and not shipped.
4. The release **web and API image tags must be new**. `compose.web-tag.yaml` currently pins the `cti-country` tags and the
   bind mount, so it must be replaced (with a saved copy) at cutover, otherwise the mount would shadow the new portal module.
5. Backlog: existing `new` high/critical email events become alerts at the first jobs-worker cycle (see DEPLOYMENT.md 5b).
6. A writer for `ip-context` observations does not exist in source. If the owner wants one, it needs design, tests and approval.
7. The two rehearsal edits and the host timers/scripts under `/opt/novrsoc-cti` are unreviewed operator changes. They are
   documented here; they are not source.
