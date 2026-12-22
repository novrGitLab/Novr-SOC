# Threat intelligence providers

Threat Insights matches indicators to alerts. CVE Intelligence joins vulnerability records to an organization's findings. IP country and routing observations add context to a specific indicator. A provider test is evidence of connectivity. A feed run, a stored record and a rendered result establish delivery.

| Source | Purpose | Integration |
| --- | --- | --- |
| ThreatFox and URLhaus | Malware indicators and malicious URLs | Existing edge imports and alert matching. Keep source provenance when a URL or address appears in both. Check the applicable abuse.ch commercial terms before expanding client use. |
| NVD | Descriptions and CVSS v3 severity | The daily connector command takes public CVE identifiers from the selected organization's open findings. It also accepts an explicit public CVE for an analyst verification. CVE Intelligence shows the result. |
| CISA KEV and FIRST EPSS | Confirmed exploitation and exploitation probability | The existing scheduled job enriches open finding CVEs. An empty run means there were no eligible inputs. |
| DB-IP Country Lite | Estimated country | Local range index. The API looks up IPv4 and IPv6 on the host after resolving the indicator in the active tenant. Country and dataset month appear under indicator details. A private IP or missing range has no estimate. |
| Ipregistry | Optional city and country estimate | The connector can resolve one approved TLP:CLEAR indicator and store the observation. Free starter credits are for evaluation. Keep billing and auto top-up off. |
| AFRINIC RDAP | African network registration country and range | The connector queries only the official registry and never follows a referral. The WHOIS terms restrict commercial use. |
| RIPEstat | BGP origin ASNs and routing prefix | The connector validates that the returned prefix includes the address. Commercial use requires written RIPE NCC permission. |
| OTX | Community pulses | Requires a successful subscribed-pulse request and review of the chosen collections. |
| AbuseIPDB and GreyNoise | Community abuse reports and scanner context | Separate analyst signals. Evaluate coverage, licence and quotas before enabling. The AbuseIPDB individual plan excludes commercial use. |
| VirusTotal and urlscan | File or URL investigation | The VirusTotal public API excludes commercial products. urlscan permits routine SOC investigations and asks customers to contact it before integrating its data into a commercial offering. [urlscan FAQ](https://docs.urlscan.io/pages/faq) Never submit a customer URL as part of passive enrichment. |
| Shodan, LeakIX and FOFA | Asset exposure | Overlapping coverage. Choose a provider only after a no-cost commercial entitlement for the intended use and an authorized asset scope are established. |
| CTM360 | Advisories and brand monitoring | Free portal access is distinct from API and redistribution rights. |
| IntelMQ and Google Threat Intelligence | Feed processing and hosted intelligence, respectively | IntelMQ is an open-source processor. Its inputs still need independent licences. A no-cost Google Threat Intelligence product integration remains unverified. |
| MISP, OpenCTI and SpiderFoot | Sharing, relationship analysis and discovery | These services need a managed instance and vetted data. Self-hosting an empty instance does not recover an old collection. Prefer one exchange hub when partner collections justify it. |
| Serper | General search | No continuous threat feed or source of first-hand evidence. |

### NVD

Use the existing connector worker's read-only credential volume for `nvd.key`. Only that single provider credential is required. Install `apps/api/app/insights/nvd.py` as `/opt/novrsoc-cti/nvd.py` and the two `deploy/server2/novrsoc-nvd@.*` units under `/etc/systemd/system/`. Reload systemd and enable `novrsoc-nvd@<approved-organization-uuid>.timer`. The CLI also runs as `python -m app.insights.nvd` inside a release containing it. The command caps each scheduled run at 20 CVEs and spaces consecutive lookups by six seconds. A repeat import of an unchanged CVE within one day reuses its stored evidence.

This product uses data from the NVD API but is not endorsed or certified by the NVD. [NVD developer guidance](https://nvd.nist.gov/developers/start-here)

### Local country estimates

Install `deploy/server2/deploy_country_index.py` under `/opt/novrsoc-cti/`. Run it with the destination `/etc/novrsoc-v2/files/geo/country.sqlite`. The standard API mount exposes this file read-only at `/run/novrsoc/geo/country.sqlite`. Local development can set `NOVRSOC_TI_COUNTRY_DB` to an alternate path. Use `--month YYYY-MM --sha1 <published-digest>` to verify a pinned monthly release. The published digest covers the uncompressed CSV. The updater validates ranges and atomically replaces the database after a successful import. The `novrsoc-country` service and timer check for the monthly edition.

Country estimates and network registration can differ for anycast, VPNs and hosting networks. [IP geolocation by DB-IP](https://db-ip.com/) · [DB-IP Country Lite licence and downloads](https://db-ip.com/db/download/ip-to-country-lite)

### Optional lookups

Run `app.insights.ip_context` inside the connector worker. Use `--sample` for a public reference lookup. For a stored indicator, supply `--org`, `--indicator` and the provider name. For Ipregistry also pass `--key-file` pointing to a protected file. The default approval file is `/run/novrsoc-connectors/ip-context-approvals.json`. Its keys are approved organization UUIDs and its values are arrays of permitted provider names. Add a provider only once the tenant has authorized that disclosure and the provider permits that use.

The connector refuses private, reserved and non-clear indicators. Each lookup sends one public IP to one provider, reuses fresh results for 24 hours and stores an attributed observation for the active organization. The indicator detail shows results and observation dates. Read failures or quota exhaustion leave the previous observation intact. The reference-test path never writes tenant data.

A reference test against the December 2026 DB-IP edition and Ipregistry's public demo returned matching countries for all three reference addresses (Mauritius, Australia and the United States). Ipregistry also returned cities. Two references are anycast DNS services. Agreement on this sample measures consistency and does not establish physical location or comparative accuracy.

[Ipregistry terms](https://ipregistry.co/terms) · [AFRINIC terms](https://www.afrinic.net/whois-terms) · [RIPEstat terms](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/)
