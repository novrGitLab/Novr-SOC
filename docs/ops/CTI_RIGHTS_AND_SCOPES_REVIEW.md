# CTI: source rights review and the remaining scan-scope approval

Branch `feature/cti-platform`. Nothing here is deployed or pushed. Every source is seeded **disabled**; a run is refused unless the source is enabled
**and** its `rights` is `permitted` (`ingest.start_run` raises `SourceGated`). Public reads show a source only when it is `permitted` **and** `display_allowed`.

## Source rights: what is assumed, what still needs a person to verify

| Source | Seeded rights | Assumption made in code | Needs verification before enabling |
|---|---|---|---|
| CVE Program | `permitted`, display on, export **off** | Display with the MITRE copyright notice is allowed under the CVE Terms of Use | Confirm the Terms of Use cover storing and redistributing records inside a commercial product, and the baseline download (about hundreds of MB) |
| NVD | `permitted`, display on, export **off** | Display with the "not endorsed or certified by the NVD" notice | Confirm API terms for a commercial service (rate limits, optional API key `NOVRSOC_NVD_API_KEY`), and whether the attribution text is sufficient |
| MITRE ATT&CK | `denied` | none | ATT&CK terms of use and licence notice wording |
| Infoblox | `denied` | none | Licence of the chosen repository (CC BY expected: credit must be preserved) and the repository to use (`NOVRSOC_CTI_INFOBLOX_REPO`) |
| Invictus IR | `denied` | none | Licence and repository (`NOVRSOC_CTI_INVICTUS_REPO`) |
| Carpathian | `denied` | none | Terms for the hourly manifest and blocklist (`NOVRSOC_CTI_CARPATHIAN_MANIFEST`) |

Migration 0052 sets `export_allowed = false` on every source: the foundation migration had seeded export as allowed for the two permitted sources, which was an
unverified assumption. Exports of tenant data are unaffected; public severity and known-exploited columns appear in an export only when an operator records that
the source's terms allow export. The three investigation adapters have **no built-in endpoint** except ATT&CK's public STIX data URL: they fail with
`endpoint_not_configured` until an operator supplies one after the terms are verified.

## `/vms/scopes` manual approval: finding

* `POST /api/v1/vms/scopes` ("Approve a scan scope", permission `vms:scope`) records a per-target approval with a free-text `authorization_reference` and an expiry.
  The UI is the "Approved scope" panel on the scan authorization page.
* The organization-level **scanning agreement** (migration 0047) and the **standing authorization** already cover managed endpoints and registered private
  ranges: those standing scopes are created automatically (`vpolicy.ensure_standing_scopes`) and need no per-target approval. The per-range approval was removed in
  `dbea6ca` (migration 0048).
* What remains is the explicit scope for targets the agreement does **not** cover: public addresses, domains and assets that are not managed endpoints. The code
  states this itself (`target_not_managed`: "approve an explicit scope for it first").
* Decision recorded, **no code change made**: this is not an obsolete network-authorization gate. It is the only place where a person attests that a target outside
  the organization's registered ranges may be scanned, so removing it would let anyone with `vms:scan` aim a scanner at an arbitrary public address under a blanket
  agreement. The technical scan scope (`vms_scopes`, credential bindings, policy checks, protected networks) and the agreement are untouched.
* If the owner nevertheless wants it gone, the safe replacement is ownership verification of the public target (for example a DNS TXT or file challenge) that
  creates the scope automatically. That is a new feature, not a deletion, and needs an explicit decision.
