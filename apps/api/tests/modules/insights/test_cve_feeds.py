"""Scheduled CISA KEV + FIRST EPSS enrichment: only the organization's own open-finding CVEs, values stored with
percentile and dates, missing EPSS left unknown (never 0), unchanged values not re-stored, runs recorded, RLS kept.
No network: a fake fetch stands in for the two official endpoints."""
import uuid
from datetime import date

from sqlalchemy import text

from app import devseed
from app.insights import feeds

KEV = {"catalogVersion": "2026.11.20", "dateReleased": "2026-11-20T15:00:00Z", "vulnerabilities": [
    {"cveID": "CVE-2023-4966", "dateAdded": "2023-10-18", "dueDate": "2023-11-08", "requiredAction": "Apply mitigations per vendor instructions.",
     "vulnerabilityName": "Citrix Bleed", "knownRansomwareCampaignUse": "Known"}]}


def fetch_factory(calls):
    def fetch(url, params=None, timeout=60.0):
        calls.append((url, params))
        if "known_exploited" in url:
            return KEV
        cves = params["cve"].split(",")
        return {"data": [{"cve": c, "epss": "0.94301", "percentile": "0.99912", "date": "2026-11-20"} for c in cves if c == "CVE-2023-4966"]}
    return fetch


def _finding(owner, org, cves):
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, title, severity, cves, priority, risk_score, source)
                          VALUES (:o, :k, '10.9.0.1', 'Test finding', 'high', :c, 'P2', 70, 'vuln_openvas')"""),
                  {"o": org, "k": uuid.uuid4().hex, "c": cves})


def test_sync_enriches_only_the_organizations_cves_and_is_idempotent(app_engine, owner, world, settings):
    feeds._KEV.update(at=0.0, data=None)
    with owner.begin() as c:                       # its own organization: shared test organizations stay untouched
        org = devseed.create_org(c, f"cve-{uuid.uuid4().hex[:6]}", "CVE enrichment test")
    _finding(owner, org, ["CVE-2023-4966", "CVE-2099-0001"])
    _finding(owner, world.beta, ["CVE-2021-44228"])
    calls = []
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(org)})
        assert feeds.due(c, settings)
        r = feeds.sync_org(c, settings, org, fetch=fetch_factory(calls))
        assert r == {"cves": 2, "stored": 2, "without_epss": 1}
        rows = {x.cve_id: x for x in c.execute(text("SELECT * FROM novrsoc.ti_cve_records WHERE source = 'cisa_kev_epss'"))}
        assert set(rows) == {"CVE-2023-4966", "CVE-2099-0001"}                         # never beta's CVE
        k = rows["CVE-2023-4966"]
        assert k.kev and k.kev_added == date(2023, 10, 18) and k.kev_due_date == date(2023, 11, 8) and "mitigations" in k.kev_required_action
        assert float(k.epss) == 0.94301 and float(k.epss_percentile) == 0.99912 and k.epss_date == date(2026, 11, 20)
        assert rows["CVE-2099-0001"].epss is None and not rows["CVE-2099-0001"].kev     # unknown, not 0
        assert not feeds.due(c, settings)                                              # recorded run: not due again
        again = feeds.sync_org(c, settings, org, fetch=fetch_factory(calls))
        assert again["stored"] == 0                                                    # unchanged: no new snapshot
    epss_calls = [p for u, p in calls if "epss" in u]
    assert epss_calls and "CVE-2021-44228" not in epss_calls[0]["cve"]                # only public CVE ids, only this org's
    assert sum(1 for u, _ in calls if "known_exploited" in u) == 1                     # catalog downloaded once, cached
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(world.beta)})
        assert c.execute(text("SELECT count(*) FROM novrsoc.ti_cve_records WHERE source = 'cisa_kev_epss'")).scalar() == 0
