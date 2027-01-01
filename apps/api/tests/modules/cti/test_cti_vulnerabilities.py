"""CTI milestone 1: source gating, ingestion (idempotent, checkpointed, quarantining), the canonical CVE merge and the four vulnerability tabs."""
import json
import random
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import devseed
from app.cti import ingest, runner, sources as src
from tests.conftest import PASSWORD
from tests.modules.conftest import Client

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def cve_id() -> str:
    return f"CVE-2099-{random.randint(10000, 99999)}"


@pytest.fixture
def tenant(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"cti-{tag}", f"CTI {tag}")
        devseed.create_user(c, f"ctm-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", org)
        devseed.create_user(c, f"cta-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", org)
        devseed.create_user(c, f"ctc-{tag}@test.novrsoc.invalid", PASSWORD, "client_admin", org)
    return {"org": org, "m": f"ctm-{tag}", "a": f"cta-{tag}", "c": f"ctc-{tag}"}


@pytest.fixture
def live(owner):
    """Both public sources enabled for the test, restored afterwards (the seed leaves every source disabled)."""
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET enabled = true, cursor = '{}', consecutive_failures = 0 WHERE key IN ('cve_program', 'nvd')"))
    yield
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET enabled = false, display_allowed = true, cursor = '{}', consecutive_failures = 0 WHERE key IN ('cve_program', 'nvd')"))


def nvd_item(cid, score=None, version="3.1", kev=None, status="Analyzed", configs=None, modified="2026-12-29T10:00:00.000",
             published="2026-12-01T00:00:00.000"):
    cve = {"id": cid, "published": published, "lastModified": modified, "vulnStatus": status,
           "descriptions": [{"lang": "en", "value": f"NVD text for {cid}"}], "references": [{"url": "https://example.test/advisory"}],
           "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}], "configurations": configs or [], "metrics": {}}
    if score is not None:
        cve["metrics"] = {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": version, "baseScore": score, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}]}
    if kev:
        cve.update({"cisaExploitAdd": "2026-12-20", "cisaActionDue": "2027-01-10", "cisaRequiredAction": "Apply updates.", "cisaVulnerabilityName": "Widget RCE"})
    return {"cve": cve}


def cpe(vendor, product, version="*", vulnerable=True, end=""):
    m = {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"}
    if end:
        m["versionEndExcluding"] = end
    return [{"nodes": [{"operator": "OR", "cpeMatch": [m]}]}]


def cve_program_doc(cid, state="PUBLISHED"):
    return {"cveMetadata": {"cveId": cid, "state": state, "datePublished": "2026-12-01T00:00:00Z", "dateUpdated": "2026-12-28T00:00:00Z"},
            "containers": {"cna": {"title": "Widget flaw", "descriptions": [{"lang": "en", "value": f"MITRE text for {cid}"}],
                                   "affected": [{"vendor": "Acme", "product": "Widget", "versions": [{"version": "1.0", "lessThan": "1.4", "status": "affected"}]}],
                                   "references": [{"url": "https://example.test/cna"}]}}}


def feed(pages: list[list[dict]]):
    """A fake NVD: one page per call, honouring startIndex."""
    items = [i for p in pages for i in p]

    def get(url, params):
        i = params["startIndex"]
        return {"totalResults": len(items), "vulnerabilities": items[i:i + 2]}
    return get


def run_nvd(owner, items):
    return runner.run_source(owner, "nvd", runner.nvd_produce(feed([items]), now=lambda: NOW))


# ---------------------------------------------------------------- gating
def test_a_disabled_or_unpermitted_source_is_never_imported(owner, tenant):
    with owner.begin() as c:
        with pytest.raises(ingest.SourceGated):
            ingest.start_run(c, "nvd")                                    # disabled
        c.execute(text("UPDATE novrsoc.cti_sources SET enabled = true WHERE key = 'carpathian'"))   # rights are still denied
        with pytest.raises(ingest.SourceGated):
            ingest.start_run(c, "carpathian")
        c.execute(text("UPDATE novrsoc.cti_sources SET enabled = false WHERE key = 'carpathian'"))


def test_rights_default_to_denied_and_cannot_be_enabled_through_the_api(app, tenant, owner, world):
    m = Client(app, "admin")
    items = {i["key"]: i for i in m.get("/api/v1/cti/sources/licences").json()["items"]}
    assert items["carpathian"]["rights"] == "denied" and items["infoblox"]["rights"] == "denied" and items["nvd"]["rights"] == "permitted"
    assert "not endorsed or certified by the NVD" in items["nvd"]["attribution"]
    # source administration is for platform operators only: not an analyst, a manager or a customer administrator
    assert Client(app, tenant["m"]).get("/api/v1/cti/sources/licences").status_code == 403
    assert Client(app, tenant["a"]).get("/api/v1/cti/sources/feed-health").status_code == 403
    assert Client(app, tenant["c"]).get("/api/v1/cti/sources/licences").status_code == 403


# ---------------------------------------------------------------- ingestion
def test_one_cve_in_both_sources_gives_one_record_with_both_statements_and_a_replay_changes_nothing(app, owner, tenant, live):
    cid = cve_id()
    r1 = run_nvd(owner, [nvd_item(cid, 9.8, configs=cpe("acme", "widget", end="1.4"))])
    assert r1["status"] == "succeeded" and r1["accepted"] == 1
    r2 = runner.run_source(owner, "cve_program", lambda cur: ([src.parse_cve_program(cve_program_doc(cid))], lambda: {"commit": "abc"}))
    assert r2["status"] == "succeeded" and r2["updated"] == 1
    a = Client(app, tenant["a"])
    lst = a.get(f"/api/v1/cti/vulnerabilities/all-cves?q={cid}").json()
    assert lst["total"] == 1 and lst["items"][0]["sources"] == ["cve_program", "nvd"] and lst["items"][0]["severity"] == "critical"
    d = a.get(f"/api/v1/cti/vulnerabilities/all-cves/{cid}").json()
    assert {s["source"] for s in d["statements"]} == {"cve_program", "nvd"} and d["title"] == "Widget flaw" and "MITRE text" in d["description"]
    assert any("not endorsed or certified by the NVD" in n for n in d["attribution"])
    # replaying the same batch leaves every count and the record fixed
    with owner.connect() as c:
        before = c.execute(text("SELECT count(*) FROM novrsoc.cti_revisions WHERE external_id = :c"), {"c": cid}).scalar()
    r3 = run_nvd(owner, [nvd_item(cid, 9.8, configs=cpe("acme", "widget", end="1.4"))])
    assert r3["status"] == "unchanged" and r3["accepted"] == 0 and r3["updated"] == 0
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_revisions WHERE external_id = :c"), {"c": cid}).scalar() == before
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": cid}).scalar() == 1


def test_a_high_score_alone_never_sets_known_exploited_and_a_kev_field_does(app, owner, tenant, live):
    hi, kv = cve_id(), cve_id()
    run_nvd(owner, [nvd_item(hi, 10.0), nvd_item(kv, 7.5, kev=True)])
    a = Client(app, tenant["a"])
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves/{hi}").json()["kev"] is False
    kev = {i["cve_id"]: i for i in a.get("/api/v1/cti/vulnerabilities/known-exploited?limit=100").json()["items"]}
    assert hi not in kev and kev[kv]["kev_due"] == "2027-01-10" and "External deadline" in kev[kv]["kev_due_label"] and kev[kv]["matching_assets"] is None
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves/{kv}").json()["kev_due_label"].startswith("External deadline")


def test_missing_score_is_unscored_and_a_rejected_record_leaves_the_active_lists(app, owner, tenant, live):
    un, rj = cve_id(), cve_id()
    run_nvd(owner, [nvd_item(un), nvd_item(rj, 5.0)])
    a = Client(app, tenant["a"])
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves?q={un}").json()["items"][0]["severity"] == "unscored"
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves?severity=unscored&q={un}").json()["total"] == 1
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves?q={rj}").json()["total"] == 1
    run_nvd(owner, [nvd_item(rj, 5.0, status="Rejected", modified="2026-12-30T01:00:00.000")])
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves?q={rj}").json()["total"] == 0
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves/{rj}").json()["state"] == "rejected"      # still readable by id, never in the active list
    with owner.connect() as c:
        assert "rejected" in {r[0] for r in c.execute(text("SELECT kind FROM novrsoc.cti_changes WHERE entity_id = :c"), {"c": rj})}


def test_an_incomplete_version_match_stays_under_review(app, owner, tenant, live):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 6.0, configs=cpe("zeta", "gizmo")), nvd_item(cve_id(), 6.0, configs=cpe("zeta", "gizmo", "2.1"))])
    a = Client(app, tenant["a"])
    aff = a.get(f"/api/v1/cti/vulnerabilities/all-cves/{cid}").json()["affected"]
    assert aff and aff[0]["review"] is True
    prod = a.get("/api/v1/cti/vulnerabilities/products?q=gizmo&vendor=zeta").json()["items"]
    assert prod[0]["incomplete_matches"] >= 1 and "2.1" in prod[0]["affected_versions"]
    ven = a.get("/api/v1/cti/vulnerabilities/vendors?q=zeta").json()["items"]
    assert ven[0]["vendor"] == "zeta" and ven[0]["products"] == 1 and ven[0]["cves"] >= 2


def test_an_interrupted_run_keeps_its_cursor_and_the_retry_completes_without_duplicates(owner, live):
    cid = cve_id()
    items = [nvd_item(cid, 5.0), nvd_item(cve_id(), 5.0), nvd_item(cve_id(), 5.0)]
    calls = {"n": 0}

    def flaky(url, params):
        calls["n"] += 1
        if params["startIndex"] >= 2:
            raise RuntimeError("connection reset")
        return {"totalResults": 3, "vulnerabilities": items[:2]}
    r = runner.run_source(owner, "nvd", runner.nvd_produce(flaky, now=lambda: NOW))
    assert r["status"] == "failed"
    with owner.connect() as c:
        s = c.execute(text("SELECT cursor, consecutive_failures, last_error_code, next_run_at FROM novrsoc.cti_sources WHERE key = 'nvd'")).one()
    assert s.cursor == {} and s.consecutive_failures == 1 and s.next_run_at > datetime.now(timezone.utc), "the watermark did not move; a retry is scheduled"
    r2 = run_nvd(owner, items)
    assert r2["status"] == "succeeded"
    with owner.connect() as c:
        assert json.dumps(c.execute(text("SELECT cursor FROM novrsoc.cti_sources WHERE key = 'nvd'")).scalar()).count("watermark") == 1
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": cid}).scalar() == 1


def test_a_malformed_record_is_quarantined_and_the_run_continues(owner, live):
    good = cve_id()
    r = run_nvd(owner, [{"cve": {"id": "not-a-cve"}}, nvd_item(good, 4.0)])
    assert r["accepted"] == 1 and r["rejected"] == 1
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_quarantine WHERE reason LIKE 'unparseable NVD%' AND created_at > now() - interval '1 minute'")).scalar() >= 1


def test_the_cve_program_needs_its_baseline_and_retry_after_is_respected(owner, live):
    r = runner.run_source(owner, "cve_program", runner.cve_program_produce(lambda u, p: {"sha": "x"}))
    assert r["status"] == "failed"
    with owner.connect() as c:
        assert c.execute(text("SELECT last_error_code FROM novrsoc.cti_sources WHERE key = 'cve_program'")).scalar() == "baseline_required"

    def limited(url, params):
        raise runner.RetryLater(900)
    runner.run_source(owner, "nvd", runner.nvd_produce(limited, now=lambda: NOW))
    with owner.connect() as c:
        due, code = c.execute(text("SELECT next_run_at, last_error_code FROM novrsoc.cti_sources WHERE key = 'nvd'")).one()
    assert code == "rate_limited" and due > datetime.now(timezone.utc) + timedelta(minutes=14)


# ---------------------------------------------------------------- rights and administration
def test_a_source_without_display_rights_contributes_nothing(app, owner, tenant, live):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 9.0)])
    a = Client(app, tenant["a"])
    assert a.get(f"/api/v1/cti/vulnerabilities/all-cves?q={cid}").json()["items"][0]["severity"] == "critical"
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET display_allowed = false WHERE key = 'nvd'"))
    d = a.get(f"/api/v1/cti/vulnerabilities/all-cves/{cid}").json()
    assert d["statements"] == [] and d["severity"] == "unscored" and d["sources"] == []


def test_source_health_marks_stale_after_two_missed_checks_and_operators_control_connections(app, owner, tenant, live, world):
    m, a = Client(app, "admin"), Client(app, tenant["a"])
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET last_success_at = now() - interval '2 days', consecutive_failures = 0 WHERE key = 'nvd'"))
    h = {i["key"]: i for i in m.get("/api/v1/cti/sources/feed-health").json()["items"]}
    assert h["nvd"]["state"] == "stale" and h["carpathian"]["state"] == "gated"
    assert any(b["key"] == "nvd" and b["state"] == "stale" for b in a.get("/api/v1/cti/vulnerabilities/all-cves?limit=1").json()["source_health"])
    # a platform operator may pause a source; a denied source can never be enabled
    op = Client(app, "admin")
    assert Client(app, tenant["m"]).put("/api/v1/cti/sources/connections/nvd", {"enabled": False}).status_code == 403, "only platform operators control global sources"
    assert op.put("/api/v1/cti/sources/connections/carpathian", {"enabled": True}).status_code == 409
    assert op.put("/api/v1/cti/sources/connections/nvd", {"enabled": False, "reason": "maintenance"}).json()["enabled"] is False


def test_lists_page_with_a_cursor_and_cap_the_limit(app, owner, tenant, live):
    ids = sorted(cve_id() for _ in range(3))
    run_nvd(owner, [nvd_item(i, 5.0, modified=f"2026-12-29T10:0{k}:00.000") for k, i in enumerate(ids)])
    a = Client(app, tenant["a"])
    p1 = a.get("/api/v1/cti/vulnerabilities/all-cves?limit=2&from=2026-12-01T00:00:00Z").json()
    assert len(p1["items"]) == 2 and p1["next_cursor"]
    p2 = a.get(f"/api/v1/cti/vulnerabilities/all-cves?limit=2&from=2026-12-01T00:00:00Z&cursor={p1['next_cursor']}").json()
    assert not ({i["cve_id"] for i in p1["items"]} & {i["cve_id"] for i in p2["items"]})
    assert len(a.get("/api/v1/cti/vulnerabilities/all-cves?limit=5000").json()["items"]) <= 100
    assert a.get("/api/v1/cti/vulnerabilities/all-cves?cursor=%%%").status_code == 422
    assert a.get("/api/v1/cti/entities/CVE-2099-00000").status_code == 404
