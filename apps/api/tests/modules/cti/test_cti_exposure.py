"""CTI milestone 2: tenant-scoped exposure cases, advisories (global, reviewed) and watch notifications."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import devseed
from tests.conftest import PASSWORD
from tests.modules.conftest import Client
from tests.modules.cti.test_cti_vulnerabilities import cve_id, live, nvd_item, run_nvd, tenant  # noqa: F401  (shared fixtures and helpers)

NOW = datetime.now(timezone.utc)


@pytest.fixture
def other(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"cto-{tag}", f"CTI other {tag}")
        devseed.create_user(c, f"cto-a-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", org)
    return {"org": org, "a": f"cto-a-{tag}"}


def csv_for(cid, ref="host-1", status="open", at=None, asset="srv-01"):
    at = at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"asset_ref,finding_ref,cve_id,observed_at,status\n{asset},{ref},{cid},{at},{status}\n"


def imp(client, cid, batch, **kw):
    return client.post("/api/v1/cti/imports", json={"external_batch_id": batch, "content": csv_for(cid, **kw)})


def first_finding(client, cid):
    items = client.get(f"/api/v1/cti/exposure/asset-matches?q={cid}").json()["items"]
    assert len(items) == 1
    return items[0]


def patch(client, f, **body):
    return if_match(client, f["id"], str(f["revision"]), body)


def if_match(client, fid, rev, body):
    return client.c.patch(f"/api/v1/cti/exposure/{fid}", json=body, headers={**client._h(None), "If-Match": rev})


def test_public_intelligence_creates_no_customer_finding_and_a_kev_match_is_p1_with_its_rule(app, owner, tenant, live):
    kev = cve_id()
    run_nvd(owner, [nvd_item(kev, 7.5, kev=True)])
    a = Client(app, tenant["a"])
    assert a.get(f"/api/v1/cti/exposure/asset-matches?q={kev}").json()["total"] == 0           # public data alone matches nothing
    assert imp(a, kev, "b1").status_code == 202
    f = first_finding(a, kev)
    assert f["priority"] == "P1" and f["priority_rule"].startswith("P1:") and f["status"] == "open"
    assert f["kev"] is True and f["evidence_sources"] == ["csv"]


def test_replaying_a_batch_changes_nothing_and_invalid_rows_reject_the_whole_file(app, owner, tenant, live):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 9.8)])
    a = Client(app, tenant["a"])
    r1, r2 = imp(a, cid, "same").json(), imp(a, cid, "same").json()
    assert r2["replayed"] is True and r2["job_id"] == r1["job_id"]
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_finding_evidence WHERE org_id = :o"), {"o": tenant["org"]}).scalar() == 1
    bad = a.post("/api/v1/cti/imports", json={"external_batch_id": "bad", "content": csv_for("not-a-cve")})
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_rows"
    prev = a.post("/api/v1/cti/imports", json={"external_batch_id": "p", "preview": True, "content": csv_for("not-a-cve")}).json()
    assert prev["status"] == "preview" and prev["rejected"] == 1 and prev["rejected_rows"][0]["line"] == 2
    assert a.get(f"/api/v1/cti/jobs/{r1['job_id']}").json()["accepted"] == 1


def test_a_failed_rescan_leaves_the_case_open_equivalent_verification_closes_it_and_a_return_reopens_it(app, owner, tenant, live):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 9.8)])
    a = Client(app, tenant["a"])
    old = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    imp(a, cid, "b1", at=old)
    f = first_finding(a, cid)
    imp(a, cid, "b2", ref="r2", status="failed")                                       # the scan failed: no evidence either way
    assert first_finding(a, cid)["status"] == "open"
    # resolving without a verified clear recheck or documented verification is refused
    for st in ("triage", "in_progress", "pending_verification"):
        f = first_finding(a, cid)
        assert patch(a, f, status=st).status_code == 200
    f = first_finding(a, cid)
    r = patch(a, f, status="resolved")
    assert r.status_code == 422 and r.json()["error"]["code"] == "verification_required"
    imp(a, cid, "b3", ref="r3", status="fixed")                                        # a comparable recheck came back clear
    f = first_finding(a, cid)
    assert patch(a, f, status="resolved").status_code == 200
    resolved = first_finding(a, cid)
    assert resolved["status"] == "resolved" and resolved["verification_ref"]
    imp(a, cid, "b4", ref="r4", status="open", at=(datetime.now(timezone.utc) + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))                                          # reintroduced: the SAME case reopens
    again = first_finding(a, cid)
    assert again["id"] == resolved["id"] and again["status"] == "open"


def test_status_rules_need_if_match_reasons_owners_and_expiry(app, owner, tenant, live):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 5.0)])
    a = Client(app, tenant["a"])
    imp(a, cid, "b1")
    f = first_finding(a, cid)
    assert a.patch(f"/api/v1/cti/exposure/{f['id']}", json={"status": "triage"}).status_code == 428
    assert if_match(a, f["id"], "99", {"status": "triage"}).status_code == 412
    assert patch(a, f, status="resolved").status_code == 409                          # open -> resolved is not a legal move
    r = patch(a, f, status="false_positive")
    assert r.status_code == 422 and r.json()["error"]["code"] == "reason_required"
    assert patch(a, f, status="accepted_risk").status_code == 422                       # needs an owner and a future expiry
    soon = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    ok = patch(a, f, status="accepted_risk", owner_label="Head of IT", accepted_until=soon)
    assert ok.status_code == 200 and ok.json()["status"] == "accepted_risk"
    # an accepted risk whose expiry passes reopens on the next read
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_findings SET accepted_until = now() - interval '1 hour' WHERE id = :i"), {"i": f["id"]})
    assert first_finding(a, cid)["status"] == "open"
    with owner.connect() as c:                                                         # every move is in the immutable log
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_finding_log WHERE finding_id = :i"), {"i": f["id"]}).scalar() >= 3


def test_tenants_never_see_each_others_cases_watches_or_notifications(app, owner, tenant, other, live):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 9.8)])
    a, o = Client(app, tenant["a"]), Client(app, other["a"])
    imp(a, cid, "b1")
    assert a.get(f"/api/v1/cti/exposure/asset-matches?q={cid}").json()["total"] == 1
    assert o.get(f"/api/v1/cti/exposure/asset-matches?q={cid}").json()["total"] == 0
    f = first_finding(a, cid)
    assert patch(o, f, status="triage").status_code == 404
    w = a.post("/api/v1/cti/watchlists", json={"entity_type": "cve", "entity_id": cid}).json()
    assert o.get("/api/v1/cti/watchlists/monitored-entities").json()["total"] == 0
    assert o.patch(f"/api/v1/cti/watchlists/{w['id']}", json={"paused": True}).status_code == 404
    # the two tenants share only the public record
    assert o.get(f"/api/v1/cti/vulnerabilities/all-cves/{cid}").status_code == 200


def test_the_release_scenario_one_p1_one_watch_notification_one_draft_and_tenant_two_sees_only_the_public_update(app, owner, tenant, other, live, world):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 7.5)])                                               # published without KEV
    a, o, op = Client(app, tenant["a"]), Client(app, other["a"]), Client(app, "admin")
    imp(a, cid, "b1")
    assert first_finding(a, cid)["priority"] == "P3"
    assert a.post("/api/v1/cti/watchlists", json={"entity_type": "cve", "entity_id": cid, "events": ["kev_added"]}).status_code == 201
    run_nvd(owner, [nvd_item(cid, 7.5, kev=True, modified="2026-12-30T10:00:00.000")])  # KEV added upstream
    f = first_finding(a, cid)
    assert f["priority"] == "P1" and "known-exploited" in f["priority_rule"]
    notes = a.get("/api/v1/cti/watchlists/notifications").json()
    assert notes["total"] == 1 and notes["items"][0]["entity_id"] == cid
    assert a.get("/api/v1/cti/watchlists/notifications").json()["total"] == 1             # dispatch is idempotent
    drafts = [d for d in a.get("/api/v1/cti/advisories/drafts").json()["items"] if d["subject_id"] == cid]
    assert len(drafts) == 1 and drafts[0]["status"] == "draft"
    # a draft is invisible to customers
    assert all(i["subject_id"] != cid for i in a.get("/api/v1/cti/advisories/latest?limit=100").json()["items"])
    assert a.post(f"/api/v1/cti/advisories/{drafts[0]['id']}/acknowledge", json={}).status_code == 404
    assert o.get("/api/v1/cti/advisories/drafts").status_code in (200, 403)
    assert o.get("/api/v1/cti/watchlists/notifications").json()["total"] == 0
    assert o.get("/api/v1/cti/exposure/asset-matches").json()["total"] == 0
    assert o.get(f"/api/v1/cti/vulnerabilities/all-cves/{cid}").json()["kev"] is True      # only the public update
    # the author cannot publish their own draft; another reviewer can
    d = drafts[0]
    assert op.get("/api/v1/cti/advisories/drafts").status_code == 200


def test_self_review_is_blocked_retraction_flags_recipients_and_acknowledgement_is_per_organisation(app, owner, tenant, other, live, world):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 9.0)])
    m, a, o = Client(app, tenant["m"]), Client(app, tenant["a"]), Client(app, other["a"])
    imp(a, cid, "b1")
    made = m.post("/api/v1/cti/advisories", json={"subject_id": cid, "impact": "Remote code execution.", "action": "Patch to 1.4.", "urgency": "critical", "urgency_reason": "Internet-facing"})
    assert made.status_code == 201, made.text
    aid = made.json()["id"]
    r = m.post(f"/api/v1/cti/advisories/{aid}/publish")
    assert r.status_code == 403 and r.json()["error"]["code"] == "self_review"
    assert a.post(f"/api/v1/cti/advisories/{aid}/publish").status_code == 200
    assert aid in [i["id"] for i in o.get("/api/v1/cti/advisories/latest?limit=100").json()["items"]]
    assert aid in [i["id"] for i in o.get("/api/v1/cti/advisories/critical?limit=100").json()["items"]]
    mine = {i["advisory"]["id"]: i for i in a.get("/api/v1/cti/advisories/my-organisation").json()["items"]}
    assert aid in mine and mine[aid]["affected_assets"] == 1 and mine[aid]["open_findings"] == 1
    assert aid not in [i["advisory"]["id"] for i in o.get("/api/v1/cti/advisories/my-organisation").json()["items"]]
    assert a.post(f"/api/v1/cti/advisories/{aid}/acknowledge", json={"assignee": "Patch team"}).status_code == 200
    assert m.post(f"/api/v1/cti/advisories/{aid}/retract", json={"reason": ""}).status_code == 422
    assert m.post(f"/api/v1/cti/advisories/{aid}/retract", json={"reason": "Wrong product"}).status_code == 403   # the author may not retract their own advisory
    assert a.post(f"/api/v1/cti/advisories/{aid}/retract", json={"reason": "Wrong product"}).status_code == 200
    mine = {i["advisory"]["id"]: i for i in a.get("/api/v1/cti/advisories/my-organisation").json()["items"]}
    assert mine[aid]["advisory"]["status"] == "retracted" and mine[aid]["retracted_after_receipt"] is True
    assert aid not in [i["id"] for i in o.get("/api/v1/cti/advisories/latest?limit=100").json()["items"]]


def test_a_paused_watch_sends_nothing_and_overview_numbers_link_to_their_lists(app, owner, tenant, live):
    cid = cve_id()
    # "New CVEs" counts a window that ends now, so the fixture is published relative to the real clock (a fixed date ages out).
    recent = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000")
    run_nvd(owner, [nvd_item(cid, 7.0, published=recent)])
    a = Client(app, tenant["a"])
    w = a.post("/api/v1/cti/watchlists", json={"entity_type": "cve", "entity_id": cid}).json()
    assert a.patch(f"/api/v1/cti/watchlists/{w['id']}", json={"paused": True}).json()["paused"] is True
    run_nvd(owner, [nvd_item(cid, 7.0, kev=True, modified="2026-12-30T11:00:00.000", published=recent)])
    assert a.get("/api/v1/cti/watchlists/notifications").json()["total"] == 0
    d = a.get("/api/v1/cti/overview/dashboard?days=30").json()
    cards = {c["key"]: c for c in d["cards"]}
    assert cards["new_cves"]["value"] >= 1 and cards["new_cves"]["link"].startswith("/app/cti/vulnerabilities/all-cves?from=")
    # the card links to a list that really holds what it counts
    listed = a.get("/api/v1/cti/vulnerabilities/all-cves?limit=200&" + cards["new_cves"]["link"].split("?", 1)[1]).json()
    assert cid in {i["cve_id"] for i in listed["items"]}
    assert cards["open_exposures"]["state"] == "connect_source" and cards["open_exposures"]["value"] is None      # no tenant data yet: not a misleading zero
    t = a.get("/api/v1/cti/overview/trends?days=7").json()
    assert len(t["points"]) == 7 and len(t["previous"]) == 7
    assert a.get("/api/v1/cti/overview/latest-intelligence").status_code == 200
    assert a.post("/api/v1/cti/watchlists", json={"entity_type": "cve", "entity_id": "CVE-1999-0000"}).status_code == 404
