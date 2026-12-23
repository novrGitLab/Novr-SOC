"""NovrVMS assessment reports end to end: outcome, coverage, inventory and finding snapshots, comparison, history preservation, exports,
idempotency, failure and interruption, and tenant isolation. Real API and database."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.connectors import registry
from app.novrvms import reports, service as svc
from tests.helpers.fake_manager import FakeManager
from tests.modules.portal.test_novrvms import AUTH, OS, _advisory, _enroll, _inv, _now, _register
from tests.modules.portal.test_portals import admin, client, enable, host, papp, tenants  # noqa: F401  (fixtures)

V = "/api/v1/novrvms"


@pytest.fixture(scope="module")
def manager():
    fake = FakeManager()
    fake._next = 7000                       # agent ids are global: stay clear of the other modules' fake managers
    previous = registry.enrollment_factory
    registry.enrollment_factory = lambda env, app_env: fake.client()
    registry.reset_enrollment()
    yield fake
    registry.enrollment_factory = previous
    registry.reset_enrollment()


def _steps(*names, bad=()):
    return {"steps": [{"name": n, "status": "failed" if n in bad else "ok", "count": 3, "detail": "boom" if n in bad else ""} for n in names]}


def _sub(c, cred, pkgs, *, kind="full", removed=(), collection="ok", started_ago=4):
    body = _inv("a-" + uuid.uuid4().hex, pkgs, kind, removed)
    body["started_at"] = (datetime.now(timezone.utc) - timedelta(seconds=started_ago)).isoformat()
    body["hostname"] = "report-host"
    if collection == "ok":
        body["collection"] = _steps("dpkg")
    elif collection == "failed":
        body["collection"] = _steps("dpkg", "hotfixes", bad=("hotfixes",))
    r = c.post(f"{V}/agent/assessments", headers=AUTH(cred), json=body)
    assert r.status_code == 202, r.text
    return body["assessment_id"], r.json()


def _pk(mgr, assessment_id):
    return next(a["id"] for a in mgr.get(f"{V}/assessments?limit=200").json()["items"] if a["assessment_id"] == assessment_id)


def _setup(papp, tenants, key, tag):
    t = tenants[key]
    enable(papp, t)
    admin(papp).post(f"/api/v1/admin/organizations/{t.id}/agent-group")
    mgr, agent = client(papp, t.sub, t.mgr), client(papp, t.sub)
    cred, asset = _enroll(papp, t, tag)
    _register(agent, cred)
    return t, mgr, agent, cred, asset


def test_a_report_explains_what_was_assessed_found_and_changed_and_history_is_preserved(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep1")
    pkg = f"rp{uuid.uuid4().hex[:6]}"
    cve = f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}"
    _advisory(mgr, pkg, "2.0-1", cve)

    a1, out1 = _sub(agent, cred, [(pkg, "1.0-1"), ("coreutils", "9.1-1")])
    assert out1["state"] == "processed"
    r1 = mgr.get(f"{V}/assessments/{_pk(mgr, a1)}").json()
    assert r1["assessment"]["outcome"] == "completed" and r1["assessment"]["kind"] == "full"
    assert r1["assessment"]["duration_ms"] and r1["assessment"]["duration_ms"] >= 3000          # start and completion are both recorded
    assert r1["asset"]["name"] and r1["asset"]["hostname"] == "report-host" and r1["asset"]["os"]["family"] == "debian"
    assert r1["conclusion"] == "vulnerabilities_found" and r1["severity_counts"]["critical"] + r1["severity_counts"]["high"] + r1["severity_counts"]["medium"] \
        + r1["severity_counts"]["low"] + r1["severity_counts"]["info"] == 1
    assert r1["inventory"]["package_count"] == 2 and r1["inventory"]["added"] == 2 and r1["inventory"]["baseline_available"] is False
    assert r1["coverage"]["inventory"]["state"] == "assessed" and r1["coverage"]["vulnerability_matching"]["state"] == "assessed"
    assert r1["coverage"]["limitations"] and r1["warnings"] == [] and r1["errors"] == []
    assert r1["comparison"]["available"] is False and "no earlier" in r1["comparison"]["reason_unavailable"]       # nothing to compare with: said so
    f = r1["findings"][0]
    assert f["cve_id"] == cve and f["change"] == "new" and f["package_name"] == pkg and f["installed_version"] == "1.0-1" and f["fixed_version"] == "2.0-1"
    assert f["match_confidence"] == "high" and f["match_rationale"] and f["evidence"] and f["remediation_eligible"] is True and f["remediation_recommendation"]
    assert f["status"] and f["first_detected_at"] and f["description"] == "t"
    assert r1["findings_total"] == 1 and r1["resolved"] == []

    # the second scan: the package is upgraded (finding resolved), one package added, one removed
    a2, out2 = _sub(agent, cred, [(pkg, "2.0-1"), ("curl", "7.88-1")], started_ago=2)
    assert out2["resolved_findings"] == 1
    r2 = mgr.get(f"{V}/assessments/{_pk(mgr, a2)}").json()
    assert r2["comparison"]["available"] is True and r2["comparison"]["previous_assessment_id"] == r1["assessment"]["id"]
    assert r2["comparison"]["resolved"] == 1 and r2["comparison"]["new"] == 0
    assert (r2["inventory"]["added"], r2["inventory"]["changed"], r2["inventory"]["removed"]) == (1, 1, 1)
    assert r2["findings_total"] == 0 and r2["resolved"][0]["cve_id"] == cve and r2["resolved"][0]["change"] == "resolved" and r2["conclusion"] == "no_vulnerabilities_detected"
    pk2 = mgr.get(f"{V}/assessments/{_pk(mgr, a2)}/packages", params={"change": "changed"}).json()
    assert pk2["total"] == 1 and pk2["items"][0]["name"] == pkg and pk2["items"][0]["previous_version"] == "1.0-1" and pk2["items"][0]["version"] == "2.0-1"
    assert [p["name"] for p in mgr.get(f"{V}/assessments/{_pk(mgr, a2)}/packages", params={"change": "removed"}).json()["items"]] == ["coreutils"]

    # history: the FIRST report is exactly as it was (a later scan never rewrites an earlier one)
    again = mgr.get(f"{V}/assessments/{_pk(mgr, a1)}").json()
    assert again["findings"][0]["change"] == "new" and again["inventory"] == r1["inventory"] and again["conclusion"] == "vulnerabilities_found"
    assert again["findings"][0]["installed_version"] == "1.0-1"

    # the vulnerability's own history across scans
    det = mgr.get(f"{V}/vulnerabilities/{f['finding_id']}").json()
    assert [o["change"] for o in det["observations"]] == ["resolved", "new"]
    # filters: by assessment and by search text
    assert mgr.get(f"{V}/vulnerabilities", params={"assessment_id": _pk(mgr, a1)}).json()["total"] == 1
    assert mgr.get(f"{V}/vulnerabilities", params={"q": pkg[:5], "asset_id": asset}).json()["total"] == 1
    assert mgr.get(f"{V}/vulnerabilities", params={"q": "no-such-thing", "asset_id": asset}).json()["total"] == 0

    # re-submitting and re-processing are idempotent: no second snapshot, same counts
    dup = agent.post(f"{V}/agent/assessments", headers=AUTH(cred), json={**_inv(a1, [(pkg, "1.0-1"), ("coreutils", "9.1-1")]), "collection": _steps("dpkg")})
    assert dup.json()["duplicate"] is True
    assert mgr.get(f"{V}/assessments/{_pk(mgr, a1)}").json()["findings_total"] == 1


def test_a_partial_assessment_is_never_a_clean_scan(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep2")
    a, out = _sub(agent, cred, [("coreutils", "9.1-1")], collection="failed")
    rep = mgr.get(f"{V}/assessments/{_pk(mgr, a)}").json()
    assert rep["assessment"]["outcome"] == "partial" and rep["coverage"]["inventory"]["state"] == "incomplete"
    assert any(e["code"] == "collection_step_failed" and "hotfixes" in e["message"] for e in rep["errors"])
    assert rep["conclusion"] in ("incomplete", "vulnerabilities_found") and rep["conclusion"] != "no_vulnerabilities_detected"
    assert mgr.get(f"{V}/assessments", params={"outcome": "partial"}).json()["total"] >= 1


def test_no_advisory_data_means_not_assessed_not_clean(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "zeta", "rep3")            # this organization has imported no advisories
    a, out = _sub(agent, cred, [("coreutils", "9.1-1")])
    rep = mgr.get(f"{V}/assessments/{_pk(mgr, a)}").json()
    assert rep["assessment"]["outcome"] == "completed_with_warnings" and rep["conclusion"] == "not_assessed"
    assert rep["coverage"]["vulnerability_matching"]["state"] == "not_assessed" and rep["coverage"]["vulnerability_matching"]["advisory_count"] == 0
    assert any(w["code"] == "no_advisory_data" for w in rep["warnings"]) and "NOT evidence" in rep["conclusion_detail"]


def test_an_older_agent_without_collection_detail_gets_a_warning_not_a_clean_bill(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep4")
    a, out = _sub(agent, cred, [("coreutils", "9.1-1")], collection="none")
    rep = mgr.get(f"{V}/assessments/{_pk(mgr, a)}").json()
    assert rep["assessment"]["outcome"] == "completed_with_warnings" and any(w["code"] == "no_collection_detail" for w in rep["warnings"])


def test_a_failed_collection_is_recorded_and_unprocessable(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep5")
    aid = "a-" + uuid.uuid4().hex
    body = {"assessment_id": aid, "collected_at": _now(), "agent_version": "1.1.0", "os": OS, "hostname": "h", "error": "dpkg-query was not found",
            "collection": _steps("dpkg", bad=("dpkg",))}
    r = agent.post(f"{V}/agent/assessments/failed", headers=AUTH(cred), json=body)
    assert r.status_code == 202 and r.json()["state"] == "failed", r.text
    assert agent.post(f"{V}/agent/assessments/failed", headers=AUTH(cred), json=body).json()["duplicate"] is True        # idempotent
    rep = mgr.get(f"{V}/assessments/{_pk(mgr, aid)}").json()
    assert rep["assessment"]["outcome"] == "failed" and rep["conclusion"] == "failed" and "NOT evidence" in rep["conclusion_detail"]
    assert rep["errors"][0]["code"] == "collection_failed" and rep["findings"] == [] and rep["comparison"]["available"] is False
    assert mgr.post(f"{V}/assessments/{_pk(mgr, aid)}/retry").status_code == 409            # nothing to retry: no inventory was ever submitted
    assert agent.post(f"{V}/agent/assessments/failed", json=body).status_code == 401        # the device credential is required


def test_a_stuck_assessment_is_marked_interrupted(papp, tenants, owner):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep6")
    a, _ = _sub(agent, cred, [("coreutils", "9.1-1")])
    pk = _pk(mgr, a)
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(t.id)})
        c.execute(text("UPDATE novrsoc.novrvms_assessments SET state = 'processing', outcome = NULL, received_at = now() - interval '3 hours' WHERE id = :i"), {"i": pk})
        assert svc.sweep(c)["interrupted"] == 1
    rep = mgr.get(f"{V}/assessments/{pk}").json()
    assert rep["assessment"]["outcome"] == "interrupted" and rep["conclusion"] == "interrupted" and rep["errors"][0]["code"] == "interrupted"


def test_exports_are_accurate_audited_and_formula_safe(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep7")
    pkg = f"ex{uuid.uuid4().hex[:6]}"
    _advisory(mgr, pkg, "2.0-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    a, _ = _sub(agent, cred, [(pkg, "1.0-1"), ("coreutils", "9.1-1")])
    pk = _pk(mgr, a)
    js = mgr.get(f"{V}/assessments/{pk}/export")
    assert js.status_code == 200 and js.headers["content-type"].startswith("application/json") and "attachment" in js.headers["content-disposition"]
    assert js.headers["cache-control"] == "no-store"
    doc = json.loads(js.content)
    assert doc["assessment"]["assessment_id"] == a and doc["findings_total"] == len(doc["findings"]) == 1
    fcsv = mgr.get(f"{V}/assessments/{pk}/export", params={"format": "csv", "section": "findings"})
    lines = fcsv.text.strip().split("\r\n")
    assert lines[0].startswith("cve,package,ecosystem") and len(lines) == 2 and pkg in lines[1]
    icsv = mgr.get(f"{V}/assessments/{pk}/export", params={"format": "csv", "section": "inventory"})
    assert icsv.text.count("\r\n") == 3 and "coreutils" in icsv.text                       # header + 2 packages
    assert mgr.get(f"{V}/assessments/{pk}/export", params={"format": "pdf"}).status_code == 422
    assert client(papp, t.sub).get(f"{V}/assessments/{pk}/export").status_code == 401        # not anonymous
    assert reports._cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")" and reports._cell("+1") == "'+1" and reports._cell("@a") == "'@a" and reports._cell("ok") == "ok"
    assert reports._cell(None) == ""


def test_reports_never_cross_tenants(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep8")
    a, _ = _sub(agent, cred, [("coreutils", "9.1-1")])
    pk = _pk(mgr, a)
    other = client(papp, tenants["zeta"].sub, tenants["zeta"].mgr)
    for path in (f"{V}/assessments/{pk}", f"{V}/assessments/{pk}/packages", f"{V}/assessments/{pk}/export", f"{V}/assessments/{pk}/export?format=csv"):
        assert other.get(path).status_code == 404, path
    assert all(i["id"] != pk for i in other.get(f"{V}/assessments?limit=200").json()["items"])
    assert other.get(f"{V}/vulnerabilities", params={"assessment_id": pk}).json()["total"] == 0
    assert mgr.get(f"{V}/assessments", params={"asset_id": str(uuid.uuid4())}).json()["total"] == 0
    # the analyst role of the same tenant can read; an unauthenticated caller cannot
    assert client(papp, t.sub, t.ana).get(f"{V}/assessments/{pk}").status_code == 200
    assert client(papp, t.sub).get(f"{V}/assessments/{pk}").status_code == 401


def test_listing_filters_and_paging(papp, tenants):
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "rep9")
    ids = [_sub(agent, cred, [("coreutils", f"9.{i}-1")])[0] for i in range(3)]
    page = mgr.get(f"{V}/assessments", params={"asset_id": asset, "limit": 2}).json()
    assert page["total"] == 3 and len(page["items"]) == 2 and sum(page["by_outcome"].values()) == 3
    rest = mgr.get(f"{V}/assessments", params={"asset_id": asset, "limit": 2, "offset": 2}).json()
    assert len(rest["items"]) == 1 and {i["assessment_id"] for i in page["items"] + rest["items"]} == set(ids)
    assert page["items"][0]["asset_name"] and page["items"][0]["outcome"]
    assert mgr.get(f"{V}/assessments", params={"asset_id": asset, "kind": "incremental"}).json()["total"] == 0
    assert mgr.get(f"{V}/assessments", params={"outcome": "bogus"}).status_code == 422


# ---------------------------------------------------------------------------------------------------- architecture independence
def _count(owner, org, table):
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        return c.execute(text(f"SELECT count(*) FROM novrsoc.{table}")).scalar_one()


def test_processing_a_scan_creates_no_alerts_cases_or_network_scan_jobs(papp, tenants, owner):
    """NovrVMS is its own pipeline: a finding is not a Wazuh alert, not a SOAR case and not a Greenbone scan."""
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "ind1")
    pkg = f"ind{uuid.uuid4().hex[:6]}"
    _advisory(mgr, pkg, "2.0-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    before = {tb: _count(owner, t.id, tb) for tb in ("alerts", "cases", "vms_scan_jobs")}
    _sub(agent, cred, [(pkg, "1.0-1")])
    assert mgr.get(f"{V}/vulnerabilities", params={"asset_id": asset}).json()["total"] == 1
    assert {tb: _count(owner, t.id, tb) for tb in before} == before


def test_novrvms_reports_do_not_depend_on_wazuh_status(papp, tenants, owner):
    """The Wazuh component of the asset can be in any state (here: never connected) and the NovrVMS report and coverage are unaffected."""
    t, mgr, agent, cred, asset = _setup(papp, tenants, "acme", "ind2")
    a, out = _sub(agent, cred, [("coreutils", "9.1-1")])
    assert out["state"] == "processed"
    rep = mgr.get(f"{V}/assessments/{_pk(mgr, a)}").json()
    assert rep["assessment"]["outcome"] in ("completed", "completed_with_warnings") and rep["coverage"]["inventory"]["state"] == "assessed"
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(t.id)})
        c.execute(text("UPDATE novrsoc.asset_components SET status = 'failed', last_error_code = 'manager_record_missing' WHERE component = 'wazuh'"))
    again = mgr.get(f"{V}/assessments/{_pk(mgr, a)}").json()
    assert again["assessment"]["outcome"] == rep["assessment"]["outcome"] and again["coverage"]["inventory"] == rep["coverage"]["inventory"]
    assert again["findings_total"] == rep["findings_total"]
