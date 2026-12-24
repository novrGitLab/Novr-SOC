"""Unified findings: source-scoped detection state and resolution (a source closes only its own findings, silence is never evidence),
cross-source de-duplication of counts, reopen on re-detection."""
import uuid

from sqlalchemy import text

from app.assets import reconcile
from app.db.session import set_context
from app.modules.assets import ingest_agent_vulnerabilities


def _doc(agent, cve, pkg="openssl"):
    return {"agent": {"id": agent}, "vulnerability": {"id": cve, "severity": "high", "score": {"base": 7.5}},
            "package": {"name": pkg, "version": "1.0"}}


class _Inventory:
    def __init__(self, agent, docs):
        self.agent, self.docs = agent, docs

    def agent_vulnerabilities(self, scope, allowed):
        assert self.agent in allowed
        return self.docs


def _asset(owner, org, agent):
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        return reconcile.upsert(c, reconcile.Observation("wazuh", "host", f"h-{agent}", [("wazuh_agent", agent)]), "test").asset_id


def _run(app_engine, org, agent, docs, active=None):
    life: dict = {}
    with app_engine.begin() as c:
        set_context(c, org_id=org)
        ingest_agent_vulnerabilities(c, _Inventory(agent, docs), None, active, life)
    return life


def _row(owner, org, cve):
    with owner.connect() as c:
        return c.execute(text("""SELECT * FROM novrsoc.vms_findings WHERE org_id = :o AND source = 'wazuh_agent' AND check_id = :c"""),
                         {"o": org, "c": cve}).one()


def _age(owner, org, cve):
    with owner.begin() as c:           # make the "not detected" observation older than the recheck window
        c.execute(text("""UPDATE novrsoc.vms_findings SET not_detected_since = now() - interval '1 hour'
                          WHERE org_id = :o AND check_id = :c"""), {"o": org, "c": cve})


def test_wazuh_absence_is_not_detected_then_verified_only_after_two_assessments(app_engine, owner, world):
    org = world.alpha
    agent = str(60000 + uuid.uuid4().int % 9000)
    cve, other = f"CVE-2030-{uuid.uuid4().int % 9000 + 1000}", f"CVE-2031-{uuid.uuid4().int % 9000 + 1000}"
    _asset(owner, org, agent)
    _run(app_engine, org, agent, [_doc(agent, cve), _doc(agent, other, "zlib")])
    assert _row(owner, org, cve).detection_state == "detected"

    _run(app_engine, org, agent, [_doc(agent, other, "zlib")])               # one snapshot without it
    r = _row(owner, org, cve)
    assert r.detection_state == "not_detected" and r.status == "open" and r.missed_observations == 1 and r.not_detected_since is not None

    _run(app_engine, org, agent, [_doc(agent, other, "zlib")])               # a second one immediately: still not enough time
    assert _row(owner, org, cve).status == "open"

    _age(owner, org, cve)
    life = _run(app_engine, org, agent, [_doc(agent, other, "zlib")])
    r = _row(owner, org, cve)
    assert life["verified"] >= 1 and r.status == "verified" and r.resolution_basis == "source_reassessment" and r.resolved_at is not None
    assert _row(owner, org, other).status == "open"                          # the one Wazuh still reports is untouched

    _run(app_engine, org, agent, [_doc(agent, cve), _doc(agent, other, "zlib")])   # it comes back
    r = _row(owner, org, cve)
    assert r.status == "reopened" and r.detection_state == "detected" and r.resolution_basis == "" and r.resolved_at is None


def test_fixed_pending_verification_is_verified_by_the_first_confirming_assessment(app_engine, owner, world):
    org = world.alpha
    agent = str(61000 + uuid.uuid4().int % 900)
    cve, other = f"CVE-2032-{uuid.uuid4().int % 9000 + 1000}", f"CVE-2033-{uuid.uuid4().int % 9000 + 1000}"
    _asset(owner, org, agent)
    _run(app_engine, org, agent, [_doc(agent, cve), _doc(agent, other, "zlib")])
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.vms_findings SET status = 'fixed_pending_verification' WHERE org_id = :o AND check_id = :c"), {"o": org, "c": cve})
    _run(app_engine, org, agent, [_doc(agent, other, "zlib")])
    assert _row(owner, org, cve).status == "verified"


def test_another_source_never_closes_a_finding_and_silence_is_not_evidence(app_engine, owner, world):
    org = world.alpha
    agent = str(62000 + uuid.uuid4().int % 900)
    cve, other = f"CVE-2034-{uuid.uuid4().int % 9000 + 1000}", f"CVE-2035-{uuid.uuid4().int % 9000 + 1000}"
    asset = _asset(owner, org, agent)
    _run(app_engine, org, agent, [_doc(agent, cve), _doc(agent, other, "zlib")])
    with owner.begin() as c:    # a Greenbone finding for the same CVE on the same asset
        c.execute(text("""INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, title, severity, cves, priority, risk_score, source, asset_id)
                          VALUES (:o, :k, '10.0.0.9', 'gb', 'critical', :cves, 'P1', 95, 'vuln_openvas', :a)"""),
                  {"o": org, "k": f"gb-{uuid.uuid4().hex}", "cves": [cve], "a": asset})
    # the Wazuh agent is NOT active: its findings become not_assessed and nothing is closed
    _run(app_engine, org, agent, [], active=set())
    r = _row(owner, org, cve)
    assert r.detection_state == "not_assessed" and r.status == "open"
    # an empty snapshot while findings exist never closes anything
    life = _run(app_engine, org, agent, [], active={agent})
    assert life["skipped"] >= 1 and _row(owner, org, cve).status == "open"
    # Wazuh stops reporting the CVE: only the Wazuh row changes, the Greenbone row stays open and detected
    _run(app_engine, org, agent, [_doc(agent, other, "zlib")], active={agent})
    _age(owner, org, cve)
    _run(app_engine, org, agent, [_doc(agent, other, "zlib")], active={agent})
    with owner.connect() as c:
        rows = {r.source: r for r in c.execute(text("SELECT source, status, detection_state, group_key FROM novrsoc.vms_findings WHERE org_id = :o AND :c = ANY(cves)"),
                                               {"o": org, "c": cve})}
    assert rows["vuln_openvas"].status == "open" and rows["vuln_openvas"].detection_state == "detected"
    assert rows["wazuh_agent"].status == "verified"
    assert rows["wazuh_agent"].group_key == rows["vuln_openvas"].group_key   # same asset + CVE: counted once


def test_report_counts_one_exposure_per_asset_and_cve(as_user, app_engine, owner, world):
    org = world.alpha
    agent = str(63000 + uuid.uuid4().int % 900)
    cve = f"CVE-2036-{uuid.uuid4().int % 9000 + 1000}"
    asset = _asset(owner, org, agent)
    before = as_user("manager").get("/api/v1/vms/report", org=org).json()["by_severity"]
    _run(app_engine, org, agent, [_doc(agent, cve)])
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, title, severity, cves, priority, risk_score, source, asset_id)
                          VALUES (:o, :k, '10.0.0.8', 'gb', 'critical', :cves, 'P1', 95, 'vuln_openvas', :a)"""),
                  {"o": org, "k": f"gb-{uuid.uuid4().hex}", "cves": [cve], "a": asset})
    after = as_user("manager").get("/api/v1/vms/report", org=org).json()["by_severity"]
    assert sum(after.values()) - sum(before.values()) == 1                      # two sources, one exposure
    listed = as_user("manager").get(f"/api/v1/vms/findings?asset_id={asset}", org=org).json()["items"]
    assert len(listed) == 2 and all(f["also_reported_by"] for f in listed)     # both evidence rows stay visible, cross-referenced
