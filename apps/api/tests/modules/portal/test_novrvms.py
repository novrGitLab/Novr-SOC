"""NovrVMS end to end against the real API and database: enrollment -> agent registration -> inventory -> findings -> remediation ->
reassessment -> verification, with tenant isolation, revocation, idempotency and the stated safety limits."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import text

import pytest

from app.connectors import registry
from tests.helpers.fake_manager import FakeManager
from tests.modules.portal.test_portals import admin, client, enable, host, papp, tenants  # noqa: F401  (fixtures)


@pytest.fixture(scope="module")
def manager():
    """This module's own fake NovrSIEM manager. Its agent ids start high so they never collide with test_portals' (agent ids are global)."""
    fake = FakeManager()
    fake._next = 5000
    previous = registry.enrollment_factory
    registry.enrollment_factory = lambda env, app_env: fake.client()
    registry.reset_enrollment()
    yield fake
    registry.enrollment_factory = previous
    registry.reset_enrollment()


AUTH = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
OS = {"family": "debian", "name": "Debian GNU/Linux 12", "version": "12 (bookworm)", "version_id": "12", "kernel": "6.1.0", "architecture": "x86_64"}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _enroll(papp, t, tag):
    admin(papp).post(f"/api/v1/admin/organizations/{t.id}/agent-group")          # idempotent: the organization's agent group
    mgr = client(papp, t.sub, t.mgr)
    token = mgr.post("/api/v1/onboarding/device-links", json={}).json()["url"].split("#")[1]
    hw = str(uuid.uuid4())
    r = client(papp, t.sub).post("/api/v1/install/enroll", json={"ticket": token, "hostname": f"nv-{tag}", "os": "linux", "device": {
        "hardware_uuid": hw, "macs": [f"aa:bb:{uuid.uuid4().hex[:2]}:{uuid.uuid4().hex[:2]}:{uuid.uuid4().hex[:2]}:{uuid.uuid4().hex[:2]}"],
        "addresses": ["10.7.7.7"], "platform": "linux", "architecture": "amd64"}})
    assert r.status_code == 201, r.text
    out = r.json()
    asset = next(a for a in mgr.get("/api/v1/assets?limit=500").json()["items"] if a["monitoring"]["wazuh_agent_id"] == out["agent_id"])
    return out["device_credential"], asset["id"]


def _register(c, cred, remediation=True):
    r = c.post("/api/v1/novrvms/agent/register", headers=AUTH(cred), json={
        "version": "1.0.0", "platform": "linux", "architecture": "x86_64",
        "capabilities": {"package_managers": ["apt"], "remediation_enabled": remediation}})
    assert r.status_code == 200, r.text
    return r.json()


def _inv(aid, pkgs, kind="full", removed=()):
    return {"assessment_id": aid, "kind": kind, "collected_at": _now(), "agent_version": "1.0.0", "os": OS, "removed": list(removed),
            "packages": [{"name": n, "version": v, "ecosystem": "dpkg", "arch": "amd64"} for n, v in pkgs]}


def _advisory(mgr, pkg, fixed, cve="CVE-2024-3001"):
    r = mgr.post("/api/v1/novrvms/advisories/osv", json={"source": "osv-test", "records": [{"id": "DSA-T", "aliases": [cve], "summary": "t", "affected": [
        {"package": {"ecosystem": "Debian:12", "name": pkg}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]},
        {"id": "GHSA-x", "aliases": ["CVE-2024-3999"], "affected": [{"package": {"ecosystem": "PyPI", "name": "django"}}]}]})
    assert r.status_code == 200, r.text
    return r.json()


def _findings(mgr, **q):
    return mgr.get("/api/v1/novrvms/vulnerabilities", params=q).json()


def test_full_vulnerability_and_remediation_lifecycle(papp, tenants):
    t = tenants["acme"]
    enable(papp, t)
    admin(papp).post(f"/api/v1/admin/organizations/{t.id}/agent-group")
    mgr, ana, agent = client(papp, t.sub, t.mgr), client(papp, t.sub, t.ana), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "life")
    pkg = f"pkg{uuid.uuid4().hex[:6]}"
    cve = f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}"
    # the agent must register before anything else and an unknown credential is refused everywhere
    assert agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0")])).status_code == 409
    for path in ("/agent/commands",):
        assert agent.get("/api/v1/novrvms" + path, headers=AUTH("z" * 43)).status_code == 401
        assert agent.get("/api/v1/novrvms" + path).status_code == 401
    reg = _register(agent, cred)
    assert reg["assess_now"] and reg["assessment_interval_minutes"] > 0
    st = mgr.get(f"/api/v1/novrvms/assets/{asset}/status").json()
    assert st["installed"] and st["component_status"] == "enrolled" and st["remediation_enabled"] and st["last_assessment"] is None

    # intelligence: OSV import normalises supported distributions and counts the rest as skipped
    imp = _advisory(mgr, pkg, "1.2-1~deb12u2", cve)
    assert imp["imported"] == 1 and imp["skipped"] == 1
    assert _advisory(mgr, pkg, "1.2-1~deb12u2", cve)["imported"] == 0           # idempotent: the same advisory is updated, not duplicated

    # first assessment: accepted AND processed, one finding
    a1 = "a-" + uuid.uuid4().hex
    r = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv(a1, [(pkg, "1.0-1"), ("coreutils", "9.1-1")]))
    assert r.status_code == 202 and r.json()["state"] == "processed" and r.json()["new_findings"] == 1, r.text
    again = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv(a1, [(pkg, "1.0-1"), ("coreutils", "9.1-1")]))
    assert again.json()["duplicate"] is True and again.json()["state"] == "processed"
    clash = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv(a1, [(pkg, "9.9-1")]))
    assert clash.status_code == 409 and clash.json()["error"]["code"] == "assessment_conflict"
    assert agent.get(f"/api/v1/novrvms/agent/assessments/{a1}", headers=AUTH(cred)).json()["state"] == "processed"

    f = _findings(mgr, asset_id=asset)
    assert f["total"] == 1
    v = f["items"][0]
    assert v["cve_id"] == cve and v["package_name"] == pkg and v["confidence"] == "high" and v["fixed_version"] == "1.2-1~deb12u2"
    assert v["status"] == "remediation_recommended" and v["severity"] in ("critical", "high", "medium", "low") and v["priority"] in ("P1", "P2", "P3", "P4")
    assert "osv-test" in v["detection_sources"] and "novrvms" in v["detection_sources"]

    # a second assessment of the same state dedupes: still one finding, nothing new
    a2 = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1"), ("coreutils", "9.1-1")]))
    assert a2.json()["new_findings"] == 0 and _findings(mgr, asset_id=asset)["total"] == 1
    d = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()
    assert d["guidance"]["automated_supported"] is True and d["guidance"]["fixed_version"] == "1.2-1~deb12u2"
    assert [e["kind"] for e in d["events"]][-1] == "detected"

    # tenant isolation: another organization sees nothing and cannot act on it
    other = tenants["zeta"]
    enable(papp, other)
    zm = client(papp, other.sub, other.mgr)
    assert _findings(zm)["total"] == 0 or all(i["id"] != v["id"] for i in _findings(zm)["items"])
    assert zm.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").status_code == 404
    assert zm.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/remediation", json={"note": ""}).status_code == 404

    # remediation: analysts propose, a manager approves; nobody approves their own proposal; nothing runs before approval
    pr = ana.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/remediation", json={"note": "maintenance window"})
    assert pr.status_code == 201 and pr.json()["state"] == "awaiting_approval" and pkg in pr.json()["preview"], pr.text
    rid = pr.json()["id"]
    assert ana.post(f"/api/v1/novrvms/remediation/{rid}/decision", json={"approve": True}).status_code == 403          # no response:approve
    assert ana.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/remediation", json={"note": ""}).status_code == 409   # one open action at a time
    assert agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"] == []                  # nothing to run yet
    ok = mgr.post(f"/api/v1/novrvms/remediation/{rid}/decision", json={"approve": True, "note": "go"})
    assert ok.status_code == 200 and ok.json()["state"] == "approved", ok.text
    assert zm.post(f"/api/v1/novrvms/remediation/{rid}/decision", json={"approve": True}).status_code == 404

    cmds = agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"]
    rem = [c for c in cmds if c["kind"] == "remediate"]
    assert len(rem) == 1 and rem[0]["operation"] == "package_upgrade" and rem[0]["package"] == pkg and rem[0]["target_version"] == "1.2-1~deb12u2"
    assert agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"] == []                  # delivered once
    assert mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()["finding"]["status"] == "in_progress"
    res = agent.post(f"/api/v1/novrvms/agent/commands/{rem[0]['id']}/result", headers=AUTH(cred), json={"outcome": "succeeded", "exit_code": 0, "output_tail": "ok"})
    assert res.status_code == 200 and res.json()["state"] == "verification_pending"
    assert agent.post(f"/api/v1/novrvms/agent/commands/{rem[0]['id']}/result", headers=AUTH(cred), json={"outcome": "failed", "exit_code": 1}).status_code == 200  # idempotent
    cur = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()["finding"]
    assert cur["status"] == "verification_pending"                                    # the agent's word is not verification
    assess = [c for c in agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"] if c["kind"] == "assess"]
    assert len(assess) == 1                                                           # a reassessment was requested automatically

    # reassessment WITHOUT the fix: verification fails and the finding is not closed
    bad = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json={**_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")]), "command_id": assess[0]["id"]})
    assert bad.status_code == 202
    cur = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()
    assert cur["finding"]["status"] == "failed" and cur["actions"][0]["state"] == "verification_failed"

    # retry is a NEW proposal that needs approval again; this time the fix is really installed
    rt = mgr.post(f"/api/v1/novrvms/remediation/{rid}/retry")
    assert rt.status_code == 201 and rt.json()["state"] == "awaiting_approval" and rt.json()["attempts"] == 1
    assert ana.post(f"/api/v1/novrvms/remediation/{rt.json()['id']}/decision", json={"approve": True}).status_code == 403
    # the manager proposed the retry, so another approver is needed: the platform admin holds response:approve
    sa = client(papp, None, "admin@test.novrsoc.invalid")
    # (the admin is a platform user: it may not see this tenant; the proposer cannot self-approve)
    assert mgr.post(f"/api/v1/novrvms/remediation/{rt.json()['id']}/decision", json={"approve": True}).json()["error"]["code"] == "self_approval"
    mgr.post(f"/api/v1/novrvms/remediation/{rt.json()['id']}/cancel").raise_for_status()
    pr2 = ana.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/remediation", json={"note": "second attempt"})
    assert pr2.status_code == 201, pr2.text
    mgr.post(f"/api/v1/novrvms/remediation/{pr2.json()['id']}/decision", json={"approve": True}).raise_for_status()
    c2 = [c for c in agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"] if c["kind"] == "remediate"][0]
    agent.post(f"/api/v1/novrvms/agent/commands/{c2['id']}/result", headers=AUTH(cred), json={"outcome": "succeeded", "exit_code": 0}).raise_for_status()
    fixed = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.2-1~deb12u3")]))
    assert fixed.json()["resolved_findings"] == 1
    done = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()
    assert done["finding"]["status"] == "remediated" and done["actions"][0]["state"] == "verified"
    kinds = [e["kind"] for e in done["events"]]
    assert "verified" in kinds and "verification_failed" in kinds and "detected" in kinds

    # a regression: the vulnerable package returns -> the finding is reopened, not duplicated
    back = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")]))
    assert back.json()["new_findings"] == 0
    assert mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()["finding"]["status"] == "reopened" and _findings(mgr, asset_id=asset)["total"] == 1


def test_risk_acceptance_false_positive_and_manual_paths(papp, tenants):
    t = tenants["acme"]
    enable(papp, t)
    mgr, agent = client(papp, t.sub, t.mgr), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "risk")
    _register(agent, cred, remediation=False)
    pkg = f"pkg{uuid.uuid4().hex[:6]}"
    _advisory(mgr, pkg, "2.0-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")])).raise_for_status()
    v = _findings(mgr, asset_id=asset)["items"][0]
    d = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()
    assert d["guidance"]["automated_supported"] is False and "local agent policy" in d["guidance"]["automated_unavailable_reason"] and d["guidance"]["manual_path"]
    assert mgr.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/remediation", json={"note": ""}).json()["error"]["code"] == "manual_remediation"
    assert mgr.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/status", json={"status": "accepted_risk", "justification": "short"}).status_code == 422
    ok = mgr.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/status", json={"status": "accepted_risk", "justification": "Compensating control: host is isolated"})
    assert ok.status_code == 200 and ok.json()["status"] == "accepted_risk" and "isolated" in ok.json()["justification"]
    assert _findings(mgr, asset_id=asset, active="true")["total"] == 0
    # an accepted risk survives later assessments of the same state
    agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")])).raise_for_status()
    assert mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()["finding"]["status"] == "accepted_risk"
    assert mgr.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/status", json={"status": "reopened", "justification": ""}).json()["status"] == "reopened"
    fp = mgr.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/status", json={"status": "false_positive", "justification": "Vendor confirms not exploitable"})
    assert fp.json()["status"] == "false_positive"


def test_new_intelligence_rematches_held_inventory_and_unsupported_input_is_rejected(papp, tenants):
    t = tenants["acme"]
    enable(papp, t)
    mgr, agent = client(papp, t.sub, t.mgr), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "rematch")
    _register(agent, cred)
    pkg = f"pkg{uuid.uuid4().hex[:6]}"
    r = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")]))
    assert r.json()["new_findings"] == 0 and _findings(mgr, asset_id=asset)["total"] == 0
    imp = _advisory(mgr, pkg, "1.1-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    assert imp["rematched_assets"] >= 1
    assert _findings(mgr, asset_id=asset)["total"] == 1                                         # no new assessment was needed
    assert mgr.post("/api/v1/novrvms/advisories/osv", json={"source": "osv-test", "records": [{"id": "x", "aliases": ["CVE-2024-4000"], "affected": []}]}).status_code == 422
    assert mgr.post("/api/v1/novrvms/advisories", json={"source": "t", "items": [{"cve_id": "CVE-2024-4001", "ecosystem": "dpkg", "package_name": "a", "status": "fixed"}]}).status_code == 422
    bad = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json={**_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0")]), "assessment_id": "x"})
    assert bad.status_code == 422
    empty = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, []))
    assert empty.status_code == 422 and empty.json()["error"]["code"] == "empty_inventory"


def test_incremental_inventory_removal_and_older_results(papp, tenants):
    t = tenants["acme"]
    enable(papp, t)
    mgr, agent = client(papp, t.sub, t.mgr), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "incr")
    _register(agent, cred)
    pkg = f"pkg{uuid.uuid4().hex[:6]}"
    _advisory(mgr, pkg, "2.0-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [("bash", "5.2-1"), (pkg, "1.0-1")])).raise_for_status()
    assert _findings(mgr, asset_id=asset)["total"] == 1
    # an incremental result that removes the vulnerable package closes the finding on evidence (package no longer installed)
    r = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [], kind="incremental", removed=[pkg]))
    assert r.status_code == 202 and r.json()["resolved_findings"] == 1
    assert _findings(mgr, asset_id=asset)["items"][0]["status"] == "remediated"
    # an OLDER collected result arriving late (offline queue) is stored but does not roll the inventory back
    old = {**_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")]), "collected_at": "2020-01-01T00:00:00+00:00"}
    r = agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=old)
    assert r.json()["state"] == "processed" and r.json()["new_findings"] == 0
    assert _findings(mgr, asset_id=asset)["items"][0]["status"] == "remediated"


def test_revocation_stops_the_agent_and_cannot_be_undone_by_registering(papp, tenants):
    t = tenants["acme"]
    enable(papp, t)
    mgr, agent = client(papp, t.sub, t.mgr), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "revoke")
    _register(agent, cred)
    hb = {"version": "1.0.0", "state": "idle"}
    assert agent.post("/api/v1/novrvms/agent/heartbeat", headers=AUTH(cred), json=hb).status_code == 200
    assert mgr.post(f"/api/v1/novragent/assets/{asset}/components/novrvms/revoke").status_code == 204
    assert agent.post("/api/v1/novrvms/agent/heartbeat", headers=AUTH(cred), json=hb).status_code == 409           # not registered any more
    again = agent.post("/api/v1/novrvms/agent/register", headers=AUTH(cred), json={"version": "1.0.0", "platform": "linux", "architecture": "x", "capabilities": {}})
    assert again.status_code == 403 and again.json()["error"]["code"] == "agent_revoked"
    cred2, asset2 = _enroll(papp, t, "revoke2")
    _register(agent, cred2)
    assert mgr.post(f"/api/v1/novragent/assets/{asset2}/components/novragent/revoke").status_code == 204             # the device credential itself
    assert agent.post("/api/v1/novrvms/agent/heartbeat", headers=AUTH(cred2), json=hb).status_code == 401
    assert agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred2)).status_code == 401


def test_a_credential_never_reaches_another_tenants_commands_or_assessments(papp, tenants):
    a, z = tenants["acme"], tenants["zeta"]
    enable(papp, a)
    enable(papp, z)
    ca, asset_a = _enroll(papp, a, "iso-a")
    cz, asset_z = _enroll(papp, z, "iso-z")
    _register(client(papp, a.sub), ca)
    _register(client(papp, z.sub), cz)
    aid = "a-" + uuid.uuid4().hex
    client(papp, a.sub).post("/api/v1/novrvms/agent/assessments", headers=AUTH(ca), json=_inv(aid, [("bash", "5.2-1")])).raise_for_status()
    # the other tenant's agent cannot read that assessment's state, and an operator cannot ask for another tenant's asset status
    assert client(papp, z.sub).get(f"/api/v1/novrvms/agent/assessments/{aid}", headers=AUTH(cz)).status_code == 404
    assert client(papp, z.sub, z.mgr).get(f"/api/v1/novrvms/assets/{asset_a}/status").status_code == 404
    assert client(papp, z.sub, z.mgr).post(f"/api/v1/novrvms/assets/{asset_a}/assess", json={"reason": ""}).status_code in (404, 409)
    assert client(papp, a.sub, a.mgr).post(f"/api/v1/novrvms/assets/{asset_a}/assess", json={"reason": "now"}).status_code == 202
    cmds = client(papp, a.sub).get("/api/v1/novrvms/agent/commands", headers=AUTH(ca)).json()["commands"]
    assert [c["kind"] for c in cmds] == ["assess"]
    assert client(papp, z.sub).get("/api/v1/novrvms/agent/commands", headers=AUTH(cz)).json()["commands"] == []


def test_installer_and_agent_files_are_served_with_matching_integrity_manifest(papp):
    import hashlib
    c = client(papp)
    man = c.get("/api/v1/install/novrvms/manifest").json()["files"]
    assert {"novrvms_agent.py", "install-linux.sh", "install-windows.ps1", "novragent-supervisor.sh", "uninstall-linux.sh", "uninstall-windows.ps1"} <= set(man)
    for name, meta in man.items():
        body = c.get(f"/api/v1/install/novrvms/{name}")
        assert body.status_code == 200 and hashlib.sha256(body.content).hexdigest() == meta["sha256"]
    assert c.get("/api/v1/install/novrvms/..%2Fsettings.py").status_code in (404, 422)
    assert c.get("/api/v1/install/novrvms/secrets.env").status_code == 404


def test_uncollected_and_timed_out_commands_are_failed_visibly_by_the_sweep(papp, tenants, owner):
    from app.novrvms import service as svc
    t = tenants["acme"]
    enable(papp, t)
    mgr, ana, agent = client(papp, t.sub, t.mgr), client(papp, t.sub, t.ana), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "sweep")
    _register(agent, cred)
    pkg = f"pkg{uuid.uuid4().hex[:6]}"
    _advisory(mgr, pkg, "2.0-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")])).raise_for_status()
    v = _findings(mgr, asset_id=asset)["items"][0]

    def go():
        rid = ana.post(f"/api/v1/novrvms/vulnerabilities/{v['id']}/remediation", json={"note": ""}).json()["id"]
        mgr.post(f"/api/v1/novrvms/remediation/{rid}/decision", json={"approve": True}).raise_for_status()
        return rid

    def sweep():
        with owner.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(t.id)})
            return svc.sweep(c)
    # 1. never collected: the command expires, the action expires, the finding is marked failed and can be retried
    rid = go()
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.agent_commands SET expires_at = now() - interval '1 minute' WHERE remediation_id = :r"), {"r": rid})
    assert sweep()["expired"] >= 1
    d = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()
    assert d["finding"]["status"] == "failed" and d["actions"][0]["state"] == "expired"
    assert agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"] == []
    # 2. collected but never reported: after its timeout (plus grace) the action fails with error_code timeout
    rid2 = mgr.post(f"/api/v1/novrvms/remediation/{rid}/retry")
    assert rid2.status_code == 201
    mgr.post(f"/api/v1/novrvms/remediation/{rid2.json()['id']}/cancel").raise_for_status()
    rid3 = go()
    assert [c["kind"] for c in agent.get("/api/v1/novrvms/agent/commands", headers=AUTH(cred)).json()["commands"]] == ["remediate"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.agent_commands SET delivered_at = now() - interval '2 hours' WHERE remediation_id = :r"), {"r": rid3})
    assert sweep()["timed_out"] == 1
    d = mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()
    assert d["finding"]["status"] == "failed" and d["actions"][0]["state"] == "failed" and d["actions"][0]["error_code"] == "timeout"
    # a late result for a command the server already failed changes nothing
    cmd = None
    with owner.connect() as c:
        cmd = c.execute(text("SELECT id FROM novrsoc.agent_commands WHERE remediation_id = :r"), {"r": rid3}).scalar()
    late = agent.post(f"/api/v1/novrvms/agent/commands/{cmd}/result", headers=AUTH(cred), json={"outcome": "succeeded", "exit_code": 0})
    assert late.json()["state"] == "failed"
    assert mgr.get(f"/api/v1/novrvms/vulnerabilities/{v['id']}").json()["finding"]["status"] == "failed"


def test_case_vulnerability_context_is_read_only_and_tenant_scoped(papp, tenants, owner):
    import json
    t, z = tenants["acme"], tenants["zeta"]
    enable(papp, t)
    enable(papp, z)
    mgr, agent = client(papp, t.sub, t.mgr), client(papp, t.sub)
    cred, asset = _enroll(papp, t, "ctx")
    _register(agent, cred)
    pkg = f"pkg{uuid.uuid4().hex[:6]}"
    _advisory(mgr, pkg, "2.0-1", f"CVE-2024-{uuid.uuid4().int % 9000 + 1000}")
    agent.post("/api/v1/novrvms/agent/assessments", headers=AUTH(cred), json=_inv("a-" + uuid.uuid4().hex, [(pkg, "1.0-1")])).raise_for_status()
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(t.id)})
        al = c.execute(text("""INSERT INTO novrsoc.alerts (org_id, source, external_id, rule_id, rule_level, rule_description, severity, agent_id, agent_name,
                                 agent_groups, observed_at, raw, asset_id) VALUES (:o, 'wazuh', :x, '5710', 10, 'ssh brute force', 'high', '001', 'h', '{}',
                                 now(), CAST(:r AS jsonb), :a) RETURNING id"""), {"o": t.id, "x": "ctx-" + uuid.uuid4().hex, "r": json.dumps({}), "a": asset}).scalar()
        case = c.execute(text("INSERT INTO novrsoc.cases (org_id, title, severity, source, source_id) VALUES (:o, 'ctx', 'high', 'manual', :s) RETURNING id"),
                         {"o": t.id, "s": "ctx-" + uuid.uuid4().hex}).scalar()
        c.execute(text("INSERT INTO novrsoc.case_alerts (case_id, alert_id, org_id) VALUES (:c, :a, :o)"), {"c": case, "a": al, "o": t.id})

    def state():
        with owner.connect() as c:
            return (c.execute(text("SELECT status, severity, updated_at FROM novrsoc.cases WHERE id = :c"), {"c": case}).one(),
                    c.execute(text("SELECT count(*) FROM novrsoc.soar_runs WHERE case_id = :c"), {"c": case}).scalar())
    before = state()
    r = mgr.get(f"/api/v1/novrvms/cases/{case}/vulnerabilities")
    assert r.status_code == 200 and r.json()["asset_ids"] == [asset] and [i["package_name"] for i in r.json()["items"]] == [pkg]
    assert state() == before                                                       # reading the context changes nothing in SOAR
    assert client(papp, z.sub, z.mgr).get(f"/api/v1/novrvms/cases/{case}/vulnerabilities").status_code == 404
    assert mgr.get(f"/api/v1/novrvms/cases/{uuid.uuid4()}/vulnerabilities").status_code == 404
    # and the opposite direction: closing the finding does not touch the case, accepting its risk neither
    f = _findings(mgr, asset_id=asset)["items"][0]
    mgr.post(f"/api/v1/novrvms/vulnerabilities/{f['id']}/status", json={"status": "accepted_risk", "justification": "Reviewed with the owner"}).raise_for_status()
    assert state() == before
    assert mgr.get(f"/api/v1/novrvms/cases/{case}/vulnerabilities").json()["items"] == []
