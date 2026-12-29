"""One standing scanning authorization per organization replaces per-scope approvals: private networks are covered by platform-maintained
standing scopes, public addresses and protected networks are still refused, withdrawing the authorization stops scanning at once, the
chosen profile reaches the worker, and nothing crosses organizations."""
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import devseed
from app.assets import reconcile
from app.main import create_app
from tests.conftest import PASSWORD, audit_actions
from tests.modules.conftest import Client, agree


@pytest.fixture(scope="module")
def prod_app(settings):
    return create_app(settings.model_copy(update={"vms_scanning": "authorized_scopes"}))


@pytest.fixture
def tenant(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"sa-{tag}", f"Standing auth {tag}")
        devseed.create_user(c, f"sam-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", org)
        devseed.create_user(c, f"saa-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", org)
        _, token = devseed.create_service_identity(c, org, "vms_worker", f"sa-{tag}", scopes=["vms:worker"])
    return {"org": org, "m": f"sam-{tag}", "a": f"saa-{tag}", "token": token}


def _asset(owner, org, source, ids, ip, name):
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(org)})
        return str(reconcile.upsert(c, reconcile.Observation(source=source, kind="host", display_name=name, identifiers=ids,
                                                             attributes={"primary_ip": ip}), "test").asset_id)


def _managed(owner, org, ip, agent):
    """An enrolled, reporting endpoint (an agent reports it): the only kind of asset the standing authorization covers."""
    return _asset(owner, org, "wazuh", [("wazuh_agent", agent), ("ip", ip)], ip, f"srv-{agent}")


def _assess(c, targets, profile="standard"):
    return c.post("/api/v1/vms/assessments", {"idempotency_key": f"assess-{uuid.uuid4().hex}", "targets": targets, "profile": profile})


def test_assessment_needs_the_standing_authorization_and_honours_protected_networks(prod_app, tenant, owner):
    m = Client(prod_app, tenant["m"])
    _managed(owner, tenant["org"], "10.60.1.5", "2101")
    _asset(owner, tenant["org"], "manual", [("ip", "10.60.1.9")], "10.60.1.9", "registered-by-hand")
    assert _assess(m, ["10.60.1.5"]).status_code == 409                       # nothing is scanned without the authorization
    assert agree(m).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-1", "confirm_ownership": False}).status_code == 422
    assert Client(prod_app, tenant["a"]).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-1", "confirm_ownership": True}).status_code == 403
    m.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": d, "start_minute": 0, "end_minute": 1440} for d in range(7)],
                                  "authorization_reference": "MSA-1", "protected_networks": ["10.60.1.128/25"]})
    g = agree(m).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-1", "confirm_ownership": True, "valid_days": 30}).json()
    assert g["standing_active"] is True and g["standing_valid_until"]
    r = _assess(m, ["10.60.1.5", "10.60.1.9", "10.60.1.200", "203.0.113.9", "example.org"], profile="discovery")
    assert r.status_code == 201
    body = r.json()
    assert len(body["scans"]) == 1 and body["scans"][0]["targets"] == ["10.60.1.5"]
    refused = {x["target"] for x in body["refused"]}
    assert refused == {"10.60.1.9", "10.60.1.200", "203.0.113.9", "example.org"}   # unmanaged (by hand), protected, public and a name: all refused with a reason
    assert next(x for x in body["refused"] if x["target"] == "10.60.1.9")["reason"].startswith("not a managed endpoint")
    with owner.connect() as c:
        row = c.execute(text("SELECT origin, value, valid_until > now() AS live FROM novrsoc.vms_scopes WHERE org_id = :o"), {"o": tenant["org"]}).one()
        prof = c.execute(text("SELECT profile FROM novrsoc.vms_scan_jobs WHERE org_id = :o"), {"o": tenant["org"]}).scalar()
    assert row.origin == "standing" and row.value == "10.60.1.0/24" and row.live and prof == "discovery"
    assert {"VMS_STANDING_AUTHORIZED"} <= {e["action"] for e in audit_actions(owner, tenant["org"])}


def test_withdrawing_the_authorization_stops_scanning_and_expires_standing_scopes(prod_app, tenant, owner):
    m = Client(prod_app, tenant["m"])
    m.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": d, "start_minute": 0, "end_minute": 1440} for d in range(7)],
                                  "authorization_reference": "MSA-2"})
    agree(m).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-2", "confirm_ownership": True})
    _managed(owner, tenant["org"], "10.61.0.7", "2102")
    assert _assess(m, ["10.61.0.7"]).status_code == 201
    r = m.delete("/api/v1/vms/authorization")
    assert r.status_code == 200 and r.json()["standing_active"] is False
    assert _assess(m, ["10.61.0.8"]).status_code == 409
    with owner.connect() as c:
        live = c.execute(text("SELECT count(*) FROM novrsoc.vms_scopes WHERE org_id = :o AND origin = 'standing' AND valid_until > now()"), {"o": tenant["org"]}).scalar()
    assert live == 0


def test_the_claim_carries_the_profile_and_scopes_are_tenant_isolated(prod_app, tenant, owner, world):
    m = Client(prod_app, tenant["m"])
    m.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": d, "start_minute": 0, "end_minute": 1440} for d in range(7)],
                                  "authorization_reference": "MSA-3"})
    agree(m).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-3", "confirm_ownership": True})
    _managed(owner, tenant["org"], "10.62.0.9", "2103")
    _assess(m, ["10.62.0.9"], profile="full")
    c = TestClient(prod_app)
    claimed = c.post("/api/v1/vms/worker/claim", json={"activities": ["vuln_openvas"]}, headers={"Authorization": f"Bearer {tenant['token']}"}).json()
    assert claimed["reason"] == "job" and claimed["job"]["profile"] == "full" and claimed["job"]["activity"] == "vuln_openvas"
    with owner.begin() as cx:           # release the platform's single Greenbone slot for the tests that follow
        cx.execute(text("UPDATE novrsoc.vms_scan_jobs SET state = 'cancelled', finished_at = now() WHERE org_id = :o AND state = 'running'"), {"o": tenant["org"]})
    other = Client(prod_app, "analyst_b")
    assert all(s["entry"]["value"] != "10.62.0.0/24" for s in other.get("/api/v1/vms/scopes").json()["items"])


def test_managed_endpoints_enroll_under_the_authorization_and_nothing_else_does(prod_app, tenant, owner):
    """An enrolled, reporting endpoint is added to the approved group once the organization's authorization covers it; assets added by hand or
    found by outside discovery are retained but never covered by it; withdrawing the authorization marks managed endpoints not authorized."""
    m = Client(prod_app, tenant["m"])
    org = tenant["org"]
    agent = _managed(owner, org, "10.70.0.10", "2201")
    manual = _asset(owner, org, "manual", [("ip", "10.70.0.11")], "10.70.0.11", "by-hand")
    found = _asset(owner, org, "vms", [("ip", "10.70.0.12")], "10.70.0.12", "found-by-scan")
    status = lambda: {e["asset_id"]: e for e in m.get("/api/v1/vms/enrollments").json()["items"]}   # noqa: E731
    m.post("/api/v1/vms/enrollments/evaluate")
    before = status()
    assert before[agent]["status"] == "outside_scope" and before[agent]["reason"].startswith("not authorized for scanning")   # no authorization yet: retained, not authorized
    m.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": d, "start_minute": 0, "end_minute": 1440} for d in range(7)],
                                  "authorization_reference": "MSA-9"})
    agree(m).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-9", "confirm_ownership": True, "valid_days": 30})
    after = status()
    assert after[agent]["status"] == "enrolled" and "wazuh" in after[agent]["sources"]
    assert after[manual]["status"] == "outside_scope" and "explicit approved scope" in after[manual]["reason"]   # never covered automatically
    assert after[found]["status"] == "unverified_source"
    # an explicit scope approved by a person does cover the hand-registered asset
    m.post("/api/v1/vms/scopes", {"entry": {"kind": "ip", "value": "10.70.0.11"}, "allowed_activities": ["vuln_openvas"], "authorization_reference": "CHG-77"})
    m.post("/api/v1/vms/enrollments/evaluate")
    assert {e["asset_id"]: e for e in m.get("/api/v1/vms/enrollments").json()["items"]}[manual]["status"] == "enrolled"
    # a typed scan against the standing scope is refused for an unmanaged address
    sid = next(s["id"] for s in m.get("/api/v1/vms/scopes").json()["items"] if s["entry"]["value"] == "10.70.0.0/24")
    r = m.post("/api/v1/vms/scans", {"idempotency_key": f"k-{uuid.uuid4().hex}", "scope_id": sid, "activity": "vuln_openvas", "targets": ["10.70.0.12"]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "target_not_managed"
    # withdrawn: the managed endpoint is kept and marked not authorized
    m.delete("/api/v1/vms/authorization")
    gone = status()[agent]
    assert gone["status"] == "outside_scope" and "withdrawn" in gone["reason"]
