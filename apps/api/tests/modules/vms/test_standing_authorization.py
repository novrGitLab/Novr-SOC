"""One standing scanning authorization per organization replaces per-scope approvals: private networks are covered by platform-maintained
standing scopes, public addresses and protected networks are still refused, withdrawing the authorization stops scanning at once, the
chosen profile reaches the worker, and nothing crosses organizations."""
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import devseed
from app.main import create_app
from tests.conftest import PASSWORD, audit_actions
from tests.modules.conftest import Client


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


def _assess(c, targets, profile="standard"):
    return c.post("/api/v1/vms/assessments", {"idempotency_key": f"assess-{uuid.uuid4().hex}", "targets": targets, "profile": profile})


def test_assessment_needs_the_standing_authorization_and_honours_protected_networks(prod_app, tenant, owner):
    m = Client(prod_app, tenant["m"])
    assert _assess(m, ["10.60.1.5"]).status_code == 409                       # nothing is scanned without the authorization
    assert m.post("/api/v1/vms/authorization", {"authorization_reference": "MSA-1", "confirm_ownership": False}).status_code == 422
    assert Client(prod_app, tenant["a"]).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-1", "confirm_ownership": True}).status_code == 403
    m.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": d, "start_minute": 0, "end_minute": 1440} for d in range(7)],
                                  "authorization_reference": "MSA-1", "protected_networks": ["10.60.1.128/25"]})
    g = m.post("/api/v1/vms/authorization", {"authorization_reference": "MSA-1", "confirm_ownership": True, "valid_days": 30}).json()
    assert g["standing_active"] is True and g["standing_valid_until"]
    r = _assess(m, ["10.60.1.5", "10.60.1.200", "203.0.113.9", "example.org"], profile="discovery")
    assert r.status_code == 201
    body = r.json()
    assert len(body["scans"]) == 1 and body["scans"][0]["targets"] == ["10.60.1.5"]
    refused = {x["target"] for x in body["refused"]}
    assert refused == {"10.60.1.200", "203.0.113.9", "example.org"}            # protected, public and a name: all refused with a reason
    with owner.connect() as c:
        row = c.execute(text("SELECT origin, value, valid_until > now() AS live FROM novrsoc.vms_scopes WHERE org_id = :o"), {"o": tenant["org"]}).one()
        prof = c.execute(text("SELECT profile FROM novrsoc.vms_scan_jobs WHERE org_id = :o"), {"o": tenant["org"]}).scalar()
    assert row.origin == "standing" and row.value == "10.60.1.0/24" and row.live and prof == "discovery"
    assert {"VMS_STANDING_AUTHORIZED"} <= {e["action"] for e in audit_actions(owner, tenant["org"])}


def test_withdrawing_the_authorization_stops_scanning_and_expires_standing_scopes(prod_app, tenant, owner):
    m = Client(prod_app, tenant["m"])
    m.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": d, "start_minute": 0, "end_minute": 1440} for d in range(7)],
                                  "authorization_reference": "MSA-2"})
    m.post("/api/v1/vms/authorization", {"authorization_reference": "MSA-2", "confirm_ownership": True})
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
    m.post("/api/v1/vms/authorization", {"authorization_reference": "MSA-3", "confirm_ownership": True})
    _assess(m, ["10.62.0.9"], profile="full")
    c = TestClient(prod_app)
    claimed = c.post("/api/v1/vms/worker/claim", json={"activities": ["vuln_openvas"]}, headers={"Authorization": f"Bearer {tenant['token']}"}).json()
    assert claimed["reason"] == "job" and claimed["job"]["profile"] == "full" and claimed["job"]["activity"] == "vuln_openvas"
    with owner.begin() as cx:           # release the platform's single Greenbone slot for the tests that follow
        cx.execute(text("UPDATE novrsoc.vms_scan_jobs SET state = 'cancelled', finished_at = now() WHERE org_id = :o AND state = 'running'"), {"o": tenant["org"]})
    other = Client(prod_app, "analyst_b")
    assert all(s["entry"]["value"] != "10.62.0.0/24" for s in other.get("/api/v1/vms/scopes").json()["items"])
