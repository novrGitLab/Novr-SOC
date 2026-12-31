"""The organization scanning agreement: accepted once, recorded in full, required for every standing-authorized scan, withdrawable; and the
automatic cycle (discover, add to the inventory, enroll) that follows it."""
import uuid

import pytest
from sqlalchemy import text

from app import devseed
from app.main import create_app
from app.vms import agreement
from tests.conftest import PASSWORD, audit_actions
from tests.modules.conftest import Client


@pytest.fixture(scope="module")
def prod_app(settings):
    return create_app(settings.model_copy(update={"vms_scanning": "authorized_scopes"}))


@pytest.fixture
def tenant(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"ag-{tag}", f"Agreement {tag}")
        devseed.create_user(c, f"agm-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", org)
        devseed.create_user(c, f"aga-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", org)
    return {"org": org, "m": f"agm-{tag}", "a": f"aga-{tag}"}


BODY = {"full_name": "Ada Okafor", "email": "Ada@Example.test", "version": agreement.VERSION, "accept": True}


def test_the_agreement_is_accepted_once_recorded_and_withdrawable(prod_app, tenant, owner):
    m, a = Client(prod_app, tenant["m"]), Client(prod_app, tenant["a"])
    v = m.get("/api/v1/vms/agreement").json()
    assert v["accepted"] is False and v["version"] == agreement.VERSION and "Withdrawal" in v["text"]
    # nothing scans, and the legacy grant is refused, before acceptance
    assert m.post("/api/v1/vms/authorization", {"authorization_reference": "ref-1", "confirm_ownership": True}).json()["error"]["code"] == "agreement_required"
    assert m.post("/api/v1/vms/assessments", {"idempotency_key": f"assess-{uuid.uuid4().hex}", "targets": ["10.1.2.3"], "profile": "standard"}).json()["error"]["code"] == "agreement_required"
    # validation, permission, version
    assert m.post("/api/v1/vms/agreement", {**BODY, "accept": False}).status_code == 422
    assert m.post("/api/v1/vms/agreement", {**BODY, "email": "not-an-email"}).status_code == 422
    assert m.post("/api/v1/vms/agreement", {**BODY, "full_name": " "}).status_code == 422
    assert a.post("/api/v1/vms/agreement", BODY).status_code == 403
    assert m.post("/api/v1/vms/agreement", {**BODY, "version": "1999-01-01"}).json()["error"]["code"] == "agreement_version_changed"
    r = m.post("/api/v1/vms/agreement", BODY)
    assert r.status_code == 201 and r.json()["accepted"] is True
    cur = r.json()["current"]
    assert cur["full_name"] == "Ada Okafor" and cur["email"] == "ada@example.test" and cur["version"] == agreement.VERSION
    pol = m.get("/api/v1/vms/policy").json()
    assert pol["standing_active"] is True and pol["auto_enroll"] is True
    again = m.post("/api/v1/vms/agreement", BODY)                      # once per organization: a repeat adds nothing
    assert again.status_code == 201 and len(again.json()["history"]) == 1
    assert "VMS_AGREEMENT_ACCEPTED" in {r["action"] for r in audit_actions(owner, tenant["org"])}
    w = m.delete("/api/v1/vms/agreement").json()
    assert w["accepted"] is False and w["history"][0]["status"] == "withdrawn"
    assert m.get("/api/v1/vms/policy").json()["standing_active"] is False
    assert m.post("/api/v1/vms/assessments", {"idempotency_key": f"assess-{uuid.uuid4().hex}", "targets": ["10.1.2.3"], "profile": "standard"}).json()["error"]["code"] == "agreement_required"
    assert "VMS_AGREEMENT_WITHDRAWN" in {r["action"] for r in audit_actions(owner, tenant["org"])}


def test_the_agreement_belongs_to_one_organization(prod_app, tenant, owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org2 = devseed.create_org(c, f"ag2-{tag}", f"Agreement other {tag}")
        devseed.create_user(c, f"ago-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", org2)
    Client(prod_app, tenant["m"]).post("/api/v1/vms/agreement", BODY)
    assert Client(prod_app, f"ago-{tag}").get("/api/v1/vms/agreement").json()["accepted"] is False
