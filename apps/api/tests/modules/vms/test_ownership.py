"""Ownership / control verification replaces manual approval for public targets the organization owns; third-party targets keep explicit authorization."""
import socket
import struct
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from app import devseed
from app.main import create_app
from app.vms import ownership as vo
from tests.conftest import PASSWORD, audit_actions
from tests.modules.conftest import Client


@pytest.fixture(scope="module")
def prod_app(settings):
    return create_app(settings.model_copy(update={"vms_scanning": "authorized_scopes"}))


@pytest.fixture
def two(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        a, b = devseed.create_org(c, f"ow-a-{tag}", "Own A"), devseed.create_org(c, f"ow-b-{tag}", "Own B")
        devseed.create_user(c, f"owm-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", a)
        devseed.create_user(c, f"owa-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", a)
        devseed.create_user(c, f"owx-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", b)
    return {"tag": tag, "m": f"owm-{tag}", "a": f"owa-{tag}", "x": f"owx-{tag}", "org": a}


@pytest.fixture
def fake(monkeypatch):
    """The network is never touched: DNS and HTTP answers come from this dict."""
    state = {"txt": {}, "http": {}}
    monkeypatch.setitem(vo.LOOKUPS, "dns", lambda name, **k: state["txt"].get(name, []))
    monkeypatch.setitem(vo.LOOKUPS, "http", lambda host, **k: state["http"][host] if host in state["http"] else (_ for _ in ()).throw(vo.OwnershipError("not_found", "The file was not served (HTTP 404).")))
    return state


SCOPE = {"allowed_activities": ["vuln_openvas"], "valid_days": 30}


def start(m, value, method="dns_txt", kind="domain"):
    r = m.post("/api/v1/vms/ownership", {"kind": kind, "value": value, "method": method})
    assert r.status_code == 201, r.text
    return r.json()


def test_dns_proof_verifies_backs_scopes_for_the_domain_and_subdomains_and_nothing_else(prod_app, two, owner, fake):
    m = Client(prod_app, two["m"])
    dom = f"own-{two['tag']}.example.org"
    o = start(m, dom)
    assert o["status"] == "pending" and o["token"] in " ".join(o["instructions"]) and f"_novrsoc-challenge.{dom}" in o["instructions"][0]
    # nothing proven yet: the ownership route is refused, and without a reference the target is unverified
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": dom}, **SCOPE, "ownership_id": o["id"]}).json()["error"]["code"] == "ownership_not_verified"
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": dom}, **SCOPE}).json()["error"]["code"] == "authorization_required"
    wrong = m.post(f"/api/v1/vms/ownership/{o['id']}/verify").json()
    assert wrong["status"] == "failed" and "not found" in wrong["last_failure"]
    fake["txt"][f"_novrsoc-challenge.{dom}"] = ["novrsoc-verification=" + o["token"]]
    v = m.post(f"/api/v1/vms/ownership/{o['id']}/verify").json()
    assert v["status"] == "verified" and v["valid_until"] and v["last_failure"] == ""
    s = m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": f"www.{dom}"}, **SCOPE, "ownership_id": o["id"]})
    assert s.status_code == 201 and s.json()["authorization_reference"].startswith("Ownership verified (dns_txt)")
    assert datetime.fromisoformat(s.json()["valid_until"]) <= datetime.fromisoformat(v["valid_until"])
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": f"evil-{dom}"}, **SCOPE, "ownership_id": o["id"]}).json()["error"]["code"] == "ownership_not_verified"   # a lookalike is not covered
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": "other.example.net"}, **SCOPE, "ownership_id": o["id"]}).status_code == 409
    assert m.get("/api/v1/vms/ownership").json()["items"][0]["active_scopes"] == 1
    # a third-party or unverified public target still goes through explicit authorization
    third = m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": "partner.example.net"}, **SCOPE, "authorization_reference": "Partner letter 2026-12"})
    assert third.status_code == 201 and third.json()["authorization_reference"] == "Partner letter 2026-12"
    acts = audit_actions(owner, two["org"])
    assert {"VMS_OWNERSHIP_REQUESTED", "VMS_OWNERSHIP_CHECK_FAILED", "VMS_OWNERSHIP_VERIFIED", "VMS_SCOPE_FROM_OWNERSHIP", "VMS_SCOPE_APPROVED"} <= {a["action"] for a in acts}


def test_invalidating_a_claim_or_failing_a_recheck_expires_every_derived_scope_at_once(prod_app, two, owner, fake):
    m = Client(prod_app, two["m"])
    dom = f"inv-{two['tag']}.example.org"
    o = start(m, dom)
    fake["txt"][f"_novrsoc-challenge.{dom}"] = ["novrsoc-verification=" + o["token"]]
    m.post(f"/api/v1/vms/ownership/{o['id']}/verify")
    sid = m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": dom}, **SCOPE, "ownership_id": o["id"]}).json()["id"]
    # control is lost: the next re-check fails, the claim ends and the scope with it
    fake["txt"].clear()
    r = m.post(f"/api/v1/vms/ownership/{o['id']}/verify").json()
    assert r["status"] == "invalidated" and "re-check failed" in r["invalidated_reason"] and r["active_scopes"] == 0
    with owner.connect() as c:
        assert c.execute(text("SELECT valid_until <= now() FROM novrsoc.vms_scopes WHERE id = :i"), {"i": sid}).scalar() is True
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": dom}, **SCOPE, "ownership_id": o["id"]}).status_code == 409
    # manual invalidation, with a reason; and a claim can be proven again later
    fake["txt"][f"_novrsoc-challenge.{dom}"] = ["novrsoc-verification=" + start(m, dom)["token"]]
    again = [i for i in m.get("/api/v1/vms/ownership").json()["items"] if i["value"] == dom][0]
    assert again["status"] == "pending" and m.post(f"/api/v1/vms/ownership/{again['id']}/verify").json()["status"] == "verified"
    sid2 = m.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": dom}, **SCOPE, "ownership_id": again["id"]}).json()["id"]
    assert m.post(f"/api/v1/vms/ownership/{again['id']}/invalidate", {"reason": "x"}).status_code == 422
    inv = m.post(f"/api/v1/vms/ownership/{again['id']}/invalidate", {"reason": "domain sold"}).json()
    assert inv["status"] == "invalidated" and inv["active_scopes"] == 0
    with owner.connect() as c:
        assert c.execute(text("SELECT valid_until <= now() FROM novrsoc.vms_scopes WHERE id = :i"), {"i": sid2}).scalar() is True
    assert "VMS_OWNERSHIP_INVALIDATED" in {a["action"] for a in audit_actions(owner, two["org"])}


def test_a_claim_is_private_to_its_organisation_and_needs_the_scope_permission(prod_app, two, fake):
    m, a, x = Client(prod_app, two["m"]), Client(prod_app, two["a"]), Client(prod_app, two["x"])
    dom = f"iso-{two['tag']}.example.org"
    o = start(m, dom)
    fake["txt"][f"_novrsoc-challenge.{dom}"] = ["novrsoc-verification=" + o["token"]]
    assert a.post("/api/v1/vms/ownership", {"kind": "domain", "value": dom}).status_code == 403
    assert x.get("/api/v1/vms/ownership").json()["items"] == []
    assert x.post(f"/api/v1/vms/ownership/{o['id']}/verify").status_code == 404
    assert x.post(f"/api/v1/vms/ownership/{o['id']}/invalidate", {"reason": "not mine"}).status_code == 404
    m.post(f"/api/v1/vms/ownership/{o['id']}/verify")
    assert x.post("/api/v1/vms/scopes", {"entry": {"kind": "domain", "value": dom}, **SCOPE, "ownership_id": o["id"]}).status_code == 409     # another organization cannot use it
    # the other organization proves the same name only with ITS OWN token
    ox = start(x, dom)
    assert ox["token"] != o["token"] and x.post(f"/api/v1/vms/ownership/{ox['id']}/verify").json()["status"] == "failed"


def test_ip_claims_use_the_http_file_only_never_cover_private_ranges_and_the_checker_refuses_inward_answers(prod_app, two, fake, monkeypatch):
    m = Client(prod_app, two["m"])
    assert m.post("/api/v1/vms/ownership", {"kind": "ip", "value": "93.184.216.40", "method": "dns_txt"}).status_code == 422
    assert m.post("/api/v1/vms/ownership", {"kind": "ip", "value": "10.1.2.3", "method": "http_file"}).json()["error"]["code"] == "not_public"
    assert m.post("/api/v1/vms/ownership", {"kind": "domain", "value": "localhost"}).status_code == 422
    assert m.post("/api/v1/vms/ownership", {"kind": "domain", "value": "10.0.0.1"}).status_code == 422
    o = start(m, "93.184.216.34", "http_file", "ip")
    fake["http"]["93.184.216.34"] = o["token"] + "\n"
    assert m.post(f"/api/v1/vms/ownership/{o['id']}/verify").json()["status"] == "verified"
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "ip", "value": "93.184.216.34"}, **SCOPE, "ownership_id": o["id"]}).status_code == 201
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "ip", "value": "93.184.216.35"}, **SCOPE, "ownership_id": o["id"]}).status_code == 409
    assert m.post("/api/v1/vms/scopes", {"entry": {"kind": "cidr", "value": "93.184.216.0/24"}, **SCOPE, "ownership_id": o["id"]}).status_code == 409   # a claim never covers a range
    # SSRF guard: ANY non-public answer makes the whole name unusable
    inward = lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", 80)), (2, 1, 6, "", ("169.254.169.254", 80))]   # noqa: E731
    with pytest.raises(vo.OwnershipError):
        vo.public_addresses("rebind.example.org", inward)
    assert vo.public_addresses("ok.example.org", lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", 80))]) == ["93.184.216.34"]
    for bad in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1", "100.64.0.1"):
        with pytest.raises(vo.OwnershipError):
            vo.public_addresses(bad)


def test_the_dns_answer_parser_reads_txt_records_and_rejects_a_foreign_answer(monkeypatch):
    qid_holder = {}

    class Sock:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def settimeout(self, t): pass
        def sendto(self, q, addr): qid_holder["q"] = q
        def recvfrom(self, n):
            q = qid_holder["q"]
            qname_end = q.index(b"\x00", 12) + 1
            question = q[12:qname_end + 4]
            txt = b"novrsoc-verification=abc"
            rr = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(txt) + 1) + bytes([len(txt)]) + txt
            qid = q[:2] if not qid_holder.get("wrong") else b"\x00\x00"
            return qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + question + rr, ("1.1.1.1", 53)
    monkeypatch.setattr(socket, "socket", Sock)
    assert vo.dns_txt("_novrsoc-challenge.example.org") == ["novrsoc-verification=abc"]
    qid_holder["wrong"] = True
    with pytest.raises(vo.OwnershipError):
        vo.dns_txt("_novrsoc-challenge.example.org")
