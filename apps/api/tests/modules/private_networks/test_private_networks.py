"""Private networks: registration and range validation, separate range approval, tenant isolation, single-use connector enrollment,
authenticated heartbeats (replay refused), unapproved routes, revocation and cleanup, and the guarantee that registering a network never
authorizes scanning. The private network service is a stateful in-memory stand-in (fake_netbird.py); production uses the real client."""
import ast
import hashlib
import re
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.modules.private_networks import service as svc
from tests.conftest import audit_actions
from tests.modules.conftest import Client, agree
from tests.modules.private_networks.conftest import rng

BASE = "/api/v1/private-networks"


def create(c, tenant, name="HQ office", cidrs=None, env="office"):
    return c.post(BASE, {"name": name, "description": "Main site", "environment": env, "cidrs": cidrs or [rng()]})


def enroll_connector(app, c, nid, name="gw-1"):
    """Add a connector, fetch its installer, enroll with the ticket. Returns (connector id, machine credential, ticket)."""
    r = c.post(f"{BASE}/{nid}/connectors", {"name": name})
    assert r.status_code == 201, r.text
    ticket = re.search(r"\?t=([A-Za-z0-9_-]+)", r.json()["command"]).group(1)
    anon = TestClient(app)
    e = anon.post(f"{BASE}/connector/enroll", json={"ticket": ticket, "hostname": "gw1", "os": "Ubuntu 24.04", "version": "1.0.0"})
    assert e.status_code == 201, e.text
    return r.json()["connector"]["id"], e.json()["credential"], ticket, e.json()


def hb(app, cred, seq, state="connected", routes=None, version="1.0.0"):
    return TestClient(app).post(f"{BASE}/connector/heartbeat", json={"sequence": seq, "version": version, "state": state, "advertised_routes": routes or []},
                                headers={"Authorization": f"Bearer {cred}"})


# ---------------------------------------------------------------- registration and validation
def test_register_network_and_validate_ranges(app_off, tenant, other):
    c = Client(app_off, tenant["ca"])
    ok = rng()
    r = create(c, tenant, cidrs=[ok, "192.168.77.9/24"])               # host bits are normalized
    assert r.status_code == 201, r.text
    body = r.json()
    assert {x["cidr"] for x in body["cidrs"]} == {ok, "192.168.77.0/24"}
    assert all(x["status"] == "pending" and not x["routed"] for x in body["cidrs"])
    assert body["network"]["connection"] == "no_connector" and body["service"]["state"] == "unconfigured"
    for bad, code in (("203.0.113.0/24", "range_not_private"), ("10.0.0.0/8", "range_too_large"), ("fd00::/64", "invalid_range"), ("not a range", "invalid_range"),
                      ("10.10.0.0/24", "range_reserved"), ("10.0.0.0/24", "range_reserved"), ("100.64.1.0/24", "range_not_private"), ("127.0.0.0/24", "range_not_private")):
        x = c.post(f"{BASE}/{body['network']['id']}/cidrs", {"cidr": bad})
        assert x.status_code == 422 and x.json()["error"]["code"] == code, (bad, x.text)
    dup = create(c, tenant, name="hq office", cidrs=[rng()])
    assert dup.status_code == 409 and dup.json()["error"]["code"] == "name_taken"


def test_ranges_cannot_overlap_across_organizations_or_within_one(app_off, tenant, other):
    a, b = Client(app_off, tenant["ca"]), Client(app_off, other["ca"])
    r = rng()
    nid = create(a, tenant, cidrs=[r]).json()["network"]["id"]
    clash = create(b, other, name="Their site", cidrs=[r])
    assert clash.status_code == 409 and clash.json()["error"]["code"] == "range_overlaps"
    assert tenant["tag"] not in clash.text and str(tenant["org"]) not in clash.text            # never names the other holder
    inner = r.rsplit(".", 1)[0] + ".128/25"
    assert a.post(f"{BASE}/{nid}/cidrs", {"cidr": inner}).status_code == 409
    assert b.get(BASE).json()["items"] == []                                                       # the failed registration left nothing behind
    assert a.post(f"{BASE}/{nid}/cidrs", {"cidr": r}).json()["error"]["code"] in ("range_overlaps", "range_exists")


def test_tenant_isolation_and_roles(app_off, tenant, other):
    a, b, an = Client(app_off, tenant["ca"]), Client(app_off, other["ca"]), Client(app_off, tenant["an"])
    nid = create(a, tenant).json()["network"]["id"]
    assert [i["id"] for i in a.get(BASE).json()["items"]] == [nid]
    assert b.get(BASE).json()["items"] == []
    for url in (f"{BASE}/{nid}", f"{BASE}/{nid}/events", f"{BASE}/{nid}/assets"):
        assert b.get(url).status_code == 404
    assert b.patch(f"{BASE}/{nid}", {"description": "x"}).status_code == 404
    assert b.delete(f"{BASE}/{nid}").status_code == 404
    assert b.post(f"{BASE}/{nid}/connectors", {"name": "x"}).status_code == 404
    # an analyst can read but not change
    assert an.get(f"{BASE}/{nid}").status_code == 200
    assert an.post(BASE, {"name": "Nope net", "environment": "other", "cidrs": [rng()]}).status_code == 403
    assert an.delete(f"{BASE}/{nid}").status_code == 403
    # a customer administrator cannot approve their own ranges
    cid = a.get(f"{BASE}/{nid}").json()["cidrs"][0]["id"]
    assert a.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}).status_code == 403


# ---------------------------------------------------------------- approval and the access path
def test_approval_is_separate_and_creates_the_access_path_only_for_approved_ranges(app_on, nb, tenant, owner):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    detail = create(a, tenant, cidrs=[rng(), rng()]).json()
    nid, (c1, c2) = detail["network"]["id"], [x["id"] for x in detail["cidrs"]]
    assert nb.networks == {} and nb.policies == {}, "registering a network creates no access path"
    d = sm.post(f"{BASE}/{nid}/cidrs/{c1}/decision", {"decision": "approve", "note": "verified with the customer"}, org=tenant["org"])
    assert d.status_code == 200, d.text
    assert len(nb.networks) == 1 and len(nb.policies) == 1 and nb.routes == {}, "the current model creates a network and a policy, never a legacy route"
    net = next(iter(nb.networks.values()))
    assert len(net["resources"]) == 1 and net["routers"] == {}, "one resource for the one approved range; no routing peer until a connector joins"
    res = next(iter(net["resources"].values()))
    assert res["address"].endswith("/24") and res["enabled"] is True
    rule = next(iter(nb.policies.values()))["rules"][0]
    assert rule["sources"] == [nb.scanner] and rule["destinationResource"] == {"id": res["id"], "type": "subnet"} and rule["bidirectional"] is False
    assert [x["routed"] for x in d.json()["cidrs"] if x["id"] == c1] == [True] and [x["routed"] for x in d.json()["cidrs"] if x["id"] == c2] == [False]
    # rejecting removes the access path again
    r = sm.post(f"{BASE}/{nid}/cidrs/{c1}/decision", {"decision": "reject"}, org=tenant["org"])
    assert r.status_code == 200 and nb.networks == {} and nb.policies == {}
    assert {"PRIVATE_NETWORK_RANGE_APPROVED", "PRIVATE_NETWORK_RANGE_REJECTED", "PRIVATE_NETWORK_REGISTERED"} <= {x["action"] for x in audit_actions(owner, tenant["org"])}


def test_disabled_network_keeps_no_route(app_on, nb, tenant):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    assert len(nb.policies) == 1
    assert a.patch(f"{BASE}/{nid}", {"status": "disabled"}).json()["network"]["connection"] == "disabled"
    assert nb.networks == {} and nb.policies == {}
    assert a.post(f"{BASE}/{nid}/connectors", {"name": "gw"}).status_code == 409
    a.patch(f"{BASE}/{nid}", {"status": "active"})
    assert len(nb.networks) == 1 and len(nb.policies) == 1


def test_sync_failure_keeps_the_decision_and_can_be_retried(app_on, nb, tenant):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    nb.fail["POST /api/networks"] = 500
    r = sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    assert r.status_code == 200 and r.json()["cidrs"][0]["status"] == "approved" and r.json()["cidrs"][0]["routed"] is False
    events = a.get(f"{BASE}/{nid}/events").json()["items"]
    assert "overlay_sync_failed" in [e["kind"] for e in events]
    nb.fail.clear()
    s = a.post(f"{BASE}/{nid}/sync")
    assert s.status_code == 200 and s.json()["cidrs"][0]["routed"] is True and len(nb.policies) == 1


def test_registration_and_approval_never_authorize_scanning(app_on, nb, tenant, owner):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.vms_scopes WHERE org_id = :o"), {"o": tenant["org"]}).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM novrsoc.vms_scan_policies WHERE org_id = :o"), {"o": tenant["org"]}).scalar() == 0
    s = a.get(f"{BASE}/{nid}/scan-scope").json()
    assert s["scanning_authorized"] is False and s["standing_authorization_active"] is False and s["scopes"] == []
    assert "does not authorize scanning" in s["detail"]


# ---------------------------------------------------------------- enrollment
def test_ticket_is_single_use_and_the_credential_is_returned_once(app_on, nb, tenant, owner):
    a = Client(app_on, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    r = a.post(f"{BASE}/{nid}/connectors", {"name": "gw-1"})
    cmd = r.json()["command"]
    ticket = re.search(r"\?t=([A-Za-z0-9_-]+)", cmd).group(1)
    assert cmd.startswith("curl -fsSLo ") and "sudo sh" in cmd
    with owner.connect() as c:                                                                   # only a digest of the ticket is stored
        stored = c.execute(text("SELECT token_hash FROM novrsoc.connector_enrollment_tickets WHERE org_id = :o"), {"o": tenant["org"]}).scalar()
    assert bytes(stored) == hashlib.sha256(ticket.encode()).digest()
    anon = TestClient(app_on)
    script = anon.get(f"{BASE}/connector/install.sh", params={"t": ticket})
    assert script.status_code == 200 and script.headers["cache-control"] == "no-store"
    agent = (Path(__file__).parents[3] / "app/modules/private_networks/connector/novrsoc-connector.py").read_text(encoding="utf-8")
    assert hashlib.sha256(agent.encode()).hexdigest() in script.text and ticket in script.text and "@@" not in script.text
    body = {"ticket": ticket, "hostname": "gw1", "os": "Ubuntu 24.04", "version": "1.0.0"}
    e = anon.post(f"{BASE}/connector/enroll", json=body)
    assert e.status_code == 201 and e.headers["cache-control"] == "no-store"
    out = e.json()
    assert out["credential"].startswith("nsk_") and out["overlay"]["setup_key"].startswith("KEY-") and out["overlay"]["peer_name"].startswith("nv-c-")
    assert anon.post(f"{BASE}/connector/enroll", json=body).status_code == 404                  # replayed ticket
    assert anon.get(f"{BASE}/connector/install.sh", params={"t": ticket}).status_code == 404    # and the installer link is gone too
    with owner.connect() as c:
        assert c.execute(text("SELECT status FROM novrsoc.network_connectors WHERE org_id = :o"), {"o": tenant["org"]}).scalar() == "enrolled"
    assert "NETWORK_CONNECTOR_ENROLLED" in {x["action"] for x in audit_actions(owner, tenant["org"])}


def test_expired_revoked_or_unknown_tickets_are_refused(app_on, nb, tenant, owner):
    a = Client(app_on, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    anon = TestClient(app_on)

    def ticket_of(r):
        return re.search(r"\?t=([A-Za-z0-9_-]+)", r.json()["command"]).group(1)

    def enroll(t):
        return anon.post(f"{BASE}/connector/enroll", json={"ticket": t, "hostname": "h", "os": "Ubuntu", "version": "1"})

    t1 = ticket_of(a.post(f"{BASE}/{nid}/connectors", {"name": "expired"}))
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.connector_enrollment_tickets SET created_at = now() - interval '3 hours', expires_at = now() - interval '1 hour' WHERE org_id = :o"), {"o": tenant["org"]})
    assert enroll(t1).status_code == 404
    r2 = a.post(f"{BASE}/{nid}/connectors", {"name": "reissued"})
    t2 = ticket_of(r2)
    kid = r2.json()["connector"]["id"]
    t3 = ticket_of(a.post(f"{BASE}/{nid}/connectors/{kid}/ticket"))                              # a new command replaces the old one
    assert enroll(t2).status_code == 404 and enroll("x" * 43).status_code == 404 and enroll("short").status_code == 422
    assert enroll(t3).status_code == 201
    assert set(nb.peers) == {nb.scanner_peer} and len(nb.keys) == 1


def test_enrollment_is_refused_without_consuming_the_ticket_when_the_service_is_unavailable(app_on, nb, tenant, owner):
    a = Client(app_on, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    ticket = re.search(r"\?t=([A-Za-z0-9_-]+)", a.post(f"{BASE}/{nid}/connectors", {"name": "gw"}).json()["command"]).group(1)
    nb.fail["POST /api/setup-keys"] = 500
    anon = TestClient(app_on)
    body = {"ticket": ticket, "hostname": "h", "os": "Ubuntu", "version": "1"}
    assert anon.post(f"{BASE}/connector/enroll", json=body).status_code == 502
    with owner.connect() as c:
        row = c.execute(text("SELECT status FROM novrsoc.network_connectors WHERE org_id = :o"), {"o": tenant["org"]}).scalar()
    assert row == "pending"
    nb.fail.clear()
    assert anon.post(f"{BASE}/connector/enroll", json=body).status_code == 201


def test_without_the_private_network_service_no_connector_can_be_enrolled(app_off, tenant):
    a = Client(app_off, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    r = a.post(f"{BASE}/{nid}/connectors", {"name": "gw"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "service_unavailable"
    assert a.get(f"{BASE}/{nid}").json()["connectors"] == [], "no half-created connector is left behind"


# ---------------------------------------------------------------- heartbeat, status, replay, routes
def test_heartbeat_updates_status_and_refuses_replays_and_foreign_credentials(app_on, nb, tenant, other, owner):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    kid, cred, _, _ = enroll_connector(app_on, a, nid)
    assert a.get(BASE).json()["items"][0]["connection"] == "connected"                          # enrolled just now
    h1 = hb(app_on, cred, 100, state="starting")
    assert h1.status_code == 200 and h1.json()["desired_state"] == "active" and h1.json()["approved_routes"] == [d["cidrs"][0]["cidr"]]
    assert hb(app_on, cred, 101, version="1.2.3").status_code == 200
    assert hb(app_on, cred, 101).status_code == 409 and hb(app_on, cred, 50).status_code == 409   # replay and stale
    c = a.get(f"{BASE}/{nid}").json()
    k = c["connectors"][0]
    assert k["state"] == "online" and k["version"] == "1.2.3" and k["hostname"] == "gw1" and k["last_seen_at"]
    assert any(e["kind"] == "connector_online" for e in a.get(f"{BASE}/{nid}/events").json()["items"])
    assert nb.keys == {}, "the one-time setup key is retired once the connector reports in"
    # a credential of another kind is not a connector credential
    from app import devseed
    with owner.begin() as conn:
        _, other_token = devseed.create_service_identity(conn, tenant["org"], "vms_worker", "w", scopes=["vms:worker"])
    assert hb(app_on, other_token, 1000).status_code == 403
    assert hb(app_on, "nsk_" + "0" * 32 + ".bad", 1).status_code == 401
    assert TestClient(app_on).post(f"{BASE}/connector/heartbeat", json={"sequence": 1, "version": "1", "state": "connected"}).status_code == 401
    assert Client(app_on, other["ca"]).get(f"{BASE}/{nid}").status_code == 404


def test_unapproved_routes_are_reported_and_carry_nothing(app_on, nb, tenant):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    _, cred, _, _ = enroll_connector(app_on, a, nid)
    approved = d["cidrs"][0]["cidr"]
    out = hb(app_on, cred, 10, routes=[approved, "172.31.0.0/16", "nonsense"])
    assert out.status_code == 200 and out.json()["approved_routes"] == [approved]
    k = a.get(f"{BASE}/{nid}").json()["connectors"][0]
    assert k["unapproved_routes"] == ["172.31.0.0/16"]
    assert "route_unapproved" in [e["kind"] for e in a.get(f"{BASE}/{nid}/events").json()["items"]]
    assert all(r["network"] == approved for r in nb.routes.values()), "no route exists for an advertised, unapproved range"


def test_a_silent_connector_goes_offline_and_comes_back(app_on, nb, tenant, owner, settings):
    a = Client(app_on, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    kid, cred, _, _ = enroll_connector(app_on, a, nid)
    assert hb(app_on, cred, 5).status_code == 200
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.network_connectors SET last_seen_at = now() - interval '1 hour' WHERE id = :i"), {"i": kid})
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assert svc.sweep_offline(c, settings) >= 1                                       # the owner connection bypasses RLS: other tests' stale connectors count too
        assert svc.sweep_offline(c, settings) == 0                                                 # once per outage
    d = a.get(BASE).json()
    assert d["items"][0]["connection"] == "offline" and d["totals"]["offline"] == 1 and d["totals"]["connectors_online"] == 0
    assert hb(app_on, cred, 6).status_code == 200
    kinds = [e["kind"] for e in a.get(f"{BASE}/{nid}/events").json()["items"]]
    assert "connector_offline" in kinds and "connector_reconnected" in kinds
    assert a.get(BASE).json()["items"][0]["connection"] == "connected"


# ---------------------------------------------------------------- revocation and deletion
def test_revoking_a_connector_stops_its_credential_and_removes_its_peer(app_on, nb, tenant, owner, settings):
    a = Client(app_on, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    kid, cred, _, enrolled = enroll_connector(app_on, a, nid)
    nb.add_peer(enrolled["overlay"]["peer_name"])
    assert hb(app_on, cred, 1).status_code == 200
    r = a.post(f"{BASE}/{nid}/connectors/{kid}/revoke")
    assert r.status_code == 200 and r.json()["state"] == "revoked" and r.json()["status"] == "revoked"
    assert set(nb.peers) == {nb.scanner_peer}
    assert hb(app_on, cred, 2).status_code == 401                                              # the credential no longer authenticates
    assert a.post(f"{BASE}/{nid}/connectors/{kid}/revoke").status_code == 200                    # idempotent
    assert a.post(f"{BASE}/{nid}/connectors/{kid}/ticket").status_code == 409
    assert {"NETWORK_CONNECTOR_REVOKED"} <= {x["action"] for x in audit_actions(owner, tenant["org"])}


def test_revocation_holds_even_when_the_peer_cannot_be_removed_yet(app_on, nb, tenant, owner, settings):
    a = Client(app_on, tenant["ca"])
    nid = create(a, tenant).json()["network"]["id"]
    kid, cred, _, enrolled = enroll_connector(app_on, a, nid)
    nb.add_peer(enrolled["overlay"]["peer_name"])
    nb.fail["DELETE /api/peers"] = 500
    r = a.post(f"{BASE}/{nid}/connectors/{kid}/revoke")
    assert r.status_code == 200 and hb(app_on, cred, 1).status_code == 401                      # revoked in NovrSOC regardless
    assert len(nb.peers) == 2
    nb.fail.clear()
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assert svc.retry_cleanups(c, settings.model_copy(update={"private_networks_mode": "netbird"})) == 1
    assert set(nb.peers) == {nb.scanner_peer} and any(e["kind"] == "peer_cleanup_done" for e in a.get(f"{BASE}/{nid}/events").json()["items"])


def test_delete_network_needs_revoked_connectors_and_removes_its_access_path(app_on, nb, tenant):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    kid, _, _, _ = enroll_connector(app_on, a, nid)
    assert a.delete(f"{BASE}/{nid}").status_code == 409
    a.post(f"{BASE}/{nid}/connectors/{kid}/revoke")
    assert a.delete(f"{BASE}/{nid}").status_code == 204
    assert nb.routes == {} and nb.policies == {} and not [g for g in nb.groups.values() if g["name"].startswith("nv-")]
    assert a.get(f"{BASE}/{nid}").status_code == 404 and a.get(BASE).json()["items"] == []


def test_network_assets_lists_assets_inside_approved_ranges_only(app_on, nb, tenant, owner):
    from app.assets import reconcile
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid, cidr = d["network"]["id"], d["cidrs"][0]["id"], d["cidrs"][0]["cidr"]
    ip_in, ip_out = cidr.replace(".0/24", ".15"), "192.168.250.9"
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        for ip, name in ((ip_in, "inside"), (ip_out, "outside")):
            reconcile.upsert(c, reconcile.Observation(source="wazuh", kind="host", display_name=name, identifiers=[("ip", ip)], attributes={"primary_ip": ip}), "test")
    ca_an = Client(app_on, tenant["an"])
    assert ca_an.get(f"{BASE}/{nid}/assets").json()["items"] == []                                 # pending range: nothing is in scope
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    items = ca_an.get(f"{BASE}/{nid}/assets").json()["items"]
    assert [i["name"] for i in items] == ["inside"] and items[0]["address"] == ip_in


# ---------------------------------------------------------------- the connector program itself
def test_connector_agent_is_valid_python_and_runs_only_fixed_commands():
    src = (Path(__file__).parents[3] / "app/modules/private_networks/connector/novrsoc-connector.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    assert 'VERSION = "' in src
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") in ("run", "Popen", "call", "check_output", "system")]
    for n in calls:                                                                           # every subprocess call takes a literal list, never a shell string
        assert n.args and isinstance(n.args[0], ast.List), ast.dump(n)[:120]
        assert not any(k.arg == "shell" for k in n.keywords)
    assert "eval(" not in src and "exec(" not in src and "shell=True" not in src


# ---------------------------------------------------------------- vulnerability management integration
def test_vlm_refuses_targets_in_a_registered_network_while_its_connector_is_offline(settings, nb, tenant, owner):
    """A target inside an approved private network can be assessed only through an online connector; targets elsewhere are untouched."""
    import uuid
    from app.assets import reconcile
    from app.main import create_app
    app = create_app(settings.model_copy(update={"vms_scanning": "authorized_scopes", "private_networks_mode": "netbird"}))
    ca, sm = Client(app, tenant["ca"]), Client(app, tenant["sm"])
    d = create(ca, tenant).json()
    nid, cid, cidr = d["network"]["id"], d["cidrs"][0]["id"], d["cidrs"][0]["cidr"]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    ip = cidr.replace(".0/24", ".20")
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        reconcile.upsert(c, reconcile.Observation(source="wazuh", kind="host", display_name="srv-in-net", identifiers=[("wazuh_agent", "9101"), ("ip", ip)],
                                                  attributes={"primary_ip": ip}), "test")
    sm.put("/api/v1/vms/policy", {"enabled": True, "windows": [{"weekday": w, "start_minute": 0, "end_minute": 1440} for w in range(7)], "authorization_reference": "MSA-PN"})
    assert agree(sm).post("/api/v1/vms/authorization", {"authorization_reference": "MSA-PN", "confirm_ownership": True, "valid_days": 30}).status_code == 200
    body = lambda: {"idempotency_key": f"pn-{uuid.uuid4().hex}", "targets": [ip], "profile": "discovery"}   # noqa: E731
    r = sm.post("/api/v1/vms/assessments", body()).json()
    assert r["scans"] == [] and "no online connector" in r["refused"][0]["reason"]
    kid, cred, _, _ = enroll_connector(app, ca, nid)
    assert hb(app, cred, 1, state="connected").status_code == 200
    ok = sm.post("/api/v1/vms/assessments", body())
    assert ok.status_code == 201 and len(ok.json()["scans"]) == 1 and ok.json()["refused"] == []
    # the same holds for an explicit scan request through a scope
    ca.post(f"{BASE}/{nid}/connectors/{kid}/revoke")
    again = sm.post("/api/v1/vms/assessments", body()).json()
    assert again["scans"] == [] and "no online connector" in again["refused"][0]["reason"]
    with owner.begin() as cx:                                                                      # release the platform's single scanner slot for later tests
        cx.execute(text("UPDATE novrsoc.vms_scan_jobs SET state = 'cancelled', finished_at = now() WHERE org_id = :o AND state IN ('queued', 'running')"), {"o": tenant["org"]})
