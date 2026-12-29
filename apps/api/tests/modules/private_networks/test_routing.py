"""Private network routing: the Networks model, the routing peer, reconciliation and the operational state.

The private network service is an in-memory stand-in (fake_netbird.py). These tests prove NovrSOC's own behaviour: what it asks the
service to create, when it calls a network `ready`, and how it repairs drift. They prove NO packet ever crosses a network; that needs the
real connector test in the private networks test plan.
"""
import re

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.modules.private_networks import service as svc
from tests.modules.conftest import Client
from tests.modules.private_networks.test_private_networks import BASE, create, enroll_connector, hb



def approved_network(app, tenant, cidr=None):
    a, sm = Client(app, tenant["ca"]), Client(app, tenant["sm"])
    d = create(a, tenant, cidrs=[cidr] if cidr else None).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    assert sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"]).status_code == 200
    return a, sm, nid, cid, d["cidrs"][0]["cidr"]


def state(a, nid):
    n = a.get(f"{BASE}/{nid}").json()["network"]
    return n["state"], n["state_reason"]


def beat_until_joined(app, nb, a, nid):
    """Enroll a connector, let its peer 'join' the stand-in service, and send the first connected heartbeat."""
    kid, cred, _, enrolled = enroll_connector(app, a, nid)
    peer = nb.add_peer(enrolled["overlay"]["peer_name"])
    r = hb(app, cred, 1)
    assert r.status_code == 200, r.text
    return kid, cred, peer, r


def refresh(owner, settings, tenant):
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        return svc.refresh_health(c, settings.model_copy(update={"private_networks_mode": "netbird"}))


def lan_hb(app, cred, seq, target, port, ok=True):
    return TestClient(app).post(f"{BASE}/connector/heartbeat", headers={"Authorization": f"Bearer {cred}"},
                                json={"sequence": seq, "version": "1.0.0", "state": "connected", "advertised_routes": [],
                                      "lan_check": {"target": target, "port": port, "ok": ok, "detail": "connected" if ok else "TimeoutError"}})


# ---------------------------------------------------------------- state progression
def test_state_moves_through_the_lifecycle_and_ready_needs_the_lan_check(app_on, nb, tenant, owner, settings):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid, cidr = d["network"]["id"], d["cidrs"][0]["id"], d["cidrs"][0]["cidr"]
    assert state(a, nid)[0] == "registered"
    r = a.post(f"{BASE}/{nid}/connectors", {"name": "gw"}).json()
    assert state(a, nid)[0] == "pending_enrollment"
    ticket = re.search(r"\?t=([A-Za-z0-9_-]+)", r["command"]).group(1)
    e = TestClient(app_on).post(f"{BASE}/connector/enroll", json={"ticket": ticket, "hostname": "gw1", "os": "Ubuntu", "version": "1.0.0"}).json()
    assert state(a, nid)[0] == "enrolled" and "approved" in state(a, nid)[1]
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    assert state(a, nid)[0] == "enrolled" and "join" in state(a, nid)[1], "enrolled but the peer has not joined the private network service"
    peer = nb.add_peer(e["overlay"]["peer_name"])
    assert hb(app_on, e["credential"], 1).status_code == 200
    net = next(iter(nb.networks.values()))
    assert [x["peer"] for x in net["routers"].values()] == [peer], "the connector's own peer is the routing peer"
    assert next(iter(net["routers"].values()))["masquerade"] is True
    refresh(owner, settings, tenant)
    st, why = state(a, nid)
    assert st == "provisioning" and "verification host" in why, "objects exist and the peer is connected, but nothing has proven the LAN is reachable"
    host = cidr.split("/")[0].rsplit(".", 1)[0] + ".20"
    assert a.put(f"{BASE}/{nid}/verification", {"target": host, "port": 22}).status_code == 200
    r = hb(app_on, e["credential"], 2)
    assert r.json()["verify"] == {"target": host, "port": 22}
    assert state(a, nid)[0] == "provisioning"
    assert lan_hb(app_on, e["credential"], 3, host, 22, ok=False).status_code == 200
    assert state(a, nid)[0] == "degraded" and "verification host" in state(a, nid)[1]
    assert lan_hb(app_on, e["credential"], 4, host, 22, ok=True).status_code == 200
    assert state(a, nid)[0] == "ready"
    ev = [x["kind"] for x in a.get(f"{BASE}/{nid}/events").json()["items"]]
    assert "connectivity_check_passed" in ev and "connectivity_check_failed" in ev


def test_a_network_is_not_ready_without_a_connected_peer_even_if_every_object_exists(app_on, nb, tenant, owner, settings):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    host = cidr.split("/")[0].rsplit(".", 1)[0] + ".20"
    a.put(f"{BASE}/{nid}/verification", {"target": host, "port": 443})
    hb(app_on, cred, 2)
    assert lan_hb(app_on, cred, 3, host, 443).status_code == 200
    refresh(owner, settings, tenant)
    assert state(a, nid)[0] == "ready"
    nb.peers[peer]["connected"] = False                                   # the peer drops out of the private network service
    refresh(owner, settings, tenant)
    st, why = state(a, nid)
    assert st == "degraded" and "peer is not connected" in why
    kinds = [e["kind"] for e in a.get(f"{BASE}/{nid}/events").json()["items"]]
    assert "routing_peer_disconnected" in kinds
    nb.peers[peer]["connected"] = True
    refresh(owner, settings, tenant)
    assert state(a, nid)[0] == "ready"


def test_a_connector_that_stops_reporting_makes_the_network_offline(app_on, nb, tenant, owner, settings):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    host = cidr.split("/")[0].rsplit(".", 1)[0] + ".20"
    a.put(f"{BASE}/{nid}/verification", {"target": host, "port": 22}); hb(app_on, cred, 2); lan_hb(app_on, cred, 3, host, 22)
    refresh(owner, settings, tenant)
    assert state(a, nid)[0] == "ready"
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.network_connectors SET last_seen_at = now() - interval '1 hour' WHERE id = :i"), {"i": kid})
    st, why = state(a, nid)
    assert st == "offline" and "reported in" in why


# ---------------------------------------------------------------- verification host
def test_the_verification_host_must_be_inside_an_approved_range_and_is_never_handed_out_otherwise(app_on, nb, tenant, other):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    inside = cidr.split("/")[0].rsplit(".", 1)[0] + ".7"
    for bad in ("203.0.113.9", "192.168.254.254", "not-an-ip", "::1"):
        assert a.put(f"{BASE}/{nid}/verification", {"target": bad, "port": 22}).status_code in (422, 400), bad
    assert a.put(f"{BASE}/{nid}/verification", {"target": inside, "port": 0}).status_code == 422
    assert a.put(f"{BASE}/{nid}/verification", {"target": inside, "port": 22}).status_code == 200
    # another organization can neither read nor change it
    foreign = Client(app_on, other["ca"])
    assert foreign.put(f"{BASE}/{nid}/verification", {"target": inside, "port": 22}).status_code == 404
    # once the range is rejected, the connector is no longer told to probe anything
    kid, cred, _, e = enroll_connector(app_on, a, nid)
    assert hb(app_on, cred, 1).json()["verify"] is not None
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "reject"}, org=tenant["org"])
    assert hb(app_on, cred, 2).json()["verify"] is None


def test_a_lan_report_for_any_other_host_is_ignored(app_on, nb, tenant, owner, settings):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    base = cidr.split("/")[0].rsplit(".", 1)[0]
    a.put(f"{BASE}/{nid}/verification", {"target": base + ".20", "port": 22}); hb(app_on, cred, 2)
    lan_hb(app_on, cred, 3, base + ".99", 22)                              # not the host it was told to probe
    lan_hb(app_on, cred, 4, base + ".20", 2222)                            # right host, wrong port
    refresh(owner, settings, tenant)
    assert state(a, nid)[0] == "provisioning"
    assert a.get(f"{BASE}/{nid}").json()["connectors"][0]["lan_state"] == "none"


def test_changing_the_verification_host_clears_the_earlier_result(app_on, nb, tenant, owner, settings):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    base = cidr.split("/")[0].rsplit(".", 1)[0]
    a.put(f"{BASE}/{nid}/verification", {"target": base + ".20", "port": 22}); hb(app_on, cred, 2); lan_hb(app_on, cred, 3, base + ".20", 22)
    refresh(owner, settings, tenant)
    assert state(a, nid)[0] == "ready"
    a.put(f"{BASE}/{nid}/verification", {"target": base + ".21", "port": 22})
    assert state(a, nid)[0] == "provisioning"


# ---------------------------------------------------------------- reconciliation
def test_repeated_syncs_create_nothing_twice(app_on, nb, tenant):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    before = (len(nb.networks), len(next(iter(nb.networks.values()))["resources"]), len(next(iter(nb.networks.values()))["routers"]), len(nb.policies), len(nb.groups))
    for _ in range(3):
        assert a.post(f"{BASE}/{nid}/sync").status_code == 200
    after = (len(nb.networks), len(next(iter(nb.networks.values()))["resources"]), len(next(iter(nb.networks.values()))["routers"]), len(nb.policies), len(nb.groups))
    assert before == after == (1, 1, 1, 1, 2)                                 # the scanner group and the network's own group


def test_objects_deleted_outside_novrsoc_are_recreated(app_on, nb, tenant):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    net = next(iter(nb.networks.values()))
    net["resources"].clear(); net["routers"].clear(); nb.policies.clear()     # someone removed them in the other console
    assert a.post(f"{BASE}/{nid}/sync").status_code == 200
    assert len(net["resources"]) == 1 and len(net["routers"]) == 1 and len(nb.policies) == 1
    nb.networks.clear()                                                       # even the network itself
    assert a.post(f"{BASE}/{nid}/sync").status_code == 200
    net = next(iter(nb.networks.values()))
    assert len(net["resources"]) == 1 and len(net["routers"]) == 1


def test_a_missing_router_is_detected_so_the_network_is_not_ready(app_on, nb, tenant, owner, settings):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    nb.fail["POST /api/networks"] = 500                                       # the repair is refused
    next(iter(nb.networks.values()))["routers"].clear()
    nb.networks.clear()
    assert a.post(f"{BASE}/{nid}/sync").status_code == 502
    st, why = state(a, nid)
    assert st == "error" and "failed" in why
    nb.fail.clear()
    assert a.post(f"{BASE}/{nid}/sync").status_code == 200
    assert state(a, nid)[0] != "error"


def test_a_rejected_range_loses_its_resource_and_policy_before_the_network_goes(app_on, nb, tenant):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    r = sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "reject"}, org=tenant["org"])
    assert r.status_code == 200 and nb.policies == {} and nb.networks == {}    # the stand-in raises if a network is deleted while a policy still points at it


def test_removing_a_connector_removes_its_routing_peer_and_the_network_keeps_its_resource(app_on, nb, tenant):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    net = next(iter(nb.networks.values()))
    assert len(net["routers"]) == 1
    assert a.post(f"{BASE}/{nid}/connectors/{kid}/revoke").status_code == 200
    assert net["routers"] == {} and set(nb.peers) == {nb.scanner_peer} and len(net["resources"]) == 1
    st, _ = state(a, nid)
    assert st in ("pending_enrollment", "registered")


def test_deleting_a_network_removes_every_object_it_created(app_on, nb, tenant):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    a.post(f"{BASE}/{nid}/connectors/{kid}/revoke")
    assert a.delete(f"{BASE}/{nid}").status_code == 204
    assert nb.networks == {} and nb.policies == {} and nb.routes == {} and set(nb.peers) == {nb.scanner_peer}
    assert not [g for g in nb.groups.values() if g["name"].startswith("nv-")]


# ---------------------------------------------------------------- enrollment keys
def test_the_setup_key_is_created_at_redemption_returned_once_and_revoked_after_first_contact(app_on, nb, tenant, owner):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    r = a.post(f"{BASE}/{nid}/connectors", {"name": "gw"}).json()
    assert nb.keys == {}, "no setup key exists until the ticket is redeemed"
    ticket = re.search(r"\?t=([A-Za-z0-9_-]+)", r["command"]).group(1)
    anon = TestClient(app_on)
    e = anon.post(f"{BASE}/connector/enroll", json={"ticket": ticket, "hostname": "gw1", "os": "Ubuntu", "version": "1.0.0"})
    assert e.status_code == 201 and len(nb.keys) == 1
    key = next(iter(nb.keys.values()))
    assert key["type"] == "one-off" and key["usage_limit"] == 1 and key["expires_in"] >= 86400
    secret = e.json()["overlay"]["setup_key"]
    assert secret and secret == key["key"]
    again = anon.post(f"{BASE}/connector/enroll", json={"ticket": ticket, "hostname": "gw1", "os": "Ubuntu", "version": "1.0.0"})
    assert again.status_code == 404 and len(nb.keys) == 1, "a replayed ticket creates no second key"
    # the key is never stored or shown again: not in the connector view, the install response, the events or the database
    assert secret not in a.get(f"{BASE}/{nid}").text and secret not in a.get(f"{BASE}/{nid}/events").text
    with owner.begin() as c:
        dump = " ".join(str(v) for row in c.execute(text("SELECT * FROM novrsoc.network_connectors")).mappings() for v in row.values())
    assert secret not in dump
    nb.add_peer(e.json()["overlay"]["peer_name"])
    hb(app_on, e.json()["credential"], 1)
    assert nb.keys == {}, "the one-time key is revoked as soon as the connector reports in"


# ---------------------------------------------------------------- upgrade from the first model
def test_a_network_on_the_first_model_keeps_working_until_it_is_upgraded_without_a_gap(app_on, nb, tenant, owner):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.private_networks SET overlay_model = 'routes' WHERE id = :i"), {"i": nid})
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    assert len(nb.routes) == 1 and len(nb.policies) == 1 and nb.networks == {}, "a first-model network still gets legacy routes"
    assert a.get(f"{BASE}/{nid}").json()["network"]["routing_model"] == "legacy"
    assert state(a, nid)[0] == "registered"
    # a failed upgrade leaves the existing access path untouched
    nb.fail["POST /api/networks"] = 500
    assert a.post(f"{BASE}/{nid}/overlay/upgrade").status_code == 502
    assert len(nb.routes) == 1 and a.get(f"{BASE}/{nid}").json()["network"]["routing_model"] == "legacy"
    nb.fail.clear()
    up = a.post(f"{BASE}/{nid}/overlay/upgrade")
    assert up.status_code == 200 and up.json()["network"]["routing_model"] == "current"
    assert nb.routes == {} and len(nb.networks) == 1 and len(nb.policies) == 1, "the new objects exist and the legacy route is gone"
    pol = next(iter(nb.policies.values()))
    assert "destinationResource" in pol["rules"][0]
    assert a.post(f"{BASE}/{nid}/overlay/upgrade").status_code == 200        # idempotent


def test_a_first_model_network_is_reported_degraded_once_it_has_a_connector(app_on, nb, tenant, owner):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cid = d["network"]["id"], d["cidrs"][0]["id"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.private_networks SET overlay_model = 'routes' WHERE id = :i"), {"i": nid})
    sm.post(f"{BASE}/{nid}/cidrs/{cid}/decision", {"decision": "approve"}, org=tenant["org"])
    enroll_connector(app_on, a, nid)
    st, why = state(a, nid)
    assert st == "degraded" and "routing peer" in why


# ---------------------------------------------------------------- permissions
def test_verification_and_upgrade_need_manage_permission(app_on, nb, tenant):
    a, an = Client(app_on, tenant["ca"]), Client(app_on, tenant["an"])
    d = create(a, tenant).json()
    nid = d["network"]["id"]
    assert an.put(f"{BASE}/{nid}/verification", {"target": "10.1.1.1", "port": 22}).status_code == 403
    assert an.post(f"{BASE}/{nid}/overlay/upgrade").status_code == 403
    assert an.get(f"{BASE}/{nid}").status_code == 200                       # read-only roles can see the state


def test_a_network_is_not_ready_while_the_platform_scanner_is_disconnected(app_on, nb, tenant, owner, settings):
    a, sm, nid, cid, cidr = approved_network(app_on, tenant)
    kid, cred, peer, _ = beat_until_joined(app_on, nb, a, nid)
    host = cidr.split("/")[0].rsplit(".", 1)[0] + ".20"
    a.put(f"{BASE}/{nid}/verification", {"target": host, "port": 22}); hb(app_on, cred, 2); lan_hb(app_on, cred, 3, host, 22)
    refresh(owner, settings, tenant)
    assert state(a, nid)[0] == "ready"
    nb.peers[nb.scanner_peer]["connected"] = False                          # e.g. the scanner host's login expired
    svc._scanner = None                                                      # the 60 s cache
    st, why = state(a, nid)
    assert st == "degraded" and "scanner is not connected" in why
    nb.peers[nb.scanner_peer]["connected"] = True
    svc._scanner = None
    assert state(a, nid)[0] == "ready"
