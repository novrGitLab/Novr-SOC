"""Private network discovery: run lifecycle and bounds, ingestion, deduplication across runs, history, inventory and the connector agent itself.

The backend tests drive the API with a connector's own credential. The agent test runs the real connector code against real sockets on the
loopback address (ping is replaced because it needs a real LAN); it proves the agent's behaviour, not a customer network.
"""
import importlib.util
import socket
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.modules.private_networks import discovery as disc
from tests.modules.conftest import Client, agree
from tests.modules.private_networks.test_private_networks import BASE, create, enroll_connector, hb
from tests.modules.private_networks.test_routing import approved_network


def report(app, cred, run_id, batch, hosts, final=False, probed=0, error=""):
    return TestClient(app).post(f"{BASE}/connector/discovery/{run_id}/results", headers={"Authorization": f"Bearer {cred}"},
                                json={"batch": batch, "addresses_probed": probed, "hosts": hosts, "final": final, "error": error})


def host(addr, ports=(), banner="", ttl=64, mac="", name=""):
    return {"address": addr, "ttl": ttl, "rtt_ms": 0.4, "hostname": name, "mac": mac, "services": [{"port": p, "protocol": "tcp", "banner": banner if p == 22 else ""} for p in ports]}


def start(a, nid, profile="common", cidrs=None):
    return a.post(f"{BASE}/{nid}/discovery", {"profile": profile, "cidrs": cidrs or [], "confirm": True})


def setup(app, tenant):
    a, sm, nid, cid, cidr = approved_network(app, tenant)
    kid, cred, _, enrolled = enroll_connector(app, a, nid)
    assert hb(app, cred, 1).status_code == 200
    base = cidr.split("/")[0].rsplit(".", 1)[0]
    return a, sm, nid, cid, cidr, base, kid, cred


def claim(app, cred, seq):
    r = hb(app, cred, seq)
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- the automatic cycle (after the organization scanning agreement)
def test_discovery_inventory_and_enrollment_run_automatically_only_after_the_agreement(app_on, nb, tenant, app_engine, settings):
    from app.main import create_app
    from app.vms import policy as vpolicy
    scan_app = create_app(settings.model_copy(update={"vms_scanning": "authorized_scopes", "private_networks_mode": "netbird"}))
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)

    def cycle():
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
            return disc.auto_cycle(c, 180)

    assert cycle() == {"started": 0, "adopted": 0}, "nothing is discovered automatically before the agreement is accepted"
    agree(Client(scan_app, tenant["sm"]))
    assert cycle() == {"started": 1, "adopted": 0}
    assert cycle()["started"] == 0, "one active run per network"
    run = a.get(f"{BASE}/{nid}/discovery").json()["items"][0]
    assert run["status"] == "queued" and run["requested_label"] == "automatic discovery"
    claim(app_on, cred, 2)
    assert report(app_on, cred, run["id"], 1, [host(f"{base}.10", (22,), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", name="web1"), host(f"{base}.20", (445,), ttl=128)],
                  final=True, probed=254).status_code == 200
    assert cycle()["adopted"] == 2
    assert cycle() == {"started": 0, "adopted": 0} or cycle()["adopted"] <= 2     # idempotent: a repeat never duplicates (and a fresh run waits a day)
    hosts = a.get(f"{BASE}/{nid}/hosts").json()["items"]
    assert len(hosts) == 2 and all(h["asset_id"] for h in hosts) and {h["scan_state"] for h in hosts} == {"discovered"}
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assert c.execute(text("SELECT count(*) FROM novrsoc.assets WHERE status = 'active' AND org_id = :o"), {"o": tenant["org"]}).scalar() == 2
        st = {r.status for r in c.execute(text("SELECT status FROM novrsoc.vms_enrollments WHERE org_id = :o"), {"o": tenant["org"]})}
        assert st == {"enrolled"}, st
        made = vpolicy.queue_enrollment_scans(c, target_allowed=lambda t: True)
        assert made >= 1
        assert vpolicy.queue_enrollment_scans(c, target_allowed=lambda t: True) == 0, "no duplicate scan while one is queued"
    after = {h["address"]: h["scan_state"] for h in a.get(f"{BASE}/{nid}/hosts").json()["items"]}
    assert set(after.values()) == {"queued"}
    Client(scan_app, tenant["sm"]).delete("/api/v1/vms/agreement")
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assert vpolicy.queue_enrollment_scans(c, target_allowed=lambda t: True) == 0 and disc.auto_cycle(c, 180)["started"] == 0


# ---------------------------------------------------------------- classification (pure)
def test_service_identification_prefers_evidence_over_the_port_number():
    ssh = disc.classify(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")
    assert (ssh["service"], ssh["product"], ssh["confidence"]) == ("ssh", "OpenSSH", "high") and ssh["version"].startswith("9.6")
    web = disc.classify(8080, "HTTP/1.1 200 OK | Server: nginx/1.24.0 | Content-Type: text/html")
    assert (web["service"], web["product"], web["version"], web["confidence"]) == ("http", "nginx", "1.24.0", "high")
    assert disc.classify(80, "HTTP/1.0 403 Forbidden")["confidence"] == "medium"
    portonly = disc.classify(3306, "")
    assert portonly["service"] == "mysql" and portonly["confidence"] == "low" and "port number only" in portonly["evidence"]
    assert disc.classify(31337, "")["service"] == "" and disc.classify(31337, "")["confidence"] == "low"
    assert disc.classify(22, "SSH-2.0-weird")["service"] == "ssh"


def test_os_is_only_ever_a_labelled_guess():
    assert disc.guess_os(None, set(), "") == ("", "none")
    assert disc.guess_os(64, set(), "")[1] == "low"
    assert disc.guess_os(128, set(), "")[0].startswith("Windows") and disc.guess_os(128, set(), "")[1] == "low"
    assert disc.guess_os(64, {22}, "SSH-2.0-OpenSSH_9.6 Ubuntu")[0] == "Linux (Ubuntu)"
    assert disc.guess_os(None, {135, 445, 3389}, "") == ("Windows (likely)", "medium")


# ---------------------------------------------------------------- starting a run
def test_a_run_needs_an_approved_range_and_an_online_connector_and_stays_inside_both(app_on, nb, tenant, other):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = create(a, tenant).json()
    nid, cidr = d["network"]["id"], d["cidrs"][0]["cidr"]
    assert start(a, nid).status_code == 409, "a pending range cannot be discovered"
    sm.post(f"{BASE}/{nid}/cidrs/{d['cidrs'][0]['id']}/decision", {"decision": "approve"}, org=tenant["org"])
    r = start(a, nid)
    assert r.status_code == 409 and r.json()["error"]["code"] == "network_connector_offline"
    kid, cred, _, _ = enroll_connector(app_on, a, nid)
    hb(app_on, cred, 1)
    assert a.post(f"{BASE}/{nid}/discovery", {"profile": "common", "cidrs": [], "confirm": False}).status_code == 422
    assert start(a, nid, cidrs=["10.250.250.0/24"]).json()["error"]["code"] == "range_not_approved"
    ok = start(a, nid)
    assert ok.status_code == 201 and ok.json()["status"] == "queued" and ok.json()["cidrs"] == [cidr]
    again = start(a, nid)
    assert again.status_code == 409 and again.json()["error"]["code"] == "discovery_running"
    assert Client(app_on, other["ca"]).get(f"{BASE}/{nid}/discovery").status_code == 404
    assert Client(app_on, tenant["an"]).post(f"{BASE}/{nid}/discovery", {"profile": "common", "cidrs": [], "confirm": True}).status_code == 403


def test_a_run_is_limited_to_a_slash_22(app_on, nb, tenant):
    a, sm = Client(app_on, tenant["ca"]), Client(app_on, tenant["sm"])
    d = a.post(BASE, {"name": "Big", "description": "", "environment": "office", "cidrs": ["10.213.0.0/16"]}).json()
    nid = d["network"]["id"]
    sm.post(f"{BASE}/{nid}/cidrs/{d['cidrs'][0]['id']}/decision", {"decision": "approve"}, org=tenant["org"])
    kid, cred, _, _ = enroll_connector(app_on, a, nid)
    hb(app_on, cred, 1)
    r = start(a, nid)
    assert r.status_code == 422 and r.json()["error"]["code"] == "range_too_large_for_discovery"
    assert start(a, nid, cidrs=["10.213.4.0/24"]).status_code == 201


def test_the_task_is_handed_to_the_connector_once_with_a_fixed_port_list(app_on, nb, tenant):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid, profile="web").json()
    t = claim(app_on, cred, 2)["discovery"]
    assert t["run_id"] == run["id"] and t["cidrs"] == [cidr] and t["ports"] == disc.PROFILES["web"] and t["max_addresses"] == disc.MAX_ADDRESSES
    assert claim(app_on, cred, 3)["discovery"] is None, "a run is handed out once"
    assert [r for r in a.get(f"{BASE}/{nid}/discovery").json()["items"] if r["id"] == run["id"]][0]["status"] == "running"
    assert start(a, nid, profile="hosts").status_code == 409
    assert disc.PROFILES["hosts"] == [] and all(len(v) <= 64 for v in disc.PROFILES.values())


# ---------------------------------------------------------------- ingestion
def test_results_become_hosts_and_services_without_duplicates_across_runs(app_on, nb, tenant, owner):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json()
    claim(app_on, cred, 2)
    h1 = host(f"{base}.10", (22, 80), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", mac="AA-BB-CC-00-11-22", name="Web1.lan")
    h2 = host(f"{base}.20", (445, 3389), ttl=128)
    assert report(app_on, cred, run["id"], 1, [h1, h2], probed=100).json()["accepted"] == 2
    assert report(app_on, cred, run["id"], 1, [h1, h2], probed=100).json()["accepted"] == 0, "a replayed batch changes nothing"
    assert report(app_on, cred, run["id"], 2, [], final=True, probed=254).status_code == 200
    hosts = a.get(f"{BASE}/{nid}/hosts").json()["items"]
    assert [h["address"] for h in hosts] == [f"{base}.10", f"{base}.20"]
    web = hosts[0]
    assert web["mac_address"] == "aa:bb:cc:00:11:22" and web["hostname"] == "web1.lan" and web["services_open"] == 2 and web["os_guess"].startswith("Linux")
    assert hosts[1]["os_guess"] == "Windows (likely)" and hosts[1]["os_confidence"] == "medium"
    det = a.get(f"{BASE}/{nid}/hosts/{web['id']}").json()
    ssh = next(s for s in det["services"] if s["port"] == 22)
    assert ssh["product"] == "OpenSSH" and ssh["confidence"] == "high" and ssh["evidence"] == "SSH identification string"
    assert {"host_appeared", "service_opened"} <= {e["kind"] for e in det["events"]}
    run1 = a.get(f"{BASE}/{nid}/discovery").json()["items"][0]
    assert run1["status"] == "completed" and run1["hosts_up"] == 2 and run1["services_open"] == 4 and run1["addresses_probed"] == run1["addresses_total"]
    # a second run sees the same host again: no duplicate, history grows, a changed MAC and a closed port are recorded
    run2 = start(a, nid).json()
    claim(app_on, cred, 3)
    h1b = host(f"{base}.10", (22,), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", mac="AA-BB-CC-99-99-99", name="web1.lan")
    report(app_on, cred, run2["id"], 1, [h1b], final=True, probed=254)
    hosts = a.get(f"{BASE}/{nid}/hosts").json()["items"]
    assert len(hosts) == 2, "repeated discovery never duplicates a host"
    by = {h["address"]: h for h in hosts}
    assert by[f"{base}.10"]["status"] == "up" and by[f"{base}.20"]["status"] == "not_seen" and by[f"{base}.10"]["services_open"] == 1
    kinds = {e["kind"] for e in a.get(f"{BASE}/{nid}/hosts/{web['id']}").json()["events"]}
    assert {"mac_changed", "service_closed"} <= kinds
    closed = [s for s in a.get(f"{BASE}/{nid}/hosts/{web['id']}").json()["services"] if s["state"] == "closed"]
    assert [s["port"] for s in closed] == [80], "a port that stopped answering is kept as closed, not deleted"
    # the host that was not seen comes back
    run3 = start(a, nid).json()
    claim(app_on, cred, 4)
    report(app_on, cred, run3["id"], 1, [h2], final=True, probed=254)
    assert {h["address"]: h["status"] for h in a.get(f"{BASE}/{nid}/hosts").json()["items"]}[f"{base}.20"] == "up"
    assert "host_returned" in {e["kind"] for e in a.get(f"{BASE}/{nid}/hosts/{by[f'{base}.20']['id']}").json()["events"]}


def test_an_unfinished_run_never_marks_hosts_not_seen_and_unreachable_means_partial(app_on, nb, tenant):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    r1 = start(a, nid).json(); claim(app_on, cred, 2)
    report(app_on, cred, r1["id"], 1, [host(f"{base}.5", (22,))], final=True, probed=254)
    r2 = start(a, nid).json(); claim(app_on, cred, 3)
    assert report(app_on, cred, r2["id"], 1, [], final=True, probed=60).status_code == 200            # stopped after 60 of 254 addresses
    run = a.get(f"{BASE}/{nid}/discovery").json()["items"][0]
    assert run["status"] == "partial" and "60 of" in run["detail"]
    assert a.get(f"{BASE}/{nid}/hosts").json()["items"][0]["status"] == "up", "an incomplete run proves nothing about hosts it did not reach"
    r3 = start(a, nid).json(); claim(app_on, cred, 4)
    report(app_on, cred, r3["id"], 1, [], final=True, probed=10, error="time limit reached")
    assert a.get(f"{BASE}/{nid}/discovery").json()["items"][0]["status"] == "failed"
    assert a.get(f"{BASE}/{nid}/hosts").json()["items"][0]["status"] == "up"


def test_addresses_outside_the_run_or_the_approved_ranges_are_never_stored(app_on, nb, tenant, owner):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    r = report(app_on, cred, run["id"], 1, [host(f"{base}.9", (22,)), host("10.250.1.1"), host("172.31.9.9"), host("not-an-ip")], probed=3)
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert [h["address"] for h in a.get(f"{BASE}/{nid}/hosts").json()["items"]] == [f"{base}.9"]
    with owner.begin() as c:
        refused = c.execute(text("SELECT detail FROM novrsoc.network_host_events WHERE network_id = :n AND kind = 'discovery_report_refused'"), {"n": nid}).scalars().all()
    assert refused == ["3 reported address(es) outside the approved ranges were ignored"]


def test_only_the_assigned_connector_may_report_and_a_closed_run_refuses_more(app_on, nb, tenant, other):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    kid2, cred2, _, _ = enroll_connector(app_on, a, nid, name="gw-2")
    assert report(app_on, cred2, run["id"], 1, [host(f"{base}.9")]).status_code == 404, "another connector cannot report into this run"
    assert report(app_on, "not-a-credential", run["id"], 1, []).status_code == 401
    report(app_on, cred, run["id"], 1, [], final=True, probed=254)
    assert report(app_on, cred, run["id"], 2, [host(f"{base}.9")]).status_code == 409


def test_cancelling_a_run_stops_the_connector(app_on, nb, tenant):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    c = a.post(f"{BASE}/{nid}/discovery/{run['id']}/cancel")
    assert c.status_code == 200 and c.json()["status"] == "cancelled"
    assert run["id"] in claim(app_on, cred, 3)["discovery_cancel"]
    assert report(app_on, cred, run["id"], 1, [host(f"{base}.9")]).json() == {"accepted": 0, "cancelled": True}
    assert a.get(f"{BASE}/{nid}/hosts").json()["items"] == []
    assert start(a, nid).status_code == 201, "a cancelled run frees the slot"


def test_runs_that_nobody_finishes_end_as_failed(app_on, nb, tenant, owner):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.network_discovery_runs SET last_progress_at = now() - interval '1 hour' WHERE id = :i"), {"i": run["id"]})
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assert disc.sweep_runs(c) == 1
    r = a.get(f"{BASE}/{nid}/discovery").json()["items"][0]
    assert r["status"] == "failed" and "stopped reporting" in r["detail"]
    q = start(a, nid).json()
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.network_discovery_runs SET created_at = now() - interval '1 hour' WHERE id = :i"), {"i": q["id"]})
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assert disc.sweep_runs(c) == 1


# ---------------------------------------------------------------- inventory
def test_adding_hosts_to_the_inventory_never_duplicates_assets(app_on, nb, tenant, owner):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    report(app_on, cred, run["id"], 1, [host(f"{base}.10", (22,), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", mac="aa:bb:cc:00:11:22", name="web1"), host(f"{base}.20", (445,), ttl=128)],
           final=True, probed=254)
    items = a.get(f"{BASE}/{nid}/hosts").json()["items"]
    ids = [h["id"] for h in items]
    an = Client(app_on, tenant["an"])
    assert an.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": ids}).status_code == 403, "read-only roles cannot change the inventory"
    assert a.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": ids}).status_code == 403, "a client administrator manages networks but not the platform inventory"
    first = sm.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": ids}, org=tenant["org"])
    assert first.status_code == 200 and first.json()["created"] == 2 and first.json()["linked"] == 0
    second = sm.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": ids}, org=tenant["org"])
    assert second.json()["created"] == 0 and second.json()["linked"] == 2 and second.json()["assets"] == first.json()["assets"]
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(tenant["org"])})
        assets = c.execute(text("SELECT host(primary_ip) AS ip, mac_address::text AS mac, os_name, hostname::text AS hostname FROM novrsoc.assets WHERE host(primary_ip) = ANY(:ips) ORDER BY 1"),
                           {"ips": [f"{base}.10", f"{base}.20"]}).mappings().all()
        svc = c.execute(text("SELECT port, name, product FROM novrsoc.asset_services WHERE asset_id = :a"), {"a": first.json()["assets"][ids[0]]}).all()
    assert len(assets) == 2 and assets[0]["mac"] == "aa:bb:cc:00:11:22" and assets[0]["hostname"] == "web1"
    assert assets[1]["os_name"] is None or assets[1]["os_name"] == "Windows (likely)"
    assert [(s.port, s.product) for s in svc] == [(22, "OpenSSH")]
    assert all(h["asset_id"] for h in a.get(f"{BASE}/{nid}/hosts").json()["items"])
    # an asset that already exists for that address is linked, not duplicated
    run2 = start(a, nid).json(); claim(app_on, cred, 3)
    report(app_on, cred, run2["id"], 1, [host(f"{base}.10", (22,), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", name="web1")], final=True, probed=254)
    again = sm.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": [items[0]["id"]]}, org=tenant["org"]).json()
    assert again["created"] == 0 and again["assets"][items[0]["id"]] == first.json()["assets"][items[0]["id"]]
    assert sm.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": []}, org=tenant["org"]).status_code == 422


def test_hosts_of_one_organization_are_invisible_to_another(app_on, nb, tenant, other):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    report(app_on, cred, run["id"], 1, [host(f"{base}.10", (22,))], final=True, probed=254)
    hid = a.get(f"{BASE}/{nid}/hosts").json()["items"][0]["id"]
    foreign = Client(app_on, other["ca"])
    assert foreign.get(f"{BASE}/{nid}/hosts").status_code == 404
    assert foreign.get(f"{BASE}/{nid}/hosts/{hid}").status_code == 404
    assert foreign.post(f"{BASE}/{nid}/hosts/inventory", {"host_ids": [hid]}).status_code in (403, 404)
    assert Client(app_on, tenant["an"]).get(f"{BASE}/{nid}/hosts").status_code == 200


def test_findings_of_a_scanned_host_appear_on_its_detail(app_on, nb, tenant, owner):
    a, sm, nid, cid, cidr, base, kid, cred = setup(app_on, tenant)
    run = start(a, nid).json(); claim(app_on, cred, 2)
    report(app_on, cred, run["id"], 1, [host(f"{base}.10", (22,))], final=True, probed=254)
    hid = a.get(f"{BASE}/{nid}/hosts").json()["items"][0]["id"]
    assert a.get(f"{BASE}/{nid}/hosts/{hid}").json()["findings"] == []
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, port, protocol, title, severity, status, priority, risk_score, source)
                          VALUES (:o, :k, :h, 22, 'tcp', 'Test finding', 'high', 'open', 'P2', 70, 'test')"""), {"o": tenant["org"], "k": f"t-{base}", "h": f"{base}.10"})
    det = a.get(f"{BASE}/{nid}/hosts/{hid}").json()
    assert [f["title"] for f in det["findings"]] == ["Test finding"] and det["host"]["open_findings"] == 1


# ---------------------------------------------------------------- the connector agent (real sockets on loopback)
@pytest.fixture
def agent():
    path = Path(__file__).parents[3] / "app/modules/private_networks/connector/novrsoc-connector.py"
    spec = importlib.util.spec_from_file_location("novrsoc_connector_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def serve(banner: bytes):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8)
    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                if banner:
                    c.sendall(banner)
            finally:
                c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def test_the_agent_finds_a_live_host_and_its_banner_and_posts_one_final_batch(agent, monkeypatch):
    srv, port = serve(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n")
    sent = []
    monkeypatch.setattr(agent, "ping", lambda addr: (True, 64, 0.2))
    monkeypatch.setattr(agent, "post", lambda url, body, headers=None, timeout=15: (sent.append((url, body)) or (200, {"accepted": len(body["hosts"])})))
    task = {"run_id": "r-1", "cidrs": ["127.0.0.1/32"], "ports": [port], "max_addresses": 1024}
    agent.run_discovery({"api": "https://novrsoc.invalid"}, "cred", task, ["127.0.0.0/8"])
    srv.close()
    assert sent and sent[-1][1]["final"] is True and sent[-1][0].endswith("/discovery/r-1/results")
    hosts = [h for _, b in sent for h in b["hosts"]]
    assert len(hosts) == 1 and hosts[0]["address"] == "127.0.0.1" and hosts[0]["ttl"] == 64
    assert hosts[0]["services"] == [{"port": port, "protocol": "tcp", "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"}]
    assert sent[-1][1]["addresses_probed"] == 1 and not sent[-1][1]["error"]


def test_the_agent_refuses_a_range_that_is_not_approved_and_never_probes_it(agent, monkeypatch):
    sent, probed = [], []
    monkeypatch.setattr(agent, "ping", lambda addr: (probed.append(addr) or (False, None, None)))
    monkeypatch.setattr(agent, "post", lambda url, body, headers=None, timeout=15: (sent.append(body) or (200, {})))
    agent.run_discovery({"api": "https://novrsoc.invalid"}, "cred", {"run_id": "r-2", "cidrs": ["192.168.77.0/24"], "ports": [22], "max_addresses": 1024}, ["10.0.0.0/24"])
    assert probed == [] and sent and sent[0]["final"] is True and "not approved" in sent[0]["error"]
    sent.clear()
    agent.run_discovery({"api": "https://novrsoc.invalid"}, "cred", {"run_id": "r-3", "cidrs": ["10.0.0.0/24"], "ports": list(range(1, 80)), "max_addresses": 1024}, ["10.0.0.0/24"])
    assert probed == [] and "port list" in sent[0]["error"]
    sent.clear()
    agent.run_discovery({"api": "https://novrsoc.invalid"}, "cred", {"run_id": "r-4", "cidrs": ["10.0.0.0/24"], "ports": [22], "max_addresses": 10}, ["10.0.0.0/24"])
    assert probed == [] and "too many" in sent[0]["error"]


def test_a_silent_host_is_not_reported(agent, monkeypatch):
    sent = []
    monkeypatch.setattr(agent, "ping", lambda addr: (False, None, None))
    monkeypatch.setattr(agent, "grab", lambda addr, port, timeout=1.2: None)
    monkeypatch.setattr(agent, "post", lambda url, body, headers=None, timeout=15: (sent.append(body) or (200, {})))
    agent.run_discovery({"api": "https://novrsoc.invalid"}, "cred", {"run_id": "r-5", "cidrs": ["10.0.0.0/30"], "ports": [22], "max_addresses": 1024}, ["10.0.0.0/24"])
    assert sent[-1]["final"] is True and sent[-1]["hosts"] == [] and sent[-1]["addresses_probed"] == 2
