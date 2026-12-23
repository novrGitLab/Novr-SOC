"""NovrAgent device registration, vendor-agent components, time-aware addresses, coverage and tenant isolation (database-backed)."""
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.assets import components as comp
from app.core.security import sha256
from tests.helpers.rls import assert_tenant_isolation

HW = "4c4c4544-0042-3510-8051-b8c04f4d3233"


def _run(owner, org, fn):
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        return fn(c)


def _reg(owner, org, **kw):
    base = dict(hostname="web01", os_name="Ubuntu 24.04", source_ip="10.20.0.5", wazuh_agent_id="7001", platform="linux", architecture="amd64")
    base.update(kw)
    return _run(owner, org, lambda c: comp.register_device(c, **base))


def _hw():
    return str(uuid.uuid4())


def test_registration_creates_one_asset_with_both_identities_and_components(owner, world):
    hw = _hw()
    r = _reg(owner, world.alpha, hardware_uuid=hw, wazuh_agent_id=f"{uuid.uuid4().int % 90000 + 10000}", macs=["aa:bb:cc:00:00:01"])
    assert r.created_asset and r.conflict_id is None and len(r.credential) >= 40

    def check(c):
        kinds = {(k, v) for k, v in c.execute(text("SELECT kind, value FROM novrsoc.asset_identifiers WHERE asset_id = :a"), {"a": r.asset_id})}
        assert ("novragent_device", r.device_id) in kinds and ("hardware_uuid", hw) in kinds and ("mac", "aa:bb:cc:00:00:01") in kinds
        assert any(k == "wazuh_agent" for k, _ in kinds)
        rows = {x.component: x for x in c.execute(text("SELECT * FROM novrsoc.asset_components WHERE asset_id = :a"), {"a": r.asset_id})}
        assert rows["novragent"].status == "enrolled" and rows["novragent"].credential_hash == sha256(r.credential)
        assert rows["wazuh"].status == "enrollment_pending"           # a Wazuh enrollment is not a healthy agent until the manager says so
        assert c.execute(text("SELECT count(*) FROM novrsoc.assets WHERE id = :a"), {"a": r.asset_id}).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM novrsoc.asset_component_events WHERE asset_id = :a"), {"a": r.asset_id}).scalar() >= 2
    _run(owner, world.alpha, check)


def test_reinstalled_wazuh_agent_and_a_changed_hostname_keep_the_same_asset(owner, world):
    hw = _hw()
    first = _reg(owner, world.alpha, hardware_uuid=hw, wazuh_agent_id="7101", macs=["aa:bb:cc:00:01:01"])
    again = _reg(owner, world.alpha, hardware_uuid=hw, wazuh_agent_id="7102", hostname="web01-renamed", source_ip="10.20.9.9",
                 macs=["aa:bb:cc:00:01:01"])
    assert not again.created_asset and again.asset_id == first.asset_id and again.conflict_id is None
    _run(owner, world.alpha, lambda c: c.execute(text("SELECT 1")))
    n = _run(owner, world.alpha, lambda c: c.execute(text("SELECT count(*) FROM novrsoc.asset_identifiers WHERE kind = 'hardware_uuid' AND value = :v"), {"v": hw}).scalar())
    assert n == 1


def test_a_cloned_image_opens_an_identity_conflict_and_never_merges(owner, world):
    hw = _hw()
    original = _reg(owner, world.alpha, hardware_uuid=hw, wazuh_agent_id="7201", hostname="db01", macs=["aa:bb:cc:00:02:01"])
    clone = _reg(owner, world.alpha, hardware_uuid=hw, wazuh_agent_id="7202", hostname="db02", macs=["aa:bb:cc:00:02:02"])
    assert clone.asset_id != original.asset_id and clone.conflict_id is not None

    def check(c):
        owner_of_hw = c.execute(text("SELECT asset_id FROM novrsoc.asset_identifiers WHERE kind = 'hardware_uuid' AND value = :v"), {"v": hw}).scalar()
        assert owner_of_hw == original.asset_id                       # the contested identifier stays with the original
        row = c.execute(text("SELECT status, candidate_asset_ids FROM novrsoc.identity_conflicts WHERE id = :i"), {"i": clone.conflict_id}).one()
        assert row.status == "open" and original.asset_id in row.candidate_asset_ids and clone.asset_id in row.candidate_asset_ids
    _run(owner, world.alpha, check)


def test_a_shared_ip_address_never_merges_two_devices(owner, world):
    a = _reg(owner, world.alpha, hardware_uuid=_hw(), wazuh_agent_id="7301", hostname="shared-a", source_ip="10.30.0.5")
    b = _reg(owner, world.alpha, hardware_uuid=_hw(), wazuh_agent_id="7302", hostname="shared-b", source_ip="10.30.0.5")
    assert a.asset_id != b.asset_id and a.conflict_id is None and b.conflict_id is None


def test_the_same_address_in_another_tenant_is_independent(owner, app_engine, world):
    a = _reg(owner, world.alpha, hardware_uuid=_hw(), wazuh_agent_id="7401", source_ip="10.40.0.5")
    b = _reg(owner, world.beta, hardware_uuid=_hw(), wazuh_agent_id="7402", source_ip="10.40.0.5")
    assert a.asset_id != b.asset_id
    for table in ("asset_components", "asset_ip_observations", "asset_component_events", "asset_identifiers"):      # as the API role: RLS applies
        n = _run(app_engine, world.beta, lambda c: c.execute(text(f"SELECT count(*) FROM novrsoc.{table} WHERE asset_id = :a"), {"a": a.asset_id}).scalar())
        assert n == 0, table
    assert _run(app_engine, world.alpha, lambda c: c.execute(text("SELECT count(*) FROM novrsoc.asset_components WHERE asset_id = :a"), {"a": a.asset_id}).scalar()) == 2


def test_heartbeat_authenticates_by_credential_and_tracks_addresses_over_time(owner, world):
    r = _reg(owner, world.alpha, hardware_uuid=_hw(), wazuh_agent_id="7501", source_ip="10.50.0.5")
    h = sha256(r.credential)
    report = {"version": "1.0.0", "components": [{"component": "wazuh", "state": "running", "version": "5.0.0"}],
              "interfaces": [{"name": "eth0", "mac": "aa:bb:cc:00:05:01", "addresses": ["10.50.0.6", "fe80::1"]}]}
    out = _run(owner, world.alpha, lambda c: comp.apply_heartbeat(c, h, report))
    assert out["accepted"] and out["asset_id"] == r.asset_id
    assert not _run(owner, world.alpha, lambda c: comp.apply_heartbeat(c, sha256("not-a-real-credential"), report))["accepted"]
    # DHCP renumbering: the old address stays as history, inactive; both families are recorded
    report["interfaces"][0]["addresses"] = ["10.50.0.77"]
    _run(owner, world.alpha, lambda c: comp.apply_heartbeat(c, h, report))
    rows = _run(owner, world.alpha, lambda c: c.execute(text("SELECT host(address) a, active, family FROM novrsoc.asset_ip_observations WHERE asset_id = :x AND source = 'novragent'"),
                                                       {"x": r.asset_id}).all())
    state = {x.a: x.active for x in rows}
    assert state["10.50.0.77"] is True and state["10.50.0.6"] is False and state["10.50.0.5"] is False
    assert {x.family for x in rows} >= {4, 6}
    assert _run(owner, world.alpha, lambda c: c.execute(text("SELECT count(*) FROM novrsoc.assets WHERE id = :a"), {"a": r.asset_id}).scalar()) == 1


def test_revoked_credential_is_refused_and_recorded(owner, world):
    r = _reg(owner, world.alpha, hardware_uuid=_hw(), wazuh_agent_id="7601")
    assert _run(owner, world.alpha, lambda c: comp.revoke_component(c, r.asset_id, "novragent", actor="admin@test")) == 1
    assert not _run(owner, world.alpha, lambda c: comp.apply_heartbeat(c, sha256(r.credential), {}))["accepted"]
    assert _run(owner, world.alpha, lambda c: c.execute(text("SELECT count(*) FROM novrsoc.asset_component_events WHERE asset_id = :a AND kind = 'revoked'"), {"a": r.asset_id}).scalar()) == 1


def test_coverage_reflects_manager_status_and_never_counts_enrollment_as_assessment(owner, world):
    org = world.gamma
    r = _reg(owner, org, hardware_uuid=_hw(), wazuh_agent_id="7701")
    now = datetime.now(timezone.utc)
    cv = _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now, controller_configured=False))
    assert cv.wazuh.state == "enrollment_pending" and cv.greenbone_agent.state == "no_controller" and cv.overall != "full"
    _run(owner, org, lambda c: comp.apply_wazuh_status(c, "7701", api_status="active", last_keepalive=now))
    cv = _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now, controller_configured=False))
    assert cv.wazuh.current and cv.overall == "partial" and "greenbone_agent" in cv.missing    # healthy Wazuh alone is not full coverage

    ctl = _run(owner, org, lambda c: c.execute(text("""INSERT INTO novrsoc.greenbone_controllers (org_id, name, endpoint_url, enabled)
                                                       VALUES (novrsoc.app_org(), :n, 'https://controller.example.invalid:8443', true) RETURNING id"""),
                                               {"n": f"ctl-{uuid.uuid4().hex[:6]}"}).scalar())
    _run(owner, org, lambda c: comp.upsert_component(c, r.asset_id, "greenbone_agent", external_id="gb-agent-1", controller_id=ctl, status="awaiting_authorization"))
    assert _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now)).greenbone_agent.state == "awaiting_authorization"
    _run(owner, org, lambda c: comp.upsert_component(c, r.asset_id, "greenbone_agent", external_id="gb-agent-1", controller_id=ctl, status="enrolled"))
    assert _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now)).greenbone_agent.state == "assessment_pending"
    _run(owner, org, lambda c: c.execute(text("UPDATE novrsoc.asset_components SET last_report_at = :t, last_seen_at = :t WHERE asset_id = :a AND component = 'greenbone_agent'"),
                                         {"t": now - timedelta(hours=1), "a": r.asset_id}))
    cv = _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now))
    assert cv.greenbone_agent.current and cv.overall == "full"
    _run(owner, org, lambda c: comp.upsert_component(c, r.asset_id, "greenbone_agent", external_id="gb-agent-1", controller_id=ctl, status="disconnected"))
    cv = _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now))
    assert cv.greenbone_agent.state == "disconnected" and cv.overall == "attention"          # healthy Wazuh + disconnected Greenbone is not full


def test_new_tables_enforce_tenant_isolation(owner, app_engine, world):
    assert_tenant_isolation(owner, app_engine, table="novrsoc.greenbone_controllers", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "name": f"c-{uuid.uuid4().hex[:6]}", "endpoint_url": "https://c.example.invalid:8443"},
                            update_set="name = 'tampered'")
    assert_tenant_isolation(owner, app_engine, table="novrsoc.identity_conflicts", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "reason": "r", "source": "test"}, update_set="reason = 'tampered'")


def _controller(owner, org):
    return _run(owner, org, lambda c: c.execute(text("""INSERT INTO novrsoc.greenbone_controllers (org_id, name, endpoint_url, enabled)
                                                        VALUES (novrsoc.app_org(), :n, 'https://controller.example.invalid:8443', true) RETURNING id"""),
                                                {"n": f"ctl-{uuid.uuid4().hex[:8]}"}).scalar())


def _with_local_greenbone(owner, org, host, ip, agent_id):
    r = _reg(owner, org, hardware_uuid=_hw(), wazuh_agent_id=agent_id, hostname=host, source_ip=ip)
    _run(owner, org, lambda c: comp.apply_heartbeat(c, sha256(r.credential), {"components": [{"component": "greenbone_agent", "state": "running", "version": "1.0"}],
                                                                              "interfaces": [{"name": "eth0", "addresses": [ip]}]}))
    return r


def _agent(agent_id, host, ips, *, authorized=True, connected=True):
    return {"controller_agent_uuid": str(uuid.uuid4()), "agent_id": agent_id, "hostname": host, "authorized": authorized, "connected": connected,
            "connection_status": "active" if connected else "inactive", "last_heartbeat": None, "ips": ips, "agent_version": "1.2.3"}


def test_greenbone_agent_links_only_on_hostname_plus_address_with_a_single_candidate(owner, world):
    org = world.alpha
    ctl = _controller(owner, org)
    r = _with_local_greenbone(owner, org, "gbhost1", "10.61.0.5", "7801")
    out = _run(owner, org, lambda c: comp.ingest_controller_agents(c, ctl, [_agent("GB-1", "GBHOST1", ["10.61.0.5"], authorized=False, connected=False)]))
    assert out["linked"] == 1 and out["awaiting_authorization"] == 1 and out["conflicts_opened"] == 0
    cv = _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id))
    assert cv.greenbone_agent.state == "awaiting_authorization"
    out = _run(owner, org, lambda c: comp.ingest_controller_agents(c, ctl, [_agent("GB-1", "GBHOST1", ["10.61.0.5"])]))
    assert out["linked"] == 0 and out["updated"] == 1                                    # already linked: updated, not linked again
    cv = _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id))
    assert cv.greenbone_agent.state == "assessment_pending" and cv.overall != "full"       # enrollment without a report is not coverage
    assert _run(owner, org, lambda c: c.execute(text("SELECT asset_id FROM novrsoc.asset_identifiers WHERE kind = 'greenbone_agent' AND value = 'GB-1'")).scalar()) == r.asset_id


def test_unmatched_or_ambiguous_greenbone_agents_stay_unlinked_and_open_a_conflict(owner, world):
    org = world.alpha
    ctl = _controller(owner, org)
    _with_local_greenbone(owner, org, "gbhost2", "10.62.0.5", "7811")
    out = _run(owner, org, lambda c: comp.ingest_controller_agents(c, ctl, [_agent("GB-2", "gbhost2", ["10.62.0.99"])]))      # hostname alone
    assert out["linked"] == 0 and out["unlinked"] == 1 and out["conflicts_opened"] == 1
    out = _run(owner, org, lambda c: comp.ingest_controller_agents(c, ctl, [_agent("GB-3", "unknown-host", ["10.62.0.5"])]))   # address alone
    assert out["linked"] == 0 and out["unlinked"] == 1
    again = _run(owner, org, lambda c: comp.ingest_controller_agents(c, ctl, [_agent("GB-2", "gbhost2", ["10.62.0.99"])]))
    assert again["conflicts_opened"] == 0                                                 # the open conflict is not duplicated
    _with_local_greenbone(owner, org, "gbdup", "10.63.0.5", "7821")
    _with_local_greenbone(owner, org, "gbdup", "10.63.0.5", "7822")
    out = _run(owner, org, lambda c: comp.ingest_controller_agents(c, ctl, [_agent("GB-4", "gbdup", ["10.63.0.5"])]))
    assert out["linked"] == 0 and out["conflicts_opened"] == 1                            # two candidates: never guessed


def test_cross_tenant_controller_agents_never_link(owner, app_engine, world):
    ctl_b = _controller(owner, world.beta)
    r = _with_local_greenbone(owner, world.alpha, "gbtenant", "10.64.0.5", "7831")
    out = _run(app_engine, world.beta, lambda c: comp.ingest_controller_agents(c, ctl_b, [_agent("GB-5", "gbtenant", ["10.64.0.5"])]))   # RLS applies
    assert out["linked"] == 0 and out["unlinked"] == 1
    assert _run(owner, world.alpha, lambda c: c.execute(text("SELECT external_id FROM novrsoc.asset_components WHERE asset_id = :a AND component = 'greenbone_agent'"),
                                                        {"a": r.asset_id}).scalar()) is None


# ------------------------------------------------------------------ Wazuh status reconciliation (the manager's own status reaches the portal)

def _sync_with(monkeypatch, owner, org, settings, agents=None, raises=None, state="connected"):
    """Run the real sync_wazuh against a stub manager that reports exactly `agents` (or fails)."""
    from app.connectors import registry
    from app.connectors.base import ConnectorUnavailable
    from app.modules.assets import sync_wazuh
    from novrsoc_contracts.v1.endpoints import ConnectorState

    class Src:
        def list_agents(self, scope):
            if raises:
                raise ConnectorUnavailable("manager unreachable")
            return agents

        def raw_agent(self, agent_id):
            return {}

    monkeypatch.setattr(registry, "wazuh", lambda s: Src())
    monkeypatch.setattr(registry, "wazuh_states", lambda s: [ConnectorState(connector="wazuh_manager", state=state, detail="test"),
                                                             ConnectorState(connector="wazuh_indexer", state=state, detail="test")])
    return _run(owner, org, lambda c: sync_wazuh(c, settings, org, "test"))


def _wz(agent_id, name, status, keepalive, version="4.14.7"):
    from app.connectors.wazuh import WazuhAgent
    return WazuhAgent(agent_id=agent_id, name=name, groups=("g",), status=status, os_platform="windows", os_version="11", agent_version=version,
                      last_keepalive_at=keepalive)


def test_wazuh_sync_applies_the_managers_status_and_keepalive_to_the_portal(owner, world, fixture_settings, monkeypatch):
    org = world.gamma
    now = datetime.now(timezone.utc)
    ids = [str(uuid.uuid4().int % 900000 + 100000) for _ in range(5)]
    regs = [_reg(owner, org, hardware_uuid=_hw(), wazuh_agent_id=i, hostname=f"sync-{n}") for n, i in enumerate(ids)]
    cov = lambda r: _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now, controller_configured=False)).wazuh  # noqa: E731

    assert all(cov(r).state == "enrollment_pending" for r in regs)                  # registered is not connected
    listing = [_wz(ids[0], "sync-0", "active", now), _wz(ids[1], "sync-1", "never_connected", None), _wz(ids[2], "sync-2", "disconnected", now - timedelta(hours=3)),
               _wz(ids[3], "sync-3", "something-new", now)]                     # ids[4] is not listed by the manager at all
    run = _sync_with(monkeypatch, owner, org, fixture_settings, listing)
    assert run.outcome == "completed"
    assert cov(regs[0]).state == "current" and cov(regs[0]).last_evidence_at is not None      # the manager says active with a fresh keep-alive
    assert cov(regs[1]).state == "enrollment_pending"                                  # still never connected, truthfully
    assert cov(regs[2]).state == "disconnected"
    assert cov(regs[3]).state == "failed" and "does not recognise" in cov(regs[3]).reason
    assert cov(regs[4]).state == "failed" and "no record" in cov(regs[4]).reason       # the manager has no record: never kept healthy

    # the component's recorded version and history follow the manager
    row = _run(owner, org, lambda c: c.execute(text("SELECT version, status, last_error_code FROM novrsoc.asset_components WHERE asset_id = :a AND component = 'wazuh'"),
                                               {"a": regs[0].asset_id}).first())
    assert row.version == "4.14.7" and row.status == "enrolled" and row.last_error_code == ""
    ev = _run(owner, org, lambda c: c.execute(text("SELECT count(*) FROM novrsoc.asset_component_events WHERE asset_id = :a AND kind = 'health_changed'"),
                                              {"a": regs[0].asset_id}).scalar())
    assert ev >= 1

    # the agent connects later: the next sync moves it out of never_connected; a stale keep-alive on an "active" agent is reported as stale
    run = _sync_with(monkeypatch, owner, org, fixture_settings, [_wz(ids[1], "sync-1", "active", now), _wz(ids[0], "sync-0", "active", now - timedelta(hours=5))])
    assert cov(regs[1]).state == "current"
    assert cov(regs[0]).state == "stale"


def test_a_manager_failure_never_marks_agents_healthy_or_failed(owner, world, fixture_settings, monkeypatch):
    org = world.gamma
    now = datetime.now(timezone.utc)
    i = str(uuid.uuid4().int % 900000 + 100000)
    r = _reg(owner, org, hardware_uuid=_hw(), wazuh_agent_id=i, hostname="sync-err")
    cov = lambda: _run(owner, org, lambda c: comp.coverage_for_asset(c, r.asset_id, now=now, controller_configured=False)).wazuh  # noqa: E731
    _sync_with(monkeypatch, owner, org, fixture_settings, [_wz(i, "sync-err", "active", now)])
    assert cov().state == "current"
    run = _sync_with(monkeypatch, owner, org, fixture_settings, raises=True)
    assert run.outcome == "source_unavailable"
    assert cov().state == "current"                                                   # unchanged: an outage is not evidence about the agent
    run = _sync_with(monkeypatch, owner, org, fixture_settings, [], state="unavailable")
    assert run.outcome == "source_unavailable" and cov().state == "current"          # an unavailable manager never marks agents missing


def test_the_sync_updates_only_the_organizations_own_components(owner, world, fixture_settings, monkeypatch):
    now = datetime.now(timezone.utc)
    i = str(uuid.uuid4().int % 900000 + 100000)
    mine = _reg(owner, world.gamma, hardware_uuid=_hw(), wazuh_agent_id=i, hostname="iso-a")
    other = _reg(owner, world.alpha, hardware_uuid=_hw(), wazuh_agent_id=str(int(i) + 1), hostname="iso-b")
    _sync_with(monkeypatch, owner, world.gamma, fixture_settings, [_wz(i, "iso-a", "active", now)])
    st = lambda org, r: _run(owner, org, lambda c: c.execute(text("SELECT status FROM novrsoc.asset_components WHERE asset_id = :a AND component = 'wazuh'"),  # noqa: E731
                                                              {"a": r.asset_id}).scalar())
    assert st(world.gamma, mine) == "enrolled"
    assert st(world.alpha, other) == "enrollment_pending"          # another organization's component is untouched (and invisible to this sync)
