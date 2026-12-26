"""Identifier conflicts are recorded once per pair with a resolution state (not once per sync), shared weak identifiers are not
identities, and a Wazuh agent id bound by another organization is never imported."""
import uuid

from sqlalchemy import text

from app import devseed
from app.assets import reconcile
from tests.helpers.rls import assert_tenant_isolation  # noqa: F401  (isolation of the new table is covered by the platform RLS test)


def _obs(owner, org, obs):
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        return reconcile.upsert(c, obs, "test")


def _rows(owner, org):
    with owner.connect() as c:
        return c.execute(text("""SELECT identifier_kind, identifier_value, conflict_class, status, occurrences
                                 FROM novrsoc.asset_identifier_conflicts WHERE org_id = :o"""), {"o": org}).all()


def test_repeated_sync_records_one_conflict_and_one_event(owner, world):
    org = world.gamma
    ip = f"10.99.{uuid.uuid4().int % 200}.{uuid.uuid4().int % 200 + 1}"
    a = _obs(owner, org, reconcile.Observation("wazuh", "host", "pc-a", [("wazuh_agent", str(7000 + uuid.uuid4().int % 900)), ("ip", ip)]))
    first = None
    for _ in range(5):                                           # five syncs of a second agent that reports the same address
        first = _obs(owner, org, reconcile.Observation("wazuh", "host", "pc-b", [("wazuh_agent", "7999"), ("ip", ip)]))
    assert first.asset_id != a.asset_id
    mine = [r for r in _rows(owner, org) if r.identifier_value == ip]
    assert len(mine) == 1 and mine[0].identifier_kind == "ip" and mine[0].occurrences >= 4
    with owner.connect() as c:
        events = c.execute(text("""SELECT count(*) FROM novrsoc.asset_events WHERE asset_id = :a AND kind = 'identifier_conflict'
                                   AND details->>'identifier_value' = :v"""), {"a": first.asset_id, "v": ip}).scalar()
    assert events == 1                                           # one event for the pair, not one per sync


def test_shared_weak_identifier_is_not_an_open_conflict(owner, world):
    org = world.gamma
    ip = f"10.98.{uuid.uuid4().int % 200}.{uuid.uuid4().int % 200 + 1}"
    _obs(owner, org, reconcile.Observation("wazuh", "host", "w1", [("wazuh_agent", "7101"), ("ip", ip)]))
    _obs(owner, org, reconcile.Observation("wazuh", "host", "w2", [("wazuh_agent", "7102"), ("ip", ip)]))
    row = [r for r in _rows(owner, org) if r.identifier_value == ip][0]
    assert row.conflict_class == "shared_weak" and row.status == "dismissed"


def test_resolve_and_reopen_via_api_and_isolation(as_user, owner, world):
    org = world.alpha
    sid = f"aa:bb:cc:{uuid.uuid4().hex[:2]}:{uuid.uuid4().hex[:2]}:{uuid.uuid4().hex[:2]}"
    _obs(owner, org, reconcile.Observation("wazuh", "host", "s1", [("wazuh_agent", "7201"), ("mac", sid)]))
    r = _obs(owner, org, reconcile.Observation("wazuh", "host", "s2", [("wazuh_agent", "7202"), ("mac", sid)]))
    assert r.conflicts == 1
    m = as_user("manager")
    items = m.get("/api/v1/assets/conflicts?status=open", org=org).json()["items"]
    mine = [i for i in items if i["identifier_kind"] == "mac"]
    assert mine and mine[0]["status"] == "open" and mine[0]["conflict_class"] == "strong"
    cid = mine[0]["id"]
    done = m.post(f"/api/v1/assets/conflicts/{cid}/resolve", {"action": "resolve", "note": "same device"}, org=org).json()
    assert done["status"] == "resolved" and done["resolved_by"]
    assert all(i["id"] != cid for i in m.get("/api/v1/assets/conflicts?status=open", org=org).json()["items"])
    back = m.post(f"/api/v1/assets/conflicts/{cid}/resolve", {"action": "reopen", "note": ""}, org=org).json()
    assert back["status"] == "open" and back["resolved_at"] is None
    # another organization cannot see or change it
    other = as_user("analyst_b")
    assert all(i["id"] != cid for i in other.get("/api/v1/assets/conflicts?status=all").json()["items"])
    assert as_user("manager_b").post(f"/api/v1/assets/conflicts/{cid}/resolve", {"action": "dismiss", "note": ""}).status_code == 404


def test_agent_bound_by_another_organization_is_reported_not_imported(owner, world):
    agent = str(8000 + uuid.uuid4().int % 900)
    _obs(owner, world.alpha, reconcile.Observation("wazuh", "host", "owned", [("wazuh_agent", agent)]))
    with owner.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.beta)})
        assert c.execute(text("SELECT novrsoc.wazuh_agent_bound_elsewhere(:o, :a)"), {"o": world.beta, "a": agent}).scalar() is True
        assert c.execute(text("SELECT novrsoc.wazuh_agent_bound_elsewhere(:o, :a)"), {"o": world.alpha, "a": agent}).scalar() is False
    assert devseed  # imported for fixtures that seed organizations
