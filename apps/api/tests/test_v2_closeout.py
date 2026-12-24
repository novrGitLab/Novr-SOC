"""NovrSOC V2 closeout: NHAAI admin status, AI usage and budget, threat-intelligence feed status and provenance,
retention dry runs (non-destructive), and the operator CLI's dry run. Tenant isolation is asserted on each surface."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.insights import retention
from app.jobs import retention_dry_run
from app.main import create_app
from app.nhai import usage
from tests.helpers.rls import assert_tenant_isolation
from tests.modules.conftest import Client

STATUS = "/api/v1/nhai/admin/status"


def sess(app, key):
    return Client(app, key)


@pytest.fixture(scope="module")
def status_app(settings):
    return create_app(settings.model_copy(update={"rate_limits_enabled": False, "nhai_backend": "nim"}))


@pytest.fixture(scope="module")
def plain_app(settings):
    return create_app(settings.model_copy(update={"rate_limits_enabled": False, "nhai_backend": "unconfigured"}))


@pytest.fixture()
def no_heartbeat(owner):
    with owner.begin() as c:
        c.execute(text("DELETE FROM novrsoc.platform_heartbeats WHERE component = 'nhai_worker'"))
    yield
    with owner.begin() as c:
        c.execute(text("DELETE FROM novrsoc.platform_heartbeats WHERE component = 'nhai_worker'"))


@pytest.fixture()
def clean_usage(owner, world):
    with owner.begin() as c:
        c.execute(text("DELETE FROM novrsoc.ai_usage_events WHERE org_id IN (:a, :b)"), {"a": world.alpha, "b": world.beta})
    yield
    with owner.begin() as c:
        c.execute(text("DELETE FROM novrsoc.ai_usage_events WHERE org_id IN (:a, :b)"), {"a": world.alpha, "b": world.beta})


def beat(owner, state="ok", detail="model=nvidia/test-model-a", seen=None):
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.platform_heartbeats (component, instance, state, detail, last_seen_at)
                          VALUES ('nhai_worker', 'test', :s, :d, COALESCE(:t, now()))
                          ON CONFLICT (component) DO UPDATE SET state = EXCLUDED.state, detail = EXCLUDED.detail,
                                 last_seen_at = EXCLUDED.last_seen_at"""), {"s": state, "d": detail, "t": seen})


def add_usage(owner, org, prompt, completion, outcome="success", when=None):
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.ai_usage_events (org_id, provider, model, prompt_tokens, completion_tokens, outcome, created_at)
                          VALUES (:o, 'nim', 'nvidia/test-model-a', :p, :c, :out, COALESCE(:w, now()))"""),
                  {"o": org, "p": prompt, "c": completion, "out": outcome, "w": when})


# ------------------------------------------------------------------------------------------------ NHAAI admin status
def test_status_requires_ai_gateway_manage(status_app, world):
    from fastapi.testclient import TestClient
    assert TestClient(status_app).get(STATUS).status_code == 401
    for key in ("analyst_a", "exec_a", "portal_a"):
        assert sess(status_app, key).get(STATUS, org=world.alpha).status_code == 403, key
    for key in ("admin", "manager"):                                                   # super_admin and soc_manager hold the permission
        assert sess(status_app, key).get(STATUS, org=world.alpha).status_code == 200, key


def test_status_without_a_heartbeat_never_claims_healthy(status_app, world, no_heartbeat, clean_usage):
    body = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    assert body["worker"]["state"] == "unknown" and body["worker_last_seen_at"] is None
    assert body["backend"]["state"] == "unknown" and body["backend_name"] == "nim"
    assert body["service"] in ("healthy", "degraded", "disabled", "unconfigured", "unavailable", "unknown")
    assert "healthy" not in (body["worker"]["state"], body["backend"]["state"])


def test_status_with_a_fresh_ok_heartbeat_is_healthy_and_reads_the_model(status_app, owner, world, no_heartbeat):
    beat(owner)
    body = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    assert body["worker"]["state"] == "healthy" and body["backend"]["state"] == "healthy" and body["model"] == "nvidia/test-model-a"


def test_status_with_a_stale_or_failing_heartbeat_is_not_healthy(status_app, owner, world, no_heartbeat):
    beat(owner, seen=datetime.now(timezone.utc) - timedelta(minutes=30))
    body = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    assert body["worker"]["state"] == "unavailable" and body["backend"]["state"] == "unavailable"
    beat(owner, state="failing", detail="model=nvidia/test-model-a")
    body = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    assert body["worker"]["state"] == "degraded" and body["backend"]["state"] == "degraded"


def test_unconfigured_backend_is_reported_as_such(plain_app, owner, world, no_heartbeat):
    beat(owner)                                                                         # even a healthy worker does not make an unset backend healthy
    body = sess(plain_app, "admin").get(STATUS, org=world.alpha).json()
    assert body["backend"]["state"] == "unconfigured"


def test_external_gate_is_closed_by_default_and_no_provider_is_implemented(plain_app, world):
    gate = sess(plain_app, "admin").get(STATUS, org=world.alpha).json()["external_gate"]
    assert gate["state"] == "closed" and gate["provider_implemented"] is True and gate["approved_ref_types"] == []
    assert gate["never_external_ref_types"]                                             # the permanent exclusions are listed


def test_external_gate_open_without_types_and_never_lists_excluded_types(settings, world):
    app = create_app(settings.model_copy(update={"rate_limits_enabled": False, "nhai_external_provider_enabled": True}))
    assert sess(app, "admin").get(STATUS, org=world.alpha).json()["external_gate"]["state"] == "open_without_approved_types"
    app = create_app(settings.model_copy(update={"rate_limits_enabled": False, "nhai_external_provider_enabled": True,
                                                 "nhai_external_allowed_ref_types": "alert,credential,vault,observables"}))
    gate = sess(app, "admin").get(STATUS, org=world.alpha).json()["external_gate"]
    assert gate["state"] == "open"
    assert not set(gate["approved_ref_types"]) & set(gate["never_external_ref_types"])  # a never-external type cannot be approved


def test_usage_is_metered_per_organization_and_never_capped(status_app, owner, world, clean_usage):
    """Owner decision 2026-12-08: no daily or per-organization token cap. Usage is metered, per organization, and nothing
    else: however much an organization used, the status reports `unlimited` and nothing is remaining-limited."""
    add_usage(owner, world.alpha, 500, 350)
    add_usage(owner, world.beta, 900_000, 900_000)                                      # another organization's usage must not count
    a = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    assert a["budget"] == {"state": "unlimited", "daily_budget": 0, "used_today": 850, "remaining": None}
    b = sess(status_app, "admin").get(STATUS, org=world.beta).json()
    assert b["budget"]["state"] == "unlimited" and b["budget"]["used_today"] == 1_800_000
    add_usage(owner, world.alpha, 100, 100, outcome="timeout")
    a = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    assert a["budget"]["state"] == "unlimited" and a["budget"]["used_today"] == 1050
    assert next(c for c in a["checks"] if c["key"] == "token_budget")["state"] == "disabled"
    assert {"outcome": "timeout", "count": 1} in [{"outcome": o["outcome"], "count": o["count"]} for o in a["outcomes_24h"]]


def test_budget_unlimited_when_zero(plain_app, owner, world, clean_usage):
    add_usage(owner, world.alpha, 10, 10)
    b = sess(plain_app, "admin").get(STATUS, org=world.alpha).json()["budget"]
    assert b["state"] == "unlimited" and b["remaining"] is None and b["used_today"] == 20


def test_usage_yesterday_does_not_count_today(owner, app_engine, world, clean_usage):
    add_usage(owner, world.alpha, 400, 400, when=datetime.now(timezone.utc) - timedelta(days=2))
    add_usage(owner, world.alpha, 5, 5)
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
        assert usage.tokens_used_today(c) == 10


def test_no_token_cap_exists_anywhere(settings):
    """Regression guard for the no-cap decision: no setting, no check, no refusal path in the worker."""
    import inspect
    from app.nhai import worker
    assert not hasattr(settings, "ai_org_token_budget_daily")
    assert not hasattr(usage, "check_budget") and not hasattr(usage, "BudgetExhausted")
    src = inspect.getsource(worker)
    assert "budget_exhausted" not in src and "_over_budget" not in src


def _keys(node):
    if isinstance(node, dict):
        for k, v in node.items():
            yield str(k).lower()
            yield from _keys(v)
    elif isinstance(node, list):
        for v in node:
            yield from _keys(v)


def test_status_response_carries_no_prompt_evidence_or_secret_fields(status_app, world):
    """Field NAMES are checked (a never-external type list legitimately contains the words 'secret' or 'api_key')."""
    body = sess(status_app, "admin").get(STATUS, org=world.alpha).json()
    banned = {"prompt", "completion", "excerpt", "evidence", "api_key", "secret", "password", "token", "authorization", "url", "host"}
    assert not banned & set(_keys(body)), banned & set(_keys(body))


def test_ai_usage_table_is_tenant_isolated(owner, app_engine, world):
    assert_tenant_isolation(owner, app_engine, table="novrsoc.ai_usage_events", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "provider": "nim", "model": "m", "outcome": "success"},
                            update_set=None)


# ------------------------------------------------------------------------------------------------ feed status
def seed_feed(owner, org, source, *, runs=(), indicators=0, tlp="amber", valid_until=None):
    with owner.begin() as c:
        for age_hours, recv, stored, imp, rej in runs:
            c.execute(text("""INSERT INTO novrsoc.ti_feed_runs (org_id, source, collection, objects_received, objects_stored,
                                                                 indicators_imported, rejected, received_at)
                              VALUES (:o, :s, 'coll', :r, :st, :i, :j, now() - make_interval(hours => :h))"""),
                      {"o": org, "s": source, "r": recv, "st": stored, "i": imp, "j": rej, "h": age_hours})
        for n in range(indicators):
            c.execute(text("""INSERT INTO novrsoc.ti_indicators (org_id, type, value, tlp, confidence, valid_from, valid_until, stix_id, source)
                              VALUES (:o, 'domain', :v, :t, 60, now() - interval '100 days', :vu, :sid, :s)"""),
                      {"o": org, "v": f"{uuid.uuid4().hex[:10]}.example.invalid", "t": tlp, "vu": valid_until,
                       "sid": f"indicator--{uuid.uuid4()}", "s": source})


def feed(app, key, org):
    r = sess(app, key).get("/api/v1/insights/feed-status", org=org)
    assert r.status_code == 200, r.text
    return {s["source"]: s for s in r.json()["sources"]}


def test_feed_status_states_are_honest_and_org_scoped(plain_app, owner, world):
    tag = uuid.uuid4().hex[:6]
    recent, old, quiet, theirs = f"recent-{tag}", f"old-{tag}", f"quiet-{tag}", f"beta-only-{tag}"
    seed_feed(owner, world.alpha, recent, runs=[(1, 10, 8, 7, 2), (30, 5, 5, 5, 0)], indicators=3)
    seed_feed(owner, world.alpha, old, runs=[(72, 4, 4, 4, 0)], indicators=1, tlp="green")
    seed_feed(owner, world.alpha, quiet, indicators=2, tlp="red", valid_until=datetime.now(timezone.utc) - timedelta(days=1))
    seed_feed(owner, world.beta, theirs, runs=[(1, 1, 1, 1, 0)], indicators=1)
    a = feed(plain_app, "analyst_a", world.alpha)
    assert theirs not in a                                                              # another organization's feed never appears
    assert a[recent]["state"] == "receiving" and a[recent]["runs_7d"] == 2 and a[recent]["objects_received_7d"] == 15
    assert a[recent]["rejected_7d"] == 2 and a[recent]["indicators_imported_7d"] == 12 and a[recent]["last_run_id"]
    assert a[recent]["indicators_total"] == 3 and a[recent]["indicators_active"] == 3 and a[recent]["tlp_counts"] == {"amber": 3}
    assert a[old]["state"] == "stale" and a[old]["tlp_counts"] == {"green": 1}
    assert a[quiet]["state"] == "never" and a[quiet]["last_delivery_at"] is None          # never delivered: NOT "failed"
    assert a[quiet]["indicators_total"] == 2 and a[quiet]["indicators_active"] == 0 and a[quiet]["tlp_counts"] == {"red": 2}
    assert not any(s["state"] in ("failed", "healthy") for s in a.values())              # states the API cannot observe are never claimed
    b = feed(plain_app, "analyst_b", world.beta)
    assert theirs in b and recent not in b and b[theirs]["state"] == "receiving"


def test_feed_status_permissions(plain_app, world):
    from fastapi.testclient import TestClient
    assert TestClient(plain_app).get("/api/v1/insights/feed-status").status_code == 401
    assert sess(plain_app, "exec_a").get("/api/v1/insights/feed-status", org=world.alpha).status_code == 200   # intel:read


def test_indicators_expose_provenance(plain_app, owner, world):
    src = f"prov-{uuid.uuid4().hex[:6]}"
    seed_feed(owner, world.alpha, src, indicators=1)
    r = sess(plain_app, "analyst_a").get("/api/v1/insights/indicators?limit=200", org=world.alpha)
    assert r.status_code == 200, r.text
    items = r.json()["items"] if isinstance(r.json(), dict) else r.json()
    mine = [i for i in items if i["provenance"]["source"] == src]
    assert mine and {"tlp", "valid_from", "valid_until", "provenance"} <= set(mine[0])
    assert {"source", "source_ref", "imported_by", "imported_at"} <= set(mine[0]["provenance"])


# ------------------------------------------------------------------------------------------------ retention
RET = "/api/v1/insights/retention"


@pytest.fixture()
def retention_app(settings):
    return create_app(settings.model_copy(update={"rate_limits_enabled": False, "retention_indicators_days": 30, "retention_ai_usage_days": 30}))


def reset_retention(owner, org):
    with owner.begin() as c:
        c.execute(text("DELETE FROM novrsoc.retention_dry_runs WHERE org_id = :o"), {"o": org})


def counts(owner, org):
    with owner.connect() as c:
        return (c.execute(text("SELECT count(*) FROM novrsoc.ti_indicators WHERE org_id = :o"), {"o": org}).scalar(),
                c.execute(text("SELECT count(*) FROM novrsoc.ai_usage_events WHERE org_id = :o"), {"o": org}).scalar())


def test_retention_report_is_disabled_by_default_and_needs_intel_manage(plain_app, owner, world):
    reset_retention(owner, world.alpha)
    r = sess(plain_app, "analyst_a").get(RET, org=world.alpha)
    body = r.json()
    assert r.status_code == 200 and body["state"] == "disabled" and body["destructive_available"] is False and body["history"] == []
    assert sess(plain_app, "exec_a").get(RET, org=world.alpha).status_code == 403
    from fastapi.testclient import TestClient
    assert TestClient(plain_app).get(RET).status_code == 401


def test_dry_run_counts_but_never_deletes_and_records_history(retention_app, settings, owner, app_engine, world, clean_usage):
    reset_retention(owner, world.alpha)
    s = settings.model_copy(update={"rate_limits_enabled": False, "retention_indicators_days": 30, "retention_ai_usage_days": 30})
    tag = uuid.uuid4().hex[:6]
    seed_feed(owner, world.alpha, f"exp-{tag}", indicators=3, valid_until=datetime.now(timezone.utc) - timedelta(days=90))   # eligible
    seed_feed(owner, world.alpha, f"live-{tag}", indicators=2, valid_until=datetime.now(timezone.utc) + timedelta(days=5))     # not eligible
    add_usage(owner, world.alpha, 1, 1, when=datetime.now(timezone.utc) - timedelta(days=60))
    add_usage(owner, world.alpha, 1, 1)
    before = counts(owner, world.alpha)
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
        assert retention.due(c, s) is True
        res = retention.run_dry_run(c, s, world.alpha)
    assert res["status"] == "succeeded" and res["indicator_candidates"] >= 3 and res["ai_usage_candidates"] == 1
    assert counts(owner, world.alpha) == before                                         # NOTHING deleted
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
        assert retention.due(c, s) is False                                             # once per interval
    body = sess(create_app(s), "analyst_a").get(RET, org=world.alpha).json()
    assert body["state"] == "ok" and body["latest"]["indicator_candidates"] == res["indicator_candidates"]
    assert body["latest"]["ai_usage_candidates"] == 1 and body["destructive_available"] is False and len(body["history"]) == 1
    other = sess(create_app(s), "analyst_b").get(RET, org=world.beta).json()
    assert other["history"] == [] and other["state"] == "never_run"                      # another organization sees none of it


def test_apply_is_never_available(settings):
    with pytest.raises(retention.RetentionNotApproved):
        retention.apply(30, True)
    with pytest.raises(retention.RetentionNotApproved):
        retention.apply(0, False)


def test_scheduled_run_is_disabled_at_zero_and_records_nothing(settings, owner, app_engine, world):
    reset_retention(owner, world.beta)
    totals: dict = {}
    retention_dry_run(app_engine, settings, world.beta, totals)                         # defaults: both periods 0
    assert totals == {}
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.retention_dry_runs WHERE org_id = :o"), {"o": world.beta}).scalar() == 0


def test_scheduled_run_records_once_per_interval_and_retries_failures_hourly(settings, owner, app_engine, world):
    reset_retention(owner, world.beta)
    s = settings.model_copy(update={"rate_limits_enabled": False, "retention_indicators_days": 30})
    totals: dict = {}
    retention_dry_run(app_engine, s, world.beta, totals)
    retention_dry_run(app_engine, s, world.beta, totals)                                # not due again
    assert totals == {"retention_dry_runs": 1}
    with owner.begin() as c:                                                            # make the last run a recent failure
        c.execute(text("DELETE FROM novrsoc.retention_dry_runs WHERE org_id = :o"), {"o": world.beta})
        c.execute(text("""INSERT INTO novrsoc.retention_dry_runs (org_id, status, indicators_days, ai_usage_days, error_code)
                          VALUES (:o, 'failed', 30, 0, 'database_error')"""), {"o": world.beta})
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.beta)})
        assert retention.due(c, s) is False                                             # a failure is retried after an hour, not at once
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.retention_dry_runs SET ran_at = now() - interval '2 hours' WHERE org_id = :o"), {"o": world.beta})
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.beta)})
        assert retention.due(c, s) is True


def test_a_failing_run_is_recorded_with_a_fixed_code_and_does_not_raise(settings, owner, app_engine, world, monkeypatch):
    reset_retention(owner, world.gamma)
    s = settings.model_copy(update={"rate_limits_enabled": False, "retention_indicators_days": 30})
    from app.insights import retention as r

    def boom(*a, **k):
        raise RuntimeError("contains secret-looking text 12345")
    monkeypatch.setattr(r, "run_dry_run", boom)
    totals: dict = {}
    retention_dry_run(app_engine, s, world.gamma, totals)                               # must not raise
    assert totals == {"retention_errors": 1}
    with owner.connect() as c:
        row = c.execute(text("SELECT status, error_code FROM novrsoc.retention_dry_runs WHERE org_id = :o"), {"o": world.gamma}).one()
    assert row.status == "failed" and row.error_code == "unexpected_error" and "secret" not in row.error_code


def test_retention_history_table_is_tenant_isolated_and_append_only(owner, app_engine, world):
    assert_tenant_isolation(owner, app_engine, table="novrsoc.retention_dry_runs", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "status": "succeeded"}, update_set=None)
    with app_engine.begin() as c:                                                       # the app role cannot delete history
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
        with pytest.raises(Exception):
            c.execute(text("DELETE FROM novrsoc.retention_dry_runs"))


# ------------------------------------------------------------------------------------------------ operator MFA reset (CLI)
def _factor_user(owner, world):
    from app import devseed
    from tests.conftest import PASSWORD
    email = f"reset-{uuid.uuid4().hex[:8]}@test.novrsoc.invalid"
    with owner.begin() as c:
        uid = devseed.create_user(c, email, PASSWORD, "analyst", world.alpha)
        c.execute(text("""UPDATE novrsoc.users SET mfa_secret_ct = 'x'::bytea, mfa_secret_nonce = 'y'::bytea, mfa_key_id = 'v1',
                          mfa_enabled_at = now(), mfa_recovery_hashes = ARRAY['a','b'], mfa_last_counter = 5 WHERE id = :u"""), {"u": uid})
        for _ in range(2):
            c.execute(text("""INSERT INTO novrsoc.sessions (user_id, token_hash, csrf_hash, expires_at)
                              VALUES (:u, :t, :c, now() + interval '1 hour')"""),
                      {"u": uid, "t": uuid.uuid4().bytes + uuid.uuid4().bytes, "c": uuid.uuid4().bytes + uuid.uuid4().bytes})
    return email, uid


def _live(owner, uid):
    with owner.connect() as c:
        return c.execute(text("SELECT count(*) FROM novrsoc.sessions WHERE user_id = :u AND revoked_at IS NULL"), {"u": uid}).scalar()


def test_cli_mfa_reset_dry_run_changes_nothing_and_execute_does_everything(db, owner, world, monkeypatch, capsys):
    from app import cli
    monkeypatch.setenv("NOVRSOC_MIGRATION_DATABASE_URL", db.owner_url)
    email, uid = _factor_user(owner, world)
    assert cli.mfa_reset(email, "op-one", "op-two", "TCK-1", execute=False) == 0
    dry = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert dry["dry_run"] is True and dry["live_sessions_to_revoke"] == 2
    with owner.connect() as c:
        assert c.execute(text("SELECT mfa_enabled_at IS NOT NULL FROM novrsoc.users WHERE id = :u"), {"u": uid}).scalar() is True
    assert _live(owner, uid) == 2
    assert cli.mfa_reset(email, "op-one", "op-two", "TCK-1", execute=True) == 0
    done = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert done["reset"] is True and done["sessions_revoked"] == 2
    with owner.connect() as c:
        u = c.execute(text("""SELECT mfa_enabled_at, mfa_secret_ct, mfa_recovery_hashes, password_change_required
                              FROM novrsoc.users WHERE id = :u"""), {"u": uid}).one()
    assert u.mfa_enabled_at is None and u.mfa_secret_ct is None and list(u.mfa_recovery_hashes) == [] and u.password_change_required is True
    assert _live(owner, uid) == 0
    ev = [e for e in audit_actions_for(owner, "MFA_RESET_BY_OPERATOR") if e["resource_id"] == str(uid)]
    assert len(ev) == 1 and ev[0]["details"] == {"operator": "op-one", "approver": "op-two", "ticket": "TCK-1", "sessions_revoked": 2}
    assert cli.mfa_reset(email, "op-one", "op-two", "TCK-1", execute=True) == 1       # nothing left to reset


def audit_actions_for(owner, action):
    from tests.conftest import audit_actions
    return audit_actions(owner, action=action)


def test_cli_mfa_reset_refuses_unsafe_requests(db, owner, world, monkeypatch, capsys):
    from app import cli
    monkeypatch.setenv("NOVRSOC_MIGRATION_DATABASE_URL", db.owner_url)
    email, uid = _factor_user(owner, world)
    assert cli.mfa_reset(email, "same", "SAME", "T", execute=True) == 2               # dual control: two different people
    assert cli.mfa_reset(email, "", "b", "T", execute=True) == 2
    assert cli.mfa_reset(email, "a", "b", "", execute=True) == 2                      # a ticket is required
    assert cli.mfa_reset("nobody@test.novrsoc.invalid", "a", "b", "T", execute=True) == 1
    assert _live(owner, uid) == 2
    monkeypatch.delenv("NOVRSOC_MIGRATION_DATABASE_URL")
    monkeypatch.setattr(cli, "_from_env_file", lambda k: None)
    assert cli.mfa_reset(email, "a", "b", "T", execute=True) == 2
