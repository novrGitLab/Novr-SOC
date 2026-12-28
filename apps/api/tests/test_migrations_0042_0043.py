"""Migrations 0042 (VLM core) and 0043 (backend completion): upgrade, downgrade, re-upgrade, idempotent head, object inventory, function
privileges and tenant isolation of every new table. Runs on a throwaway database inside the disposable local cluster."""
import secrets
import uuid

import pytest
from alembic import command
from sqlalchemy import create_engine, text

from app import devseed
from tests.conftest import _with_db, alembic_config, drop_database, make_database
from tests.helpers.rls import assert_tenant_isolation

NEW_0043 = {"report_schedules", "report_recipients", "report_deliveries", "user_notification_prefs", "posture_snapshots", "vlm_risk_runs", "vlm_risk_history"}
FUNCS_0043 = {"org_members", "notification_pref", "my_sessions", "revoke_my_session", "revoke_my_other_sessions"}
INDEXES_0043 = {"cases_org_status_closed", "alerts_org_severity_observed", "soar_runs_org_state_created", "report_requests_org_status", "report_schedules_due"}


@pytest.fixture()
def scratch(db):
    name = f"novrsoc_mig43_{secrets.token_hex(4)}"
    make_database(db.admin_url, name)
    owner_url, app_url = _with_db(db.owner_url, name), _with_db(db.app_url, name)
    yield owner_url, app_url
    drop_database(db.admin_url, name)


def _q(url, sql, **p):
    eng = create_engine(url)
    with eng.connect() as c:
        rows = c.execute(text(sql), p).all()
    eng.dispose()
    return rows


def _tables(url):
    return {r[0] for r in _q(url, "SELECT tablename FROM pg_tables WHERE schemaname = 'novrsoc'")}


def _funcs(url):
    return {r[0] for r in _q(url, "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'novrsoc'")}


def _indexes(url):
    return {r[0] for r in _q(url, "SELECT indexname FROM pg_indexes WHERE schemaname = 'novrsoc'")}


def test_upgrade_downgrade_reupgrade_and_idempotent_head(scratch):
    owner_url, _ = scratch
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, "head")
    assert NEW_0043 <= _tables(owner_url) and FUNCS_0043 <= _funcs(owner_url) and INDEXES_0043 <= _indexes(owner_url)
    command.upgrade(cfg, "head")                      # a second upgrade is a no-op
    command.downgrade(cfg, "0042_vlm_core")
    assert not (NEW_0043 & _tables(owner_url)) and not (FUNCS_0043 & _funcs(owner_url)) and not (INDEXES_0043 & _indexes(owner_url))
    assert "report_recipient_member" not in _funcs(owner_url)
    command.upgrade(cfg, "head")
    assert NEW_0043 <= _tables(owner_url) and FUNCS_0043 <= _funcs(owner_url)


def test_0042_downgrade_and_reupgrade(scratch):
    owner_url, _ = scratch
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, "head")
    before = _tables(owner_url)
    command.downgrade(cfg, "0042_vlm_core")        # every migration above 0042 (0043, 0044, 0045) is unwound and re-applied
    assert before - _tables(owner_url) >= NEW_0043
    command.upgrade(cfg, "head")
    assert _tables(owner_url) == before


def test_security_definer_functions_are_locked_down(scratch):
    owner_url, _ = scratch
    command.upgrade(alembic_config(owner_url), "head")
    rows = _q(owner_url, """SELECT p.proname, p.prosecdef, pg_get_userbyid(p.proowner) AS owner, p.proconfig, p.proacl::text AS acl,
                                   has_function_privilege('novrsoc_app', p.oid, 'EXECUTE') AS app_can, has_function_privilege('public', p.oid, 'EXECUTE') AS public_can
                              FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'novrsoc' AND p.proname = ANY(:n)""",
              n=sorted(FUNCS_0043 | {"report_recipient_member"}))
    got = {r.proname: r for r in rows}
    assert set(got) == FUNCS_0043 | {"report_recipient_member"}
    for name, r in got.items():
        assert r.prosecdef, f"{name} must be SECURITY DEFINER"
        assert r.owner == "novrsoc_owner" and not r.public_can, name
        assert r.proconfig and any("search_path" in c for c in r.proconfig), f"{name}: search_path must be pinned"
        assert r.app_can == (name != "report_recipient_member"), name        # the trigger function is not callable by the API role


def test_new_tables_have_rls_and_the_app_role_has_only_the_grants_it_needs(scratch):
    owner_url, _ = scratch
    command.upgrade(alembic_config(owner_url), "head")
    for t in NEW_0043:
        rls = _q(owner_url, "SELECT relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'novrsoc' AND relname = :t", t=t)
        assert rls and rls[0][0], f"{t}: row level security is not enabled"
        assert _q(owner_url, "SELECT count(*) FROM pg_policies WHERE schemaname = 'novrsoc' AND tablename = :t", t=t)[0][0] >= 1, t
    # The audit-like history table is never deleted by the API role.
    assert not _q(owner_url, "SELECT 1 WHERE has_table_privilege('novrsoc_app', 'novrsoc.vlm_risk_history', 'DELETE')")
    assert not _q(owner_url, "SELECT 1 WHERE has_table_privilege('novrsoc_app', 'novrsoc.report_deliveries', 'DELETE')")
    # Sessions stay unreachable for the API role except through the bound functions.
    assert not _q(owner_url, "SELECT 1 WHERE has_table_privilege('novrsoc_app', 'novrsoc.sessions', 'SELECT')")


def test_tenant_isolation_of_the_new_tables(scratch, owner):
    owner_url, app_url = scratch
    command.upgrade(alembic_config(owner_url), "head")
    oe, ae = create_engine(owner_url), create_engine(app_url)
    try:
        with oe.begin() as c:
            a = devseed.create_org(c, "iso-a", "Iso A")
            b = devseed.create_org(c, "iso-b", "Iso B")
            u = devseed.create_user(c, "iso@test.novrsoc.invalid", "correct-horse-battery-staple-42", "soc_manager", a, {})
        assert_tenant_isolation(oe, ae, table="novrsoc.report_schedules", org_a=a, org_b=b, update_set="name = 'tampered'",
                                make_row=lambda org: {"org_id": org, "name": f"s-{uuid.uuid4().hex[:6]}", "report_type": "organization_summary",
                                                      "recurrence": "daily", "period_days": 30, "format": "json", "next_run_at": "2030-01-01T00:00:00Z", "created_by": u if org == a else None},
                                deletable=True)
        assert_tenant_isolation(oe, ae, table="novrsoc.vlm_risk_runs", org_a=a, org_b=b, update_set="note = 'tampered'",
                                make_row=lambda org: {"org_id": org, "mode": "dry_run", "formula": "2.0"})
        with oe.begin() as c:
            c.execute(text("INSERT INTO novrsoc.posture_snapshots (org_id, taken_on, score, state, coverage_percent) VALUES (:a, current_date, 50, 'partial', 40), (:b, current_date, 90, 'ok', 90)"), {"a": a, "b": b})
        with ae.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(a)})
            assert [r[0] for r in c.execute(text("SELECT score FROM novrsoc.posture_snapshots"))] == [50]
        with ae.begin() as c:   # no context: nothing is visible
            assert c.execute(text("SELECT count(*) FROM novrsoc.posture_snapshots")).scalar() == 0
        # Notification preferences are private to their owner, not just to an organization.
        with oe.begin() as c:
            v = devseed.create_user(c, "iso2@test.novrsoc.invalid", "correct-horse-battery-staple-42", "analyst", a, {})
            c.execute(text("INSERT INTO novrsoc.user_notification_prefs (user_id, email_enabled) VALUES (:u, false), (:v, false)"), {"u": u, "v": v})
        with ae.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(a)})
            c.execute(text("SELECT set_config('app.user_id', :v, true)"), {"v": str(u)})
            assert {r[0] for r in c.execute(text("SELECT user_id FROM novrsoc.user_notification_prefs"))} == {u}
    finally:
        oe.dispose(); ae.dispose()
