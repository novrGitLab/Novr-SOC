"""The production path: a database that is already at 0026 and holds real rows is upgraded to 0028, then (rehearsal only)
downgraded to 0026 and upgraded again. Checks that existing data survives, what the new revisions add, the privileges they
grant, and exactly what a downgrade destroys (MFA enrolments and the two new tables, nothing else)."""
import secrets

import pytest
from alembic import command
from sqlalchemy import create_engine, text

from app import devseed
from tests.conftest import PASSWORD, _with_db, alembic_config, drop_database, make_database

PRE, MID, HEAD = "0026_client_admin_role", "0027_ai_usage_mfa", "0028_retention_dry_runs"
MFA_FUNCS = {"auth_mfa_begin_enrolment", "auth_mfa_accept_totp", "auth_mfa_confirm_enrolment", "auth_mfa_swap_recovery",
             "auth_mfa_disable", "auth_mfa_challenge_start", "auth_mfa_challenge_lookup", "auth_mfa_challenge_fail",
             "auth_mfa_challenge_clear"}
MFA_COLS = {"mfa_secret_ct", "mfa_secret_nonce", "mfa_key_id", "mfa_enabled_at", "mfa_recovery_hashes", "mfa_last_counter",
            "mfa_challenge_hash", "mfa_challenge_expires_at", "mfa_challenge_portal", "mfa_challenge_failures"}


def _facts(url):
    eng = create_engine(url)
    with eng.connect() as c:
        tables = {r[0] for r in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'novrsoc'"))}
        funcs = {r[0] for r in c.execute(text("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                                                 WHERE n.nspname = 'novrsoc'"""))}
        cols = {r[0] for r in c.execute(text("""SELECT column_name FROM information_schema.columns
                                                WHERE table_schema = 'novrsoc' AND table_name = 'users'"""))}
    eng.dispose()
    return tables, funcs, cols


@pytest.fixture()
def fresh(db):
    name = f"novrsoc_mig26_{secrets.token_hex(4)}"
    make_database(db.admin_url, name)
    yield name, _with_db(db.owner_url, name), _with_db(db.app_url, name)
    drop_database(db.admin_url, name)


def test_upgrade_from_0026_keeps_data_and_downgrade_is_scoped(db, fresh):
    name, owner_url, app_url = fresh
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, PRE)
    owner = create_engine(owner_url)
    with owner.begin() as c:                                           # rows that exist in production before this release
        org = devseed.create_org(c, "mig-org", "Migration Org", "client")
        uid = devseed.create_user(c, "mig@test.novrsoc.invalid", PASSWORD, "analyst", org)
        c.execute(text("""INSERT INTO novrsoc.audit_events (org_id, actor_type, actor_label, action, outcome)
                          VALUES (:o, 'system', 'pre-release', 'PRE_EXISTING', 'success')"""), {"o": org})
    tables, funcs, cols = _facts(owner_url)
    assert "ai_usage_events" not in tables and "retention_dry_runs" not in tables and not (MFA_COLS & cols) and not (MFA_FUNCS & funcs)

    command.upgrade(cfg, "head")                                       # 0026 -> 0027 -> 0028
    tables, funcs, cols = _facts(owner_url)
    assert {"ai_usage_events", "retention_dry_runs"} <= tables and MFA_COLS <= cols and MFA_FUNCS <= funcs
    with owner.connect() as c:                                         # nothing existing was altered
        u = c.execute(text("""SELECT email, status, mfa_enabled_at, mfa_secret_ct, mfa_recovery_hashes, mfa_challenge_failures,
                                     password_hash IS NOT NULL AS has_pw FROM novrsoc.users WHERE id = :u"""), {"u": uid}).one()
        assert (u.email, u.status, u.mfa_enabled_at, u.mfa_secret_ct, list(u.mfa_recovery_hashes), u.mfa_challenge_failures, u.has_pw) == \
               ("mig@test.novrsoc.invalid", "active", None, None, [], 0, True)
        assert c.execute(text("SELECT count(*) FROM novrsoc.audit_events WHERE action = 'PRE_EXISTING'")).scalar() == 1
        rls = {r[0]: r[1] for r in c.execute(text("""SELECT relname, relrowsecurity FROM pg_class
                                                     WHERE relname IN ('ai_usage_events', 'retention_dry_runs')"""))}
        assert rls == {"ai_usage_events": True, "retention_dry_runs": True}

    app = create_engine(app_url)                                       # privileges of the runtime role
    with app.connect() as c:
        for t, want in (("ai_usage_events", {"SELECT", "INSERT"}), ("retention_dry_runs", {"SELECT", "INSERT"})):
            got = {r[0] for r in c.execute(text("""SELECT privilege_type FROM information_schema.role_table_grants
                                                   WHERE grantee = 'novrsoc_app' AND table_schema = 'novrsoc' AND table_name = :t"""), {"t": t})}
            assert got == want, (t, got)
        for fn in MFA_FUNCS:
            assert c.execute(text("SELECT has_function_privilege('novrsoc_app', p.oid, 'EXECUTE') FROM pg_proc p "
                                  "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'novrsoc' AND p.proname = :f"), {"f": fn}).scalar()
        assert c.execute(text("SELECT has_table_privilege('novrsoc_app', 'novrsoc.users', 'UPDATE')")).scalar() is False   # still no direct write
        assert c.execute(text("SELECT has_column_privilege('novrsoc_nhai', 'novrsoc.ai_usage_events', 'prompt_tokens', 'INSERT')")).scalar() is True
        assert c.execute(text("SELECT has_table_privilege('novrsoc_nhai', 'novrsoc.ai_usage_events', 'INSERT')")).scalar() is False  # column-level only
        assert c.execute(text("SELECT has_column_privilege('novrsoc_nhai', 'novrsoc.ai_usage_events', 'id', 'SELECT')")).scalar() is False
        assert c.execute(text("SELECT has_table_privilege('novrsoc_nhai', 'novrsoc.retention_dry_runs', 'INSERT')")).scalar() is False
    app.dispose()

    with owner.begin() as c:                                           # an enrolled account, to show what a downgrade destroys
        c.execute(text("""UPDATE novrsoc.users SET mfa_secret_ct = 'x'::bytea, mfa_secret_nonce = 'y'::bytea, mfa_key_id = 'v1',
                          mfa_enabled_at = now(), mfa_recovery_hashes = ARRAY['a'] WHERE id = :u"""), {"u": uid})
    command.downgrade(cfg, PRE)                                        # rehearsal only: production is never downgraded automatically
    tables, funcs, cols = _facts(owner_url)
    assert "ai_usage_events" not in tables and "retention_dry_runs" not in tables and not (MFA_COLS & cols) and not (MFA_FUNCS & funcs)
    with owner.connect() as c:                                         # the account itself and everything else survives
        assert c.execute(text("SELECT status FROM novrsoc.users WHERE id = :u"), {"u": uid}).scalar() == "active"
        assert c.execute(text("SELECT count(*) FROM novrsoc.audit_events WHERE action = 'PRE_EXISTING'")).scalar() == 1

    command.upgrade(cfg, "head")                                       # re-upgrade: the enrolment is gone, the user is intact
    with owner.connect() as c:
        u = c.execute(text("SELECT mfa_enabled_at, mfa_secret_ct FROM novrsoc.users WHERE id = :u"), {"u": uid}).one()
        assert u.mfa_enabled_at is None and u.mfa_secret_ct is None
    owner.dispose()


def test_upgrade_one_step_at_a_time_matches_head(db, fresh):
    """0026 -> 0027, check, then -> 0028: each revision is independently applicable (a partial rollout can stop at 0027)."""
    name, owner_url, _ = fresh
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, MID)
    tables, funcs, cols = _facts(owner_url)
    assert "ai_usage_events" in tables and "retention_dry_runs" not in tables and MFA_COLS <= cols
    command.upgrade(cfg, HEAD)
    assert "retention_dry_runs" in _facts(owner_url)[0]
    command.downgrade(cfg, MID)                                        # 0028 alone downgrades without touching 0027
    tables, funcs, cols = _facts(owner_url)
    assert "retention_dry_runs" not in tables and "ai_usage_events" in tables and MFA_COLS <= cols and MFA_FUNCS <= funcs


def test_0029_is_additive_keeps_existing_rows_and_its_downgrade_refuses_to_drop_google_alerts(db, fresh):
    """0028 -> 0029 (CTI catalogue, advisories, revisions, email linkage): existing feed runs become successes, existing
    email events and alerts are untouched; the downgrade fails (deleting nothing) while Google Workspace alerts exist."""
    name, owner_url, app_url = fresh
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, HEAD)
    owner = create_engine(owner_url)
    with owner.begin() as c:
        org = devseed.create_org(c, "mig29-org", "Migration 29 Org", "client")
        c.execute(text("""INSERT INTO novrsoc.ti_feed_runs (org_id, source, objects_received, objects_stored, indicators_imported, rejected)
                          VALUES (:o, 'legacy-feed', 3, 3, 1, 0)"""), {"o": org})
        c.execute(text("""INSERT INTO novrsoc.email_events (org_id, provider, provider_event_id, received_at, action, risk)
                          VALUES (:o, 'microsoft_graph', 'pre-29', now(), 'allow', 'high')"""), {"o": org})
    command.upgrade(cfg, "0029_cti_sources_email")
    tables = _facts(owner_url)[0]
    assert {"ti_sources", "ti_advisories", "ti_advisory_links", "ti_revisions"} <= tables
    with owner.begin() as c:
        assert c.execute(text("SELECT outcome FROM novrsoc.ti_feed_runs WHERE source = 'legacy-feed'")).scalar() == "succeeded"
        e = c.execute(text("SELECT status, alert_id, promotion_attempts FROM novrsoc.email_events WHERE provider_event_id = 'pre-29'")).one()
        assert (e.status, e.alert_id, e.promotion_attempts) == ("new", None, 0)
        rls = {r[0]: r[1] for r in c.execute(text("""SELECT relname, relrowsecurity FROM pg_class WHERE relname IN
                                                     ('ti_sources', 'ti_advisories', 'ti_advisory_links', 'ti_revisions')"""))}
        assert rls and all(rls.values()), rls
        c.execute(text("""INSERT INTO novrsoc.alerts (org_id, source, external_id, rule_id, rule_level, severity, observed_at)
                          VALUES (:o, 'google_workspace', 'email-event:x', 'email-high', 12, 'high', now())"""), {"o": org})
    app = create_engine(app_url)
    with app.connect() as c:
        assert {r[0] for r in c.execute(text("""SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'novrsoc_app'
                                                AND table_schema = 'novrsoc' AND table_name = 'ti_revisions'"""))} == {"SELECT", "INSERT"}
    app.dispose()
    with pytest.raises(Exception):                                     # the source check cannot be restored over a Google alert
        command.downgrade(cfg, HEAD)
    with owner.begin() as c:
        c.execute(text("DELETE FROM novrsoc.alerts WHERE source = 'google_workspace'"))
    command.downgrade(cfg, HEAD)
    assert "ti_sources" not in _facts(owner_url)[0]
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.email_events WHERE provider_event_id = 'pre-29'")).scalar() == 1
    owner.dispose()
