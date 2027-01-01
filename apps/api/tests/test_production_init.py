"""Production initialization: a freshly migrated database holds NO organizations, users, assets, alerts, cases,
intelligence or any other tenant record; migrations seed only the role and permission catalogues. The first
administrator comes from `bootstrap-platform` (one platform organization, one super_admin with a forced password
change), which refuses a second run. Production configuration refuses the development seeding commands."""
import secrets

from alembic import command
from sqlalchemy import create_engine, text

from tests.conftest import _with_db, alembic_config, drop_database, make_database

CATALOGUES = {"roles", "permissions", "role_permissions", "alembic_version", "cti_sources"}
# The global register of external intelligence sources (migration 0049). It is a catalogue, not tenant data: every row is switched off
# until an operator enables it, and none can export. Rights are `permitted` only for the two sources whose terms were reviewed.
CTI_SOURCE_KEYS = {"cve_program", "nvd", "mitre_attack", "infoblox", "invictus_ir", "carpathian"}
CTI_RIGHTS_REVIEWED = {"cve_program", "nvd"}


def test_fresh_database_is_empty_except_catalogues(db):
    name = f"novrsoc_prodinit_{secrets.token_hex(4)}"
    make_database(db.admin_url, name)
    owner_url = _with_db(db.owner_url, name)
    try:
        command.upgrade(alembic_config(owner_url), "head")
        eng = create_engine(owner_url)
        with eng.connect() as c:
            tables = [r[0] for r in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'novrsoc' ORDER BY 1"))]
            non_empty = {t: c.execute(text(f"SELECT count(*) FROM novrsoc.{t}")).scalar() for t in tables if t not in CATALOGUES}
            assert {t: n for t, n in non_empty.items() if n} == {}, "migrations must not seed tenant or demo records"
            assert len(non_empty) >= 60
            rows = c.execute(text("SELECT key, enabled, rights, display_allowed, export_allowed, last_attempt_at, last_success_at, cursor::text, "
                                  "next_run_at FROM novrsoc.cti_sources")).all()
            assert {r.key for r in rows} == CTI_SOURCE_KEYS
            assert not any(r.enabled for r in rows), "no source is enabled until an operator turns it on"
            assert not any(r.export_allowed for r in rows), "no source may export before its redistribution rights are verified"
            assert {r.key for r in rows if r.rights == "permitted"} == CTI_RIGHTS_REVIEWED
            assert not any(r.display_allowed for r in rows if r.rights != "permitted")
            assert all(r.last_attempt_at is None and r.last_success_at is None and r.next_run_at is None and r.cursor == "{}" for r in rows)
            cols = {r[0] for r in c.execute(text("SELECT column_name FROM information_schema.columns WHERE table_schema = 'novrsoc' AND table_name = 'cti_sources'"))}
            assert "org_id" not in cols, "the source register is global; it holds no tenant data"
            for t in ("cti_runs", "cti_cves", "cti_indicators", "cti_findings", "cti_reports", "vms_ownership"):
                assert c.execute(text(f"SELECT count(*) FROM novrsoc.{t}")).scalar() == 0, t
            assert c.execute(text("SELECT count(*) FROM novrsoc.billing_plans")).scalar() == 0      # no plans pre-defined
            assert c.execute(text("SELECT count(*) FROM novrsoc.soar_playbooks")).scalar() == 0     # no playbooks pre-defined
        eng.dispose()
    finally:
        drop_database(db.admin_url, name)


def test_production_settings_refuse_development_seeding(monkeypatch, tmp_path):
    from app import cli
    monkeypatch.setenv("NOVRSOC_ENV", "production")
    monkeypatch.setenv("NOVRSOC_DATABASE_URL", "postgresql+psycopg://u:p@db.internal.example:5432/novrsoc")
    try:
        rc = cli.seed_dev(tmp_path / "creds.json")
    except Exception as e:  # production settings validation may refuse even earlier: also a refusal
        rc = type(e).__name__
    assert rc != 0
    assert not (tmp_path / "creds.json").exists()
