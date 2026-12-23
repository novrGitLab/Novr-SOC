"""Migrations 0031 and 0032 on a disposable database: upgrade from 0030 with existing rows, the objects and RLS they create, tenant
isolation by the application role, downgrade to 0030 (and what it destroys) and a second upgrade."""
import secrets
import uuid

import pytest
from alembic import command
from sqlalchemy import create_engine, text

from app import devseed
from tests.conftest import PASSWORD, _with_db, alembic_config, drop_database, make_database

BASE, MID, V32, HEAD = "0030_device_links", "0031_novragent_components", "0032_novrvms", "0033_novrvms_reports"
T31 = {"asset_ip_observations", "asset_components", "asset_component_events", "identity_conflicts", "greenbone_controllers"}
T33 = {"novrvms_assessment_packages", "novrvms_assessment_findings"}
T32 = {"novrvms_assessments", "asset_packages", "vuln_advisories", "asset_vulnerabilities", "asset_vulnerability_events", "agent_commands", "remediation_actions"}


@pytest.fixture()
def fresh(db):
    name = f"novrsoc_mig30_{secrets.token_hex(4)}"
    make_database(db.admin_url, name)
    yield name, _with_db(db.owner_url, name), _with_db(db.app_url, name)
    drop_database(db.admin_url, name)


def _tables(url):
    eng = create_engine(url)
    with eng.connect() as c:
        t = {r[0] for r in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'novrsoc'"))}
    eng.dispose()
    return t


def test_upgrade_from_0030_creates_rls_protected_tables_and_downgrade_reupgrade_round_trips(fresh):
    name, owner_url, app_url = fresh
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, BASE)
    eng = create_engine(owner_url)
    with eng.begin() as c:                                    # existing data that must survive: an organization and its asset
        org = devseed.create_org(c, f"mig{secrets.token_hex(3)}", "Mig Ltd")
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        c.execute(text("INSERT INTO novrsoc.assets (org_id, kind, display_name, hostname) VALUES (:o, 'host', 'keep-me', 'keep-me')"), {"o": org})
    assert not (T31 | T32 | T33) & _tables(owner_url)

    command.upgrade(cfg, HEAD)
    assert (T31 | T32 | T33) <= _tables(owner_url)
    with eng.connect() as c:
        for t in sorted(T31 | T32 | T33):
            rls, forced = c.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:t)"), {"t": f"novrsoc.{t}"}).one()
            pol = c.execute(text("SELECT count(*) FROM pg_policies WHERE schemaname = 'novrsoc' AND tablename = :t"), {"t": t}).scalar()
            assert rls and pol >= 1, t
        # every tenant table carries org_id and the composite foreign keys that keep children in the parent's organization
        fks = c.execute(text("""SELECT cl.relname, pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class cl ON cl.oid = k.conrelid
                                WHERE k.contype = 'f' AND k.connamespace = 'novrsoc'::regnamespace AND cl.relname = ANY(:t)"""),
                        {"t": sorted(T32 | T33)}).all()
        assert any("remediation_actions" in r[0] and "(vulnerability_id, org_id)" in r[1] for r in fks)
        assert any("agent_commands" in r[0] and "(remediation_id, org_id)" in r[1] for r in fks)
        assert c.execute(text("SELECT count(*) FROM novrsoc.assets WHERE display_name = 'keep-me'")).scalar() == 1      # existing data survived
        idx = {r[0] for r in c.execute(text("SELECT indexname FROM pg_indexes WHERE schemaname = 'novrsoc'"))}
        assert {"remediation_actions_one_open", "asset_vulnerabilities_key", "asset_components_credential", "vuln_advisories_key"} <= idx

    # the application role cannot read another organization's rows, nor insert into one
    app = create_engine(app_url)
    with eng.begin() as c:
        org2 = devseed.create_org(c, f"mig{secrets.token_hex(3)}", "Other Ltd")
    with app.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org2)})
        assert c.execute(text("SELECT count(*) FROM novrsoc.assets WHERE display_name = 'keep-me'")).scalar() == 0
        for t in sorted(T32 | T33):
            assert c.execute(text(f"SELECT count(*) FROM novrsoc.{t}")).scalar() == 0
        with pytest.raises(Exception):
            c.execute(text("INSERT INTO novrsoc.vuln_advisories (org_id, cve_id, ecosystem, package_name, status, fixed_version, source) "
                           "VALUES (:o, 'CVE-2024-0001', 'dpkg', 'x', 'fixed', '1', 's')"), {"o": org})
    app.dispose()

    command.downgrade(cfg, BASE)                              # rehearsal: drops the new tables (their history), keeps everything else
    assert not (T31 | T32 | T33) & _tables(owner_url)
    with eng.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.assets WHERE display_name = 'keep-me'")).scalar() == 1
        kinds = c.execute(text("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'asset_identifiers_kind_check'")).scalar()
        assert "novragent_device" not in kinds
    command.upgrade(cfg, HEAD)
    assert (T31 | T32 | T33) <= _tables(owner_url)
    eng.dispose()


def test_downgrade_refuses_while_new_identifier_kinds_exist(fresh):
    name, owner_url, _ = fresh
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, HEAD)
    eng = create_engine(owner_url)
    with eng.begin() as c:
        org = devseed.create_org(c, f"mig{secrets.token_hex(3)}", "Ident Ltd")
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        a = c.execute(text("INSERT INTO novrsoc.assets (org_id, kind, display_name) VALUES (:o, 'host', 'h') RETURNING id"), {"o": org}).scalar()
        c.execute(text("INSERT INTO novrsoc.asset_identifiers (org_id, asset_id, kind, value, sources) VALUES (:o, :a, 'hardware_uuid', :v, ARRAY['novragent'])"),
                  {"o": org, "a": a, "v": str(uuid.uuid4())})
    with pytest.raises(Exception):
        command.downgrade(cfg, BASE)                          # nothing is deleted silently: the old check rejects existing rows
    eng.dispose()


def test_0033_keeps_existing_assessments_and_never_presents_legacy_rows_as_verified_clean(fresh):
    name, owner_url, app_url = fresh
    cfg = alembic_config(owner_url)
    command.upgrade(cfg, V32)
    eng = create_engine(owner_url)
    with eng.begin() as c:
        org = devseed.create_org(c, f"mig{secrets.token_hex(3)}", "Mig33 Ltd")
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        asset = c.execute(text("INSERT INTO novrsoc.assets (org_id, kind, display_name, hostname) VALUES (:o, 'host', 'legacy', 'legacy') RETURNING id"), {"o": org}).scalar()
        for aid, state in (("legacy-ok-0001", "processed"), ("legacy-bad-0001", "failed"), ("legacy-new-0001", "queued")):
            c.execute(text("""INSERT INTO novrsoc.novrvms_assessments (org_id, asset_id, assessment_id, kind, state, package_count, payload_sha256, collected_at)
                              VALUES (:o, :a, :i, 'full', :s, 3, :h, now())"""), {"o": org, "a": asset, "i": aid, "s": state, "h": "0" * 64})
    command.upgrade(cfg, HEAD)
    with eng.connect() as c:
        rows = {r.assessment_id: r for r in c.execute(text("SELECT assessment_id, outcome, warnings FROM novrsoc.novrvms_assessments"))}
        assert rows["legacy-ok-0001"].outcome == "completed_with_warnings" and rows["legacy-ok-0001"].warnings[0]["code"] == "legacy_assessment"
        assert rows["legacy-bad-0001"].outcome == "failed" and rows["legacy-new-0001"].outcome is None
        for t in sorted(T33):
            assert c.execute(text("SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass(:t)"), {"t": f"novrsoc.{t}"}).scalar() is True
    command.downgrade(cfg, V32)                                 # rehearsal: the snapshot tables and added columns go, the assessments stay
    with eng.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.novrvms_assessments")).scalar() == 3
        assert "outcome" not in {r[0] for r in c.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'novrvms_assessments'"))}
    assert not T33 & _tables(owner_url)
    command.upgrade(cfg, HEAD)
    eng.dispose()
