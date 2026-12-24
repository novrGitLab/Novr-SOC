"""Migrations 0034-0041 (the major platform update): every one applies on top of the previous head and the stack downgrades to 0033 and
upgrades again. 0037 (retire agents) clears retired credential hashes and cannot restore them; everything else is reversible."""
import secrets

import pytest
from alembic import command
from sqlalchemy import create_engine, text

from tests.conftest import _with_db, alembic_config, drop_database, make_database

NEW_TABLES = {"email_investigations", "email_investigation_timeline", "email_lookups", "ti_enrichment_consent", "ti_enrichment_results",
              "ai_org_controls"}


def _tables(url):
    eng = create_engine(url)
    with eng.connect() as c:
        t = {r[0] for r in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'novrsoc'"))}
    eng.dispose()
    return t


@pytest.fixture()
def fresh(db):
    name = f"novrsoc_mig34_{secrets.token_hex(4)}"
    make_database(db.admin_url, name)
    yield _with_db(db.owner_url, name)
    drop_database(db.admin_url, name)


def test_0034_to_0041_downgrade_and_reupgrade(fresh):
    cfg = alembic_config(fresh)
    command.upgrade(cfg, "head")
    assert NEW_TABLES <= _tables(fresh)
    command.downgrade(cfg, "0038_ai_org_controls")
    assert not ({"email_investigations", "email_lookups", "ti_enrichment_consent", "ti_enrichment_results"} & _tables(fresh))
    command.downgrade(cfg, "0033_novrvms_reports")
    assert not (NEW_TABLES & _tables(fresh))
    command.upgrade(cfg, "head")
    assert NEW_TABLES <= _tables(fresh)
