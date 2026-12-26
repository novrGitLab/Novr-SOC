"""Two throwaway organizations for the backend-completion validation: nothing here touches the shared test organizations' data."""
import uuid

import pytest
from sqlalchemy import text

from app import devseed
from tests.conftest import PASSWORD
from tests.modules.conftest import Client


@pytest.fixture(scope="module")
def bc(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        one = devseed.create_org(c, f"bc-one-{tag}", "BC One")
        two = devseed.create_org(c, f"bc-two-{tag}", "BC Two")
        users = {
            "mgr1": devseed.create_user(c, f"mgr1-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", one, {}),
            "ana1": devseed.create_user(c, f"ana1-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", one, {}),
            "exe1": devseed.create_user(c, f"exe1-{tag}@test.novrsoc.invalid", PASSWORD, "executive", one, {}),
            "mgr2": devseed.create_user(c, f"mgr2-{tag}@test.novrsoc.invalid", PASSWORD, "soc_manager", two, {}),
            "ana2": devseed.create_user(c, f"ana2-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", two, {}),
        }
    return type("BC", (), {"tag": tag, "one": one, "two": two, "users": users})


@pytest.fixture(scope="module")
def who(fixture_app, bc):
    cache = {}

    def _w(key: str) -> Client:
        if key not in cache:
            c = Client.__new__(Client)
            from fastapi.testclient import TestClient
            c.c = TestClient(fixture_app)
            r = c.c.post("/api/v1/auth/login", json={"email": f"{key}-{bc.tag}@test.novrsoc.invalid", "password": PASSWORD})
            assert r.status_code == 200, r.text
            c.csrf = r.json()["csrf_token"]
            cache[key] = c
        return cache[key]
    return _w


@pytest.fixture(scope="module")
def alerts(owner, bc):
    """Stored alerts for both organizations, through direct inserts as the owner (a fixed, known set)."""
    ids = {"one": [], "two": []}
    with owner.begin() as c:
        for org, key in ((bc.one, "one"), (bc.two, "two")):
            for i in range(7):
                ids[key].append(c.execute(text("""
                    INSERT INTO novrsoc.alerts (org_id, source, external_id, rule_id, rule_level, rule_description, severity, agent_id, agent_name, src_ip, observed_at, raw)
                    VALUES (:o, 'local_fixture', :e, :r, :l, :d, :s, :ai, :an, CAST(:ip AS inet), now() - make_interval(hours => :h), '{"k": 1}'::jsonb) RETURNING id"""),
                    {"o": org, "e": f"bc-{key}-{bc.tag}-{i}", "r": "5710" if i % 2 else "5503", "l": 5 + i, "d": f"ssh login attempt {key} {i}",
                     "s": ["low", "medium", "high", "critical"][i % 4], "ai": f"00{i % 3}", "an": f"host-{key}-{i % 3}", "ip": "203.0.113.9", "h": i}).scalar_one())
    return ids
