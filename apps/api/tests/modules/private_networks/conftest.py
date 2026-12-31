import uuid

import pytest
from sqlalchemy import text

from app import devseed
from app.connectors.netbird import netbird_from_env
from app.main import create_app
from app.modules.private_networks import service as svc
from tests.conftest import PASSWORD
from tests.modules.private_networks.fake_netbird import FakeNetbird

ENV = {"NETBIRD_URL": "https://netbird.test.invalid", "NETBIRD_API_TOKEN": "test-token",
       "NETBIRD_MANAGEMENT_URL": "https://netbird-mgmt.test.invalid", "NETBIRD_SCANNER_GROUP": "novrsoc-scanners"}


@pytest.fixture
def nb(monkeypatch):
    fake = FakeNetbird()
    monkeypatch.setattr(svc, "factory", lambda env, app_env: netbird_from_env(ENV, app_env, transport=fake.transport(), sleep=lambda s: None))
    svc.reset()
    yield fake
    svc.reset()


@pytest.fixture
def app_on(settings, nb):
    return create_app(settings.model_copy(update={"private_networks_mode": "netbird"}))


@pytest.fixture
def app_off(settings):
    svc.reset()
    return create_app(settings)


@pytest.fixture
def tenant(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"pn-{tag}", f"Private net {tag}")
        for key, role in (("ca", "client_admin"), ("an", "analyst"), ("sm", "soc_manager")):
            devseed.create_user(c, f"{key}-{tag}@test.novrsoc.invalid", PASSWORD, role, org)
    return {"org": org, "ca": f"ca-{tag}", "an": f"an-{tag}", "sm": f"sm-{tag}", "tag": tag}


@pytest.fixture
def other(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"pq-{tag}", f"Other net {tag}")
        devseed.create_user(c, f"ca-{tag}@test.novrsoc.invalid", PASSWORD, "client_admin", org)
    return {"org": org, "ca": f"ca-{tag}"}


def rng() -> str:
    """A /24 no other test uses (ranges are unique across organizations)."""
    n = uuid.uuid4().int
    return f"10.{20 + n % 180}.{(n >> 8) % 256}.0/24"
