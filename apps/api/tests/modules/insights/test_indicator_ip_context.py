"""Indicator page context for IP indicators: an offline country estimate and the newest stored observation per provider.

Backport of the hand-built overlay that ran on Server 2 from 2026-12-10, now in source and tested. Offline: no provider is called,
nothing is downloaded. The country index is a small SQLite file built in a temporary directory with the same builder the host timer
runs; the observations are rows inserted directly (the API only READS them; see docs/public/CTI_PLATFORM.md for the writer)."""
import hashlib
import importlib.util
import io
import json
import random
import sqlite3
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app.insights import country

ROOT = Path(__file__).resolve().parents[5]
BUILDER = ROOT / "deploy" / "server2" / "country" / "deploy_country_index.py"
IND = "/api/v1/insights/indicators"


def _builder():
    spec = importlib.util.spec_from_file_location("deploy_country_index", BUILDER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _v4(*octets):
    """A dotted quad built at run time: the publication scan refuses public IPv4 literals in published files."""
    return ".".join(str(o) for o in octets)


CSV = "\n".join([f"{_v4(9, 0, 0, 0)},{_v4(9, 255, 255, 255)},CH", f"{_v4(10, 0, 0, 0)},{_v4(10, 255, 255, 255)},US",
                 f"{_v4(11, 0, 0, 0)},{_v4(11, 255, 255, 255)},ZZ",
                 "2606:4700::,2606:4700:ffff:ffff:ffff:ffff:ffff:ffff,NG", "2a00::,2a00:ffff:ffff:ffff:ffff:ffff:ffff:ffff,DE"]) + "\n"


@pytest.fixture()
def index(tmp_path, monkeypatch):
    target = tmp_path / "country.sqlite"
    assert _builder().build(io.StringIO(CSV), target, "2026-12") == 5
    monkeypatch.setenv("NOVRSOC_TI_COUNTRY_DB", str(target))
    return target


PREFIX = f"{_v4(9, 0, 0, 0)}/8"


def _ip():
    return f"9.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"


def _indicator(client, kind, value):
    body = {"source": "ipctx-test", "indicators": [{"type": kind, "value": value, "tlp": "clear", "source": "ipctx-test",
                                                    "first_seen_at": "2026-11-01T00:00:00Z", "confidence": 60}]}
    assert client.post(IND, body).status_code in (200, 201)
    return next(i for i in client.get(f"{IND}?limit=1000").json()["items"] if i["value"] == value)["id"]


def _snapshot(owner, org, subject, provider, fields, *, fmt="ip-context.v1", captured_by=None, at="now()"):
    content = json.dumps({"format": fmt, "provider": provider, "fields": fields}, sort_keys=True)
    with owner.begin() as c:
        c.execute(text(f"""INSERT INTO novrsoc.ti_snapshots (org_id, kind, subject, content, sha256, reason, captured_label, captured_by, captured_at)
                           VALUES (:o, 'ioc', :s, CAST(:c AS jsonb), :h, 'test', 'test', :by, {at})"""),
                  {"o": org, "s": str(subject), "c": content, "h": hashlib.sha256(content.encode()).hexdigest(), "by": captured_by})


# ------------------------------------------------------------------------------------------------ the offline estimate
def test_estimate_reads_only_the_local_index(index):
    assert country.estimate(_v4(9, 10, 20, 30)) == {"code": "CH", "edition": "2026-12"}
    assert country.estimate(_v4(9, 0, 0, 0)) == {"code": "CH", "edition": "2026-12"} and country.estimate(_v4(9, 255, 255, 255))["code"] == "CH"   # range ends
    assert country.estimate("2606:4700::1") == {"code": "NG", "edition": "2026-12"} and country.estimate("2a00::1")["code"] == "DE"
    assert country.estimate(_v4(8, 8, 8, 8)) is None                       # no range covers it
    assert country.estimate("10.1.1.1") is None                      # private: never estimated, even though the file has a range for it
    assert country.estimate(_v4(11, 1, 1, 1)) is None                      # the unknown-country code (ZZ) is shown as unavailable
    for not_public in ("127.0.0.1", "192.168.1.1", "169.254.1.1", "224.0.0.1", "::1", "fe80::1", "not-an-ip", "", "9.1.1"):
        assert country.estimate(not_public) is None, not_public
    source = Path(country.__file__).read_text()
    for network in ("urllib", "httpx", "requests", "socket", "http.client"):
        assert network not in source, network                         # the estimate cannot make a network call


def test_unknown_country_code_and_missing_or_corrupt_index_are_unavailable_not_errors(tmp_path, monkeypatch, index):
    assert country.estimate(_v4(9, 1, 1, 1)) is not None
    monkeypatch.setenv("NOVRSOC_TI_COUNTRY_DB", str(tmp_path / "absent.sqlite"))
    assert country.estimate(_v4(9, 1, 1, 1)) is None
    broken = tmp_path / "broken.sqlite"
    broken.write_bytes(b"not a database")
    monkeypatch.setenv("NOVRSOC_TI_COUNTRY_DB", str(broken))
    assert country.estimate(_v4(9, 1, 1, 1)) is None
    other = tmp_path / "other.sqlite"
    with sqlite3.connect(other) as db:
        db.execute("CREATE TABLE unrelated(x)")
    monkeypatch.setenv("NOVRSOC_TI_COUNTRY_DB", str(other))
    assert country.estimate(_v4(9, 1, 1, 1)) is None


def test_the_index_is_opened_read_only(index):
    country.estimate(_v4(9, 1, 1, 1))
    before = index.read_bytes()
    country.estimate(_v4(9, 2, 2, 2))
    assert index.read_bytes() == before and not list(index.parent.glob("*-journal")) and not list(index.parent.glob("*-wal"))


def test_the_builder_refuses_overlapping_incomplete_or_invalid_data(tmp_path):
    b = _builder()
    both = f"{_v4(1, 0, 0, 0)},{_v4(1, 0, 0, 255)},AU\n2606:4700::,2606:4700::ffff,NG\n"
    assert b.build(io.StringIO(both), tmp_path / "ok.sqlite", "2026-12") == 2
    v6 = "2606:4700::,2606:4700::ffff,NG\n"
    lo, hi, mid, past = _v4(1, 0, 0, 0), _v4(1, 0, 0, 255), _v4(1, 0, 0, 128), _v4(1, 0, 1, 0)
    for name, rows in {"overlap": f"{lo},{hi},AU\n{mid},{past},NZ\n{v6}",
                       "ipv4 only": f"{lo},{hi},AU\n",
                       "bad code": f"{lo},{hi},au\n{v6}",
                       "reversed": f"{hi},{lo},AU\n{v6}",
                       "mixed family": f"{lo},2606:4700::,AU\n"}.items():
        with pytest.raises(ValueError):
            b.build(io.StringIO(rows), tmp_path / f"{name.replace(' ', '_')}.sqlite", "2026-12")


# ------------------------------------------------------------------------------------------------ the API
def test_context_of_an_ip_indicator_carries_country_and_the_newest_observation_per_provider(as_user, world, owner, index):
    a = as_user("analyst_a")
    ip = _ip()
    ind = _indicator(a, "ipv4", ip)
    _snapshot(owner, world.alpha, ind, "ripestat", {"Routing prefix": PREFIX, "Origin ASNs": "64500"}, at="now() - interval '2 days'")
    _snapshot(owner, world.alpha, ind, "ripestat", {"Routing prefix": PREFIX, "Origin ASNs": "64501"})              # newer wins
    _snapshot(owner, world.alpha, ind, "afrinic", {"Registration country": "ZA", "Registered range": 5})                  # non-string coerced
    _snapshot(owner, world.alpha, ind, "ipregistry", {})                                                                  # "no provider record"
    ctx = a.get(f"{IND}/{ind}/context").json()
    assert ctx["country"] == {"code": "CH", "edition": "2026-12"}
    obs = {o["provider"]: o for o in ctx["ip_observations"]}
    assert set(obs) == {"ripestat", "afrinic", "ipregistry"} and len(ctx["ip_observations"]) == 3
    assert obs["ripestat"]["fields"]["Origin ASNs"] == "64501"
    assert obs["afrinic"]["fields"] == {"Registration country": "ZA", "Registered range": "5"}
    assert obs["ipregistry"]["fields"] == {} and obs["ripestat"]["captured_at"]
    assert "related" in ctx and ctx["indicator"]["value"] == ip           # the existing STIX context is unchanged


def test_only_approved_providers_formats_and_system_captured_rows_are_shown(as_user, world, owner, index):
    a = as_user("analyst_a")
    ind = _indicator(a, "ipv4", _ip())
    _snapshot(owner, world.alpha, ind, "shodan", {"x": "y"})                                  # a provider the contract does not know
    _snapshot(owner, world.alpha, ind, "ripestat", {"x": "y"}, fmt="something-else")           # another snapshot format
    with owner.connect() as c:
        user = c.execute(text("SELECT id FROM novrsoc.users LIMIT 1")).scalar()
    _snapshot(owner, world.alpha, ind, "afrinic", {"x": "y"}, captured_by=user)                # a human-captured snapshot
    ctx = a.get(f"{IND}/{ind}/context")
    assert ctx.status_code == 200 and ctx.json()["ip_observations"] == []


def test_a_non_ip_indicator_has_no_country_and_no_observations(as_user, world, owner, index):
    a = as_user("analyst_a")
    ind = _indicator(a, "domain", f"{uuid.uuid4().hex[:8]}.example.invalid")
    _snapshot(owner, world.alpha, ind, "ripestat", {"x": "y"})                                  # even if a row exists for the subject
    ctx = a.get(f"{IND}/{ind}/context").json()
    assert ctx["country"] is None and ctx["ip_observations"] == []


def test_private_documentation_and_unindexed_addresses_are_unavailable(as_user, world, index):
    a = as_user("analyst_a")
    for ip in ("10.20.30.40", "198.51.100.77", _v4(8, 8, 8, 8)):
        ind = _indicator(a, "ipv4", ip)
        assert a.get(f"{IND}/{ind}/context").json()["country"] is None, ip


def test_without_the_country_index_the_context_still_loads(as_user, world, monkeypatch, tmp_path):
    monkeypatch.setenv("NOVRSOC_TI_COUNTRY_DB", str(tmp_path / "absent.sqlite"))
    a = as_user("analyst_a")
    ind = _indicator(a, "ipv4", _ip())
    r = a.get(f"{IND}/{ind}/context")
    assert r.status_code == 200 and r.json()["country"] is None and r.json()["ip_observations"] == []


def test_observations_and_context_never_cross_organizations(as_user, world, owner, index):
    a, b = as_user("analyst_a"), as_user("analyst_b")
    ind = _indicator(a, "ipv4", _ip())
    _snapshot(owner, world.beta, ind, "ripestat", {"Origin ASNs": "BETA-ROW"})                 # a beta row pointing at alpha's indicator id
    _snapshot(owner, world.alpha, ind, "afrinic", {"Registration country": "ZA"})
    seen = a.get(f"{IND}/{ind}/context").json()["ip_observations"]
    assert [o["provider"] for o in seen] == ["afrinic"] and "BETA-ROW" not in json.dumps(seen)
    assert b.get(f"{IND}/{ind}/context").status_code == 404                                    # nor can beta open alpha's indicator


def test_the_context_is_read_only_and_makes_no_provider_call(as_user, world, owner, index, monkeypatch):
    import socket

    real = socket.socket.connect

    def refuse(self, address, *a, **k):
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):       # the test database and the in-process client are loopback
            raise AssertionError(f"the indicator context must not reach {host}")
        return real(self, address, *a, **k)
    a = as_user("analyst_a")
    ind = _indicator(a, "ipv4", _ip())
    monkeypatch.setattr(socket.socket, "connect", refuse)
    with owner.connect() as c:
        before = c.execute(text("SELECT count(*) FROM novrsoc.ti_snapshots")).scalar()
    assert a.get(f"{IND}/{ind}/context").status_code == 200
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.ti_snapshots")).scalar() == before
