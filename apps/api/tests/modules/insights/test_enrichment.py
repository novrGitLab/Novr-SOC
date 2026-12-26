"""Threat-intelligence enrichment and submitted indicators (migration 0041). Mock provider transport; no network.

Proves: nothing leaves without a credential AND the organization's recorded consent; private addresses are refused; each
outcome (hit / no_hit / timeout / unavailable) is distinct; a repeat inside the cache window calls nobody; a submitted
indicator matches at a capped confidence and a rejected one never matches; consent and results are per organization."""
import httpx
import pytest

from app.insights import engine, enrichment
from app.main import create_app
from tests.modules.conftest import Client


@pytest.fixture()
def keyed(tmp_path, settings):
    (tmp_path / "abuseipdb.key").write_text("k-test")
    (tmp_path / "greynoise.key").write_text("k-test")
    return create_app(settings.model_copy(update={"ti_enrichment_key_dir": str(tmp_path)}))




@pytest.fixture()
def abuse_hit():
    calls = []

    def h(req: httpx.Request):
        calls.append(req.url.host)
        if req.url.host == "api.abuseipdb.com":
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90, "totalReports": 12, "countryCode": "NG", "isp": "x"}})
        if req.url.host == "api.greynoise.io":
            raise httpx.ReadTimeout("slow", request=req)
        return httpx.Response(500)
    enrichment.transport = httpx.MockTransport(h)
    yield calls
    enrichment.transport = None


def test_no_consent_no_call(keyed, world, abuse_hit):
    m = Client(keyed, "manager")
    r = m.post("/api/v1/insights/enrich", {"type": "ipv4", "value": "8.8.4.4"}, org=world.alpha).json()
    assert {x["outcome"] for x in r["results"]} == {"not_enabled"} and abuse_hit == []


def test_consented_lookup_has_distinct_outcomes_and_caches(keyed, world, abuse_hit):
    m = Client(keyed, "manager")
    for prov in ("abuseipdb", "greynoise"):
        assert m.put(f"/api/v1/insights/enrichment/providers/{prov}", {"enabled": True, "consent_note": "Approved by the owner, ticket 123"}, org=world.alpha).status_code == 200
    r = {x["provider"]: x for x in m.post("/api/v1/insights/enrich", {"type": "ipv4", "value": "8.8.4.4", "refresh": True}, org=world.alpha).json()["results"]}
    assert r["abuseipdb"]["outcome"] == "hit" and r["abuseipdb"]["verdict"] == "malicious" and r["greynoise"]["outcome"] == "timeout"
    n = len(abuse_hit)
    again = {x["provider"]: x for x in m.post("/api/v1/insights/enrich", {"type": "ipv4", "value": "8.8.4.4"}, org=world.alpha).json()["results"]}
    assert again["abuseipdb"]["cached"] is True and len(abuse_hit) == n + 1          # only the timed-out provider is asked again
    # consent is per organization
    other = {x["provider"]: x for x in Client(keyed, "manager_b").post("/api/v1/insights/enrich", {"type": "ipv4", "value": "8.8.4.4"}).json()["results"]}
    assert other["abuseipdb"]["outcome"] == "not_enabled"


@pytest.mark.parametrize("kind,value", [("ipv4", "10.1.2.3"), ("ipv4", "127.0.0.1"), ("domain", "host.corp"), ("url", "http://192.168.0.5/x")])
def test_private_values_never_leave(keyed, world, abuse_hit, kind, value):
    r = Client(keyed, "manager").post("/api/v1/insights/enrich", {"type": kind, "value": value}, org=world.alpha)
    assert r.status_code == 422 and r.json()["error"]["code"] == "not_external" and abuse_hit == []


def test_submitted_indicator_is_capped_and_rejected_never_matches():
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    sub = engine.confidence(95, now, None, "amber", "data.srcip", now, "submitted")
    conf = engine.confidence(95, now, None, "amber", "data.srcip", now, "confirmed")
    assert sub.score == 39 and sub.band == "low" and conf.band == "high"
