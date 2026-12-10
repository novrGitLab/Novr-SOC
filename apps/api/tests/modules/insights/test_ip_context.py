import pytest

from app.core.errors import ApiError
from app.insights.ip_context import enrich_indicator, lookup


def test_network_and_location_are_different_evidence():
    def ripe(url, **kwargs):
        assert kwargs == {"params": {"resource": "196.1.0.1"}}
        return {"status": "ok", "data": {"prefix": "196.1.0.0/24", "asns": [123]}}
    def afrinic(url):
        return {"objectClassName": "ip network", "startAddress": "196.1.0.0", "endAddress": "196.1.0.255", "country": "MU"}
    def registry(url, **kwargs):
        assert kwargs["headers"]["Authorization"] == "ApiKey test"
        return {"ip": "196.1.0.1", "location": {"country": {"code": "MU"}, "city": None}}
    assert lookup("ripestat", "196.1.0.1", fetch=ripe)["Origin ASNs"] == "123"
    assert lookup("afrinic", "196.1.0.1", fetch=afrinic)["Registration country"] == "MU"
    assert lookup("ipregistry", "196.1.0.1", "test", fetch=registry) == {"Estimated country": "MU"}
    assert lookup("afrinic", "1.1.1.1", fetch=lambda url: None) == {}
    with pytest.raises(ApiError):
        lookup("afrinic", "1.1.1.1", fetch=afrinic)
    with pytest.raises(ApiError):
        lookup("ipregistry", "1.1.1.1")


@pytest.mark.parametrize("value", ["127.0.0.1","10.0.0.1","169.254.169.254","224.0.0.1","::1","fe80::1","::ffff:1.1.1.1","::","1.2.3.4/24"])
def test_refuses_nonpublic_input_before_network(value):
    with pytest.raises(ValueError):
        lookup("ripestat", value, fetch=lambda *a, **kw: pytest.fail("unexpected call"))


def test_only_clear_tenant_ip_is_sent_and_fresh_result_is_reused(world, app_engine, as_user):
    analyst = as_user("analyst_a")
    endpoint = "/api/v1/insights/indicators"
    values = [("196.1.0.1", "clear"), ("1.1.1.1", "amber")]
    response = analyst.post(endpoint, {"source": "context-test", "indicators": [
        {"type": "ipv4", "value": value, "tlp": tlp, "source": "context-test",
         "first_seen_at": "2026-11-01T00:00:00Z", "confidence": 40} for value, tlp in values]})
    assert response.status_code == 200
    ids = {row["tlp"]: row["id"] for row in analyst.get(endpoint).json()["items"] if row["provenance"]["source"] == "context-test"}

    def unexpected(*args, **kwargs):
        pytest.fail("A provider was called for an unauthorized or cached lookup")

    def reference(url, **kwargs):
        return {"ip": "196.1.0.1", "location": {"country": {"code": "MU"}, "city": None}}

    with app_engine.begin() as conn:
        for org, indicator in [(world.beta, ids["clear"]), (world.alpha, ids["amber"])]:
            with pytest.raises(ValueError):
                enrich_indicator(conn, org, indicator, "ipregistry", "test", fetch=unexpected)
        assert enrich_indicator(conn, world.alpha, ids["clear"], "ipregistry", "test", fetch=reference) == "stored"
        assert enrich_indicator(conn, world.alpha, ids["clear"], "ipregistry", "test", fetch=unexpected) == "cached"
    detail = endpoint + "/" + ids["clear"] + "/context"
    observation, = analyst.get(detail).json()["ip_observations"]
    assert observation["provider"] == "ipregistry" and observation["fields"] == {"Estimated country": "MU"}
    assert as_user("manager_b").get(detail).status_code == 404
