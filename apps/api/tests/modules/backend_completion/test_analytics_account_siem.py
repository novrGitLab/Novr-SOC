"""Analytics, account security and SIEM: results, permissions, and organization boundaries."""
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from tests.conftest import PASSWORD

ANALYTICS = ["alerts", "cases", "vulnerabilities", "assets", "soar", "intel", "reports", "email", "brand", "cnii"]


@pytest.mark.parametrize("name", ANALYTICS)
def test_analytics_endpoints_answer_for_a_manager_and_validate_the_window(who, bc, alerts, name):
    r = who("mgr1").get(f"/api/v1/analytics/{name}?days=30&bucket=week", org=bc.one)
    assert r.status_code == 200, f"{name}: {r.text}"
    body = r.json()
    assert body["days"] == 30 and body["bucket"] == "week"
    assert who("mgr1").get(f"/api/v1/analytics/{name}?days=0", org=bc.one).status_code == 422
    assert who("mgr1").get(f"/api/v1/analytics/{name}?days=367", org=bc.one).status_code == 422
    assert who("mgr1").get(f"/api/v1/analytics/{name}?bucket=hour", org=bc.one).status_code == 422


def test_alert_analytics_count_only_the_callers_organization(who, bc, alerts):
    one = who("mgr1").get("/api/v1/analytics/alerts?days=7", org=bc.one).json()
    two = who("mgr2").get("/api/v1/analytics/alerts?days=7", org=bc.two).json()
    assert one["total"] == 7 and two["total"] == 7
    assert sum(one["by_severity"].values()) == 7
    assert any("MTTD" in n for n in one["notes"]) and "mttd" not in str(one.keys()).lower()
    assert who("mgr2").get("/api/v1/analytics/alerts", org=bc.one).status_code in (403, 404)


def test_overview_is_role_adaptive_and_never_empty_for_a_forbidden_section(who, bc):
    ov = who("exe1").get("/api/v1/analytics/overview?days=30", org=bc.one)
    assert ov.status_code == 200, ov.text
    states = {s["key"]: s["state"] for s in ov.json()["sections"]}
    assert states["alerts"] == "not_permitted" and ov.json().get("alerts") in (None, {})
    mg = {s["key"]: s["state"] for s in who("mgr1").get("/api/v1/analytics/overview?days=30", org=bc.one).json()["sections"]}
    assert mg["alerts"] == "ok"
    assert who("exe1").get("/api/v1/analytics/alerts", org=bc.one).status_code == 403


def test_unauthenticated_requests_are_refused(fixture_app):
    c = TestClient(fixture_app)
    for p in ("/api/v1/analytics/alerts", "/api/v1/siem/events", "/api/v1/account/sessions", "/api/v1/reports/schedules", "/api/v1/vlm/risk/runs"):
        assert c.get(p).status_code == 401, p


# ------------------------------------------------------------------ account security
def test_sessions_list_current_revoke_others_and_cannot_revoke_foreign(who, bc, fixture_app):
    other = TestClient(fixture_app)
    r = other.post("/api/v1/auth/login", json={"email": f"ana1-{bc.tag}@test.novrsoc.invalid", "password": PASSWORD})
    assert r.status_code == 200
    ana = who("ana1")
    lst = ana.get("/api/v1/account/sessions").json()["items"]
    assert sum(1 for s in lst if s["current"]) == 1 and len(lst) >= 2
    cur = next(s for s in lst if s["current"])
    assert ana.delete(f"/api/v1/account/sessions/{cur['id']}").status_code == 404           # sign out through /auth/logout instead
    mine_other = next(s for s in lst if not s["current"])
    # Another user cannot see or revoke it.
    mgr = who("mgr1")
    assert all(s["id"] != mine_other["id"] for s in mgr.get("/api/v1/account/sessions").json()["items"])
    assert mgr.delete(f"/api/v1/account/sessions/{mine_other['id']}").status_code == 404
    assert ana.delete(f"/api/v1/account/sessions/{mine_other['id']}").status_code == 200
    assert other.get("/api/v1/auth/me").status_code == 401
    # Revoke-others leaves the current one.
    other2 = TestClient(fixture_app)
    assert other2.post("/api/v1/auth/login", json={"email": f"ana1-{bc.tag}@test.novrsoc.invalid", "password": PASSWORD}).status_code == 200
    n = ana.post("/api/v1/account/sessions/revoke-others").json()["revoked"]
    assert n >= 1
    after = ana.get("/api/v1/account/sessions").json()["items"]
    assert len(after) == 1 and after[0]["current"]
    assert ana.get("/api/v1/account/security-history").status_code == 200


def test_session_revoke_requires_csrf_and_login(who, fixture_app):
    c = TestClient(fixture_app)
    assert c.post("/api/v1/account/sessions/revoke-others").status_code in (401, 403)
    assert who("ana1").c.post("/api/v1/account/sessions/revoke-others").status_code == 403    # cookie but no CSRF header


def test_notification_preferences_round_trip_validate_and_stay_private(who, bc):
    a, b = who("ana1"), who("mgr1")
    assert a.get("/api/v1/account/notification-preferences").json() == {"email_enabled": True, "in_app_enabled": True, "muted_kinds": []}
    r = a.put("/api/v1/account/notification-preferences", {"email_enabled": False, "in_app_enabled": True, "muted_kinds": ["report_ready", "report_ready"]})
    assert r.status_code == 200 and r.json()["muted_kinds"] == ["report_ready"] and r.json()["email_enabled"] is False
    assert a.get("/api/v1/account/notification-preferences").json()["email_enabled"] is False
    assert b.get("/api/v1/account/notification-preferences").json()["email_enabled"] is True           # someone else's choice is not mine
    assert a.put("/api/v1/account/notification-preferences", {"email_enabled": True, "in_app_enabled": True, "muted_kinds": ["Bad Kind!"]}).status_code == 422
    a.put("/api/v1/account/notification-preferences", {"email_enabled": True, "in_app_enabled": True, "muted_kinds": []})


def test_security_history_shows_own_events_only(who, bc, owner):
    h = who("mgr1").get("/api/v1/account/security-history?limit=50").json()
    assert h["items"] and all(e["action"] for e in h["items"])
    assert any(e["action"] == "LOGIN_SUCCEEDED" for e in h["items"])
    other = who("mgr2").get("/api/v1/account/security-history").json()["items"]
    assert not ({e["occurred_at"] for e in h["items"]} & {e["occurred_at"] for e in other if e["action"] != "LOGIN_SUCCEEDED"})
    assert who("mgr1").get("/api/v1/account/security-history?limit=500").status_code == 422
    with owner.connect() as c:    # the account actions above were audited
        acts = {a for (a,) in c.execute(text("SELECT action FROM novrsoc.audit_events WHERE actor_id = :u"), {"u": bc.users["ana1"]})}
    assert "ACCOUNT_NOTIFICATION_PREFS_CHANGED" in acts


# ------------------------------------------------------------------ SIEM
def test_event_search_filters_pagination_and_detail(who, bc, alerts):
    g = who("mgr1")
    page = g.get("/api/v1/siem/events?limit=3", org=bc.one)
    assert page.status_code == 200, page.text
    first = page.json()
    assert len(first["items"]) == 3 and first["next_cursor"]
    seen = {e["id"] for e in first["items"]}
    nxt = g.get(f"/api/v1/siem/events?limit=10&cursor={first['next_cursor']}", org=bc.one).json()
    assert not (seen & {e["id"] for e in nxt["items"]})
    assert g.get("/api/v1/siem/events?severity=critical", org=bc.one).json()["items"] and all(e["severity"] == "critical" for e in g.get("/api/v1/siem/events?severity=critical", org=bc.one).json()["items"])
    assert all("ssh" in e["rule_description"] for e in g.get("/api/v1/siem/events?q=ssh", org=bc.one).json()["items"])
    assert g.get("/api/v1/siem/events?q=%25", org=bc.one).json()["items"] == []                       # a wildcard is text, not a pattern
    assert g.get("/api/v1/siem/events?severity=bogus", org=bc.one).status_code == 422
    assert g.get("/api/v1/siem/events?cursor=garbage", org=bc.one).status_code == 422
    assert g.get("/api/v1/siem/events?src_ip=not-an-ip", org=bc.one).status_code == 422
    assert g.get("/api/v1/siem/events?start=2020-01-01T00:00:00Z&end=2026-12-31T00:00:00Z", org=bc.one).status_code == 422   # over 90 days
    d = g.get(f"/api/v1/siem/events/{alerts['one'][0]}", org=bc.one)
    assert d.status_code == 200 and d.json()["raw"] == {"k": 1}
    # Org two's alert is invisible to org one, by id and in search.
    assert g.get(f"/api/v1/siem/events/{alerts['two'][0]}", org=bc.one).status_code == 404
    assert all(e["id"] not in {str(i) for i in alerts["two"]} for e in g.get("/api/v1/siem/events?limit=100", org=bc.one).json()["items"])
    assert who("exe1").get("/api/v1/siem/events", org=bc.one).status_code == 403


def test_rules_correlation_sources_and_retention(who, bc, alerts, owner):
    g = who("mgr1")
    rules = g.get("/api/v1/siem/rules?days=30", org=bc.one).json()
    assert {u["rule_id"] for u in rules["unmanaged"]} >= {"5710", "5503"} or rules["items"]
    corr = g.get("/api/v1/siem/correlation?hours=48", org=bc.one).json()
    assert corr["same_rule_many_hosts"] and corr["one_address_many_hosts"]
    assert all(grp["distinct"] >= 2 for grp in corr["same_rule_many_hosts"])
    assert g.get("/api/v1/siem/correlation?hours=0", org=bc.one).status_code == 422
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.log_sources (org_id, name, kind, source_ip, match_value, device_type, protocol, authorization_reference, enabled)
                          VALUES (:o, :n, 'syslog', CAST(:ip AS inet), CAST(:ipt AS text), 'firewall', 'udp', 'bc-validation', true)"""),
                  {"o": bc.one, "n": f"fw-{bc.tag}", "ip": f"198.51.100.{int(bc.tag, 16) % 200 + 1}", "ipt": f"198.51.100.{int(bc.tag, 16) % 200 + 1}"})
    health = g.get("/api/v1/siem/sources/health", org=bc.one).json()
    row = next(s for s in health["sources"] if s["name"] == f"fw-{bc.tag}")
    assert row["health"] == "never_seen"            # an unheard source is not reported healthy
    assert all(s["name"] != f"fw-{bc.tag}" for s in who("mgr2").get("/api/v1/siem/sources/health", org=bc.two).json()["sources"])
    ret = g.get("/api/v1/siem/retention", org=bc.one).json()
    assert ret["storage_bytes"] is None             # whole-table sizes are for platform administrators only
    assert next(d for d in ret["datasets"] if d["dataset"] == "alerts")["rows"] == 7
    assert any("append-only" in d["policy"].lower() for d in ret["datasets"])
