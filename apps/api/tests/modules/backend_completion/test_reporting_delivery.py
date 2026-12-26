"""Report schedules, recipients, delivery, retry and disablement, with organization boundaries and audit."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import reporting
from app.db.session import set_context


def _mk(who, bc, **kw):
    body = {"name": f"sched-{uuid.uuid4().hex[:6]}", "type": "organization_summary", "recurrence": "weekly", "period_days": 30, "format": "json", **kw}
    return who("mgr1").post("/api/v1/reports/schedules", body, org=bc.one)


def _sched_row(owner, sid):
    with owner.connect() as c:
        return c.execute(text("SELECT * FROM novrsoc.report_schedules WHERE id = :i"), {"i": sid}).one()


def test_create_list_update_delete_and_permissions(who, bc):
    r = _mk(who, bc)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert r.json()["enabled"] and r.json()["last_status"] == "never"
    assert any(s["id"] == sid for s in who("mgr1").get("/api/v1/reports/schedules", org=bc.one).json()["items"])
    # An executive may read schedules but not manage them.
    assert who("exe1").get("/api/v1/reports/schedules", org=bc.one).status_code == 200
    assert who("exe1").post("/api/v1/reports/schedules", {"name": "nope-x", "type": "organization_summary", "recurrence": "daily"}, org=bc.one).status_code == 403
    assert who("exe1").patch(f"/api/v1/reports/schedules/{sid}", {"enabled": False}, org=bc.one).status_code == 403
    p = who("mgr1").patch(f"/api/v1/reports/schedules/{sid}", {"enabled": False, "recurrence": "daily"}, org=bc.one)
    assert p.status_code == 200 and p.json()["enabled"] is False and p.json()["recurrence"] == "daily"
    assert who("mgr1").delete(f"/api/v1/reports/schedules/{sid}", org=bc.one).status_code == 204
    assert who("mgr1").patch(f"/api/v1/reports/schedules/{sid}", {"enabled": True}, org=bc.one).status_code == 404


def test_other_organization_cannot_see_or_change_a_schedule(who, bc):
    sid = _mk(who, bc).json()["id"]
    assert all(s["id"] != sid for s in who("mgr2").get("/api/v1/reports/schedules", org=bc.two).json()["items"])
    assert who("mgr2").patch(f"/api/v1/reports/schedules/{sid}", {"enabled": False}, org=bc.two).status_code == 404
    assert who("mgr2").post(f"/api/v1/reports/schedules/{sid}/run", org=bc.two).status_code == 404
    assert who("mgr2").delete(f"/api/v1/reports/schedules/{sid}", org=bc.two).status_code == 404
    # Naming the other organization in the header is refused for someone with no access to it.
    assert who("mgr2").get("/api/v1/reports/schedules", org=bc.one).status_code in (403, 404)


@pytest.mark.parametrize("recurrence", ["daily", "weekly", "monthly"])
def test_recurrence_steps_from_the_schedule_not_from_the_run(owner, recurrence):
    base = datetime(2030, 1, 31, 9, 0, tzinfo=timezone.utc)
    with owner.connect() as c:
        nxt = reporting.next_run(c, base, recurrence, base + timedelta(minutes=5))
    assert nxt > base
    assert {"daily": timedelta(days=1), "weekly": timedelta(days=7)}.get(recurrence, timedelta(days=28)) <= nxt - base <= timedelta(days=31)
    # A long outage skips the missed periods instead of replaying them.
    with owner.connect() as c:
        late = reporting.next_run(c, base, recurrence, base + timedelta(days=90))
    assert late > base + timedelta(days=90)


def test_recipients_must_be_members_of_the_same_organization(who, bc, owner):
    sid = _mk(who, bc).json()["id"]
    ok = who("mgr1").post(f"/api/v1/reports/schedules/{sid}/recipients", {"user_id": str(bc.users["ana1"]), "channel": "in_app"}, org=bc.one)
    assert ok.status_code == 201, ok.text
    bad = who("mgr1").post(f"/api/v1/reports/schedules/{sid}/recipients", {"user_id": str(bc.users["ana2"]), "channel": "email"}, org=bc.one)
    assert bad.status_code in (403, 404, 409, 422), bad.text
    cand = {c["user_id"] for c in who("mgr1").get("/api/v1/reports/schedules/candidates", org=bc.one).json()["items"]}
    assert str(bc.users["ana1"]) in cand and str(bc.users["ana2"]) not in cand
    # The database refuses it even if the API were bypassed.
    with pytest.raises(DBAPIError):
        with owner.begin() as c:
            c.execute(text("INSERT INTO novrsoc.report_recipients (org_id, schedule_id, user_id, channel) VALUES (:o, :s, :u, 'in_app')"),
                      {"o": bc.one, "s": sid, "u": bc.users["ana2"]})


def test_run_now_uses_create_report_queues_in_app_delivery_and_audits(who, bc, owner, app_engine, fixture_settings):
    sid = _mk(who, bc, recipients=[{"user_id": str(bc.users["ana1"]), "channel": "in_app"}]).json()["id"]
    r = who("mgr1").post(f"/api/v1/reports/schedules/{sid}/run", org=bc.one)
    assert r.status_code == 200, r.text
    assert r.json()["last_status"] == "generated" and r.json()["last_report_id"]
    rid = r.json()["last_report_id"]
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.report_requests WHERE id = :i AND org_id = :o"), {"i": rid, "o": bc.one}).scalar() == 1
    with app_engine.begin() as c:
        set_context(c, org_id=bc.one)
        out = reporting.deliver_pending(c, fixture_settings)
    assert out["sent"] >= 1
    with owner.connect() as c:
        n = c.execute(text("SELECT count(*) FROM novrsoc.notifications WHERE user_id = :u AND link = :l"), {"u": bc.users["ana1"], "l": f"/app/reports/{rid}"}).scalar()
        assert n == 1
        assert c.execute(text("SELECT status FROM novrsoc.report_deliveries WHERE report_id = :r"), {"r": rid}).scalar() == "sent"
        actions = {a for (a,) in c.execute(text("SELECT action FROM novrsoc.audit_events WHERE org_id = :o"), {"o": bc.one})}
    assert {"REPORT_SCHEDULE_CREATED", "REPORT_SCHEDULE_RAN", "REPORT_DELIVERY_SENT"} <= actions or {"REPORT_SCHEDULE_RAN", "REPORT_DELIVERY_SENT"} <= actions
    hist = who("mgr1").get("/api/v1/reports/deliveries", org=bc.one).json()
    assert any(d["report_id"] == rid and d["status"] == "sent" for d in hist["items"])
    assert all(d["report_id"] != rid for d in who("mgr2").get("/api/v1/reports/deliveries", org=bc.two).json()["items"])


def test_running_twice_does_not_duplicate_deliveries(who, bc, owner, app_engine, fixture_settings):
    sid = _mk(who, bc, recipients=[{"user_id": str(bc.users["ana1"]), "channel": "in_app"}]).json()["id"]
    with app_engine.begin() as c:
        set_context(c, org_id=bc.one)
        s = c.execute(text("SELECT * FROM novrsoc.report_schedules WHERE id = :i"), {"i": sid}).one()
        assert reporting.run_schedule(c, fixture_settings, s, now=s.next_run_at + timedelta(seconds=1))
        assert reporting.run_schedule(c, fixture_settings, s, now=s.next_run_at + timedelta(seconds=2))   # same slot: same idempotency key
    with owner.connect() as c:
        reports = c.execute(text("SELECT DISTINCT last_report_id FROM novrsoc.report_schedules WHERE id = :i"), {"i": sid}).all()
        d = c.execute(text("SELECT count(*) FROM novrsoc.report_deliveries WHERE schedule_id = :s"), {"s": sid}).scalar()
    assert len(reports) == 1 and d == 1


def test_email_delivery_retries_with_backoff_then_fails_and_can_be_retried(who, bc, owner, app_engine, fixture_settings, monkeypatch):
    calls = []
    monkeypatch.setattr(reporting.email, "send", lambda *a, **k: (calls.append(1), "failed (HTTP 503)")[1])
    sid = _mk(who, bc, recipients=[{"user_id": str(bc.users["ana1"]), "channel": "email"}]).json()["id"]
    rid = who("mgr1").post(f"/api/v1/reports/schedules/{sid}/run", org=bc.one).json()["last_report_id"]
    for attempt in range(1, 6):
        with owner.begin() as c:   # make the delivery due again, as the clock would
            c.execute(text("UPDATE novrsoc.report_deliveries SET next_attempt_at = now() - interval '1 second' WHERE report_id = :r AND status = 'pending'"), {"r": rid})
        with app_engine.begin() as c:
            set_context(c, org_id=bc.one)
            reporting.deliver_pending(c, fixture_settings)
        with owner.connect() as c:
            d = c.execute(text("SELECT status, attempts, next_attempt_at, last_error FROM novrsoc.report_deliveries WHERE report_id = :r"), {"r": rid}).one()
        assert d.attempts == attempt
        if attempt < 5:
            assert d.status == "pending" and d.next_attempt_at > datetime.now(timezone.utc) + timedelta(minutes=4)
    assert d.status == "failed" and "503" in d.last_error and len(calls) == 5
    with owner.connect() as c:
        did = c.execute(text("SELECT id FROM novrsoc.report_deliveries WHERE report_id = :r"), {"r": rid}).scalar()
    assert who("exe1").post(f"/api/v1/reports/deliveries/{did}/retry", org=bc.one).status_code == 403
    assert who("mgr2").post(f"/api/v1/reports/deliveries/{did}/retry", org=bc.two).status_code == 404
    assert who("mgr1").post(f"/api/v1/reports/deliveries/{did}/retry", org=bc.one).status_code == 200
    monkeypatch.setattr(reporting.email, "send", lambda *a, **k: "sent")
    with app_engine.begin() as c:
        set_context(c, org_id=bc.one)
        reporting.deliver_pending(c, fixture_settings)
    with owner.connect() as c:
        assert c.execute(text("SELECT status FROM novrsoc.report_deliveries WHERE id = :i"), {"i": did}).scalar() == "sent"


def test_email_not_configured_fails_immediately_and_recipient_prefs_are_honoured(who, bc, owner, app_engine, fixture_settings, monkeypatch):
    monkeypatch.setattr(reporting.email, "send", lambda *a, **k: "not configured: no email provider key")
    sid = _mk(who, bc, recipients=[{"user_id": str(bc.users["ana1"]), "channel": "email"}]).json()["id"]
    rid = who("mgr1").post(f"/api/v1/reports/schedules/{sid}/run", org=bc.one).json()["last_report_id"]
    with app_engine.begin() as c:
        set_context(c, org_id=bc.one)
        reporting.deliver_pending(c, fixture_settings)
    with owner.connect() as c:
        d = c.execute(text("SELECT status, attempts, last_error FROM novrsoc.report_deliveries WHERE report_id = :r"), {"r": rid}).one()
    assert d.status == "failed" and d.attempts == 1 and d.last_error.startswith("not configured")
    # A recipient who turned in-app notifications off is skipped, not notified.
    ana = who("ana1")
    assert ana.put("/api/v1/account/notification-preferences", {"email_enabled": True, "in_app_enabled": False, "muted_kinds": []}).status_code == 200
    sid2 = _mk(who, bc, recipients=[{"user_id": str(bc.users["ana1"]), "channel": "in_app"}]).json()["id"]
    rid2 = who("mgr1").post(f"/api/v1/reports/schedules/{sid2}/run", org=bc.one).json()["last_report_id"]
    with app_engine.begin() as c:
        set_context(c, org_id=bc.one)
        out = reporting.deliver_pending(c, fixture_settings)
    assert out["skipped"] >= 1
    with owner.connect() as c:
        assert c.execute(text("SELECT status FROM novrsoc.report_deliveries WHERE report_id = :r"), {"r": rid2}).scalar() == "skipped"
    ana.put("/api/v1/account/notification-preferences", {"email_enabled": True, "in_app_enabled": True, "muted_kinds": []})


def test_five_consecutive_failures_disable_the_schedule(who, bc, owner, app_engine, fixture_settings, monkeypatch):
    sid = _mk(who, bc).json()["id"]
    import app.modules.reports as rm

    def boom(*a, **k):
        raise RuntimeError("builder exploded")
    monkeypatch.setattr(rm, "create_report", boom)
    for i in range(5):
        with app_engine.begin() as c:
            set_context(c, org_id=bc.one)
            s = c.execute(text("SELECT * FROM novrsoc.report_schedules WHERE id = :i"), {"i": sid}).one()
            assert reporting.run_schedule(c, fixture_settings, s) is False
        row = _sched_row(owner, sid)
        assert row.consecutive_failures == i + 1 and row.last_status == "failed"
        assert row.enabled is (i + 1 < 5)
        if i + 1 < 5:
            assert row.next_run_at > datetime.now(timezone.utc) + timedelta(minutes=30) * (2 ** i) / 2   # exponential backoff, in hours
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.audit_events WHERE org_id = :o AND action = 'REPORT_SCHEDULE_FAILED' AND resource_id = :r"),
                         {"o": bc.one, "r": sid}).scalar() == 5


def test_schedule_is_disabled_when_its_owner_loses_the_right_to_generate(who, bc, owner, app_engine, fixture_settings):
    sid = _mk(who, bc).json()["id"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.memberships SET role_key = 'executive' WHERE user_id = :u AND org_id = :o"), {"u": bc.users["mgr1"], "o": bc.one})
    try:
        with app_engine.begin() as c:
            set_context(c, org_id=bc.one)
            s = c.execute(text("SELECT * FROM novrsoc.report_schedules WHERE id = :i"), {"i": sid}).one()
            assert reporting.run_schedule(c, fixture_settings, s) is False
        row = _sched_row(owner, sid)
        assert row.enabled is False and "permission" in row.last_error
    finally:
        with owner.begin() as c:
            c.execute(text("UPDATE novrsoc.memberships SET role_key = 'soc_manager' WHERE user_id = :u AND org_id = :o"), {"u": bc.users["mgr1"], "o": bc.one})
