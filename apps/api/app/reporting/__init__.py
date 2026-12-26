"""Report scheduling and delivery. A schedule requests a report through the SAME generation path as a person (`create_report`), with the
permissions its creator holds now: if the creator has lost reports:manage the schedule is disabled, never run with borrowed rights.

Retry-safe and idempotent: a run's report key derives from the schedule and its due time, a delivery is unique per report, recipient and channel,
a failed run backs off (1, 2, 4 ... up to 24 hours) and a schedule that fails five times in a row is disabled with its last error. Delivery never
carries report content: email says a report is ready and links to it, so access still goes through sign-in and organization checks."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal
from app.authz.catalog import permissions_for
from app.authz.org_resolution import Membership
from app.core.config import Settings
from app.notify import email

log = logging.getLogger("novrsoc.reporting")
INTERVAL = {"daily": "1 day", "weekly": "7 days", "monthly": "1 month"}
MAX_FAILURES = 5
MAX_ATTEMPTS = 5


def _now() -> datetime:
    return datetime.now(timezone.utc)


def members(conn: Connection) -> list:
    return conn.execute(text("SELECT user_id, email, display_name, role_key FROM novrsoc.org_members()")).all()


def next_run(conn: Connection, base: datetime, recurrence: str, after: datetime) -> datetime:
    """The first scheduled time strictly after `after`, stepping from `base` by the recurrence (a missed period is skipped, not replayed)."""
    unit = INTERVAL[recurrence]
    return conn.execute(text("""SELECT t FROM (SELECT :b + (n * CAST(:i AS interval)) AS t FROM generate_series(1, 400) n) s WHERE t > :a ORDER BY t LIMIT 1"""),
                        {"b": base, "i": unit, "a": after}).scalar() or (after + timedelta(days=1))


def principal_for(conn: Connection, org_id: uuid.UUID, user_id: uuid.UUID) -> Principal | None:
    m = next((x for x in members(conn) if x.user_id == user_id), None)
    if not m:
        return None
    org = conn.execute(text("SELECT slug, name FROM novrsoc.organizations WHERE id = :o"), {"o": org_id}).one()
    home = Membership(org_id=org_id, org_slug=str(org.slug), org_name=org.name, role=m.role_key, access_scope="home")
    return Principal(user_id=user_id, email=str(m.email), display_name=m.display_name, role=m.role_key, home=home, memberships=[home],
                     org_id=org_id, cross_org=False, permissions=permissions_for(m.role_key))


def _queue_deliveries(conn: Connection, org_id: uuid.UUID, schedule_id: uuid.UUID, report_id: uuid.UUID) -> int:
    r = conn.execute(text("""INSERT INTO novrsoc.report_deliveries (org_id, schedule_id, report_id, recipient_user_id, channel)
                             SELECT org_id, schedule_id, :r, user_id, channel FROM novrsoc.report_recipients WHERE schedule_id = :s
                             ON CONFLICT (report_id, recipient_user_id, channel) DO NOTHING"""), {"r": report_id, "s": schedule_id})
    return r.rowcount


def run_schedule(conn: Connection, settings: Settings, s, *, now: datetime | None = None) -> bool:
    """Run one schedule once. Returns True when a report was generated."""
    from app.modules.reports import create_report
    from novrsoc_contracts.v1.governance import ReportType
    now = now or _now()
    p = principal_for(conn, s.org_id, s.created_by) if s.created_by else None
    if p is None or not p.has("reports:manage"):
        conn.execute(text("""UPDATE novrsoc.report_schedules SET enabled = false, last_status = 'failed', last_error = 'The schedule owner no longer has permission to generate reports'
                             WHERE id = :i"""), {"i": s.id})
        audit.record("REPORT_SCHEDULE_DISABLED", "failure", org_id=s.org_id, actor_type="system", actor_label="report scheduler", resource_type="report_schedule",
                     resource_id=str(s.id), details={"reason": "owner_lost_permission"})
        return False
    try:
        with conn.begin_nested():
            r = create_report(conn, p, settings, type=ReportType(s.report_type), format=s.format, start=now - timedelta(days=s.period_days), end=now,
                              key=f"sched-{s.id}-{int(s.next_run_at.timestamp())}", request_id="report-scheduler")
            queued = _queue_deliveries(conn, s.org_id, s.id, r.id)
            conn.execute(text("""UPDATE novrsoc.report_schedules SET last_run_at = :n, last_report_id = :r, last_status = 'generated', last_error = '', consecutive_failures = 0,
                                 next_run_at = :nx WHERE id = :i"""), {"n": now, "r": r.id, "nx": next_run(conn, s.next_run_at, s.recurrence, now), "i": s.id})
        audit.record("REPORT_SCHEDULE_RAN", "success", org_id=s.org_id, actor_type="system", actor_label="report scheduler", resource_type="report_schedule",
                     resource_id=str(s.id), details={"report_id": str(r.id), "deliveries_queued": queued})
        return True
    except Exception as e:  # recorded on the schedule; the next due schedule still runs
        fails = s.consecutive_failures + 1
        back = timedelta(hours=min(2 ** (fails - 1), 24))
        conn.execute(text("""UPDATE novrsoc.report_schedules SET last_status = 'failed', last_error = :e, consecutive_failures = :f, next_run_at = :nx,
                             enabled = (:f < :m) WHERE id = :i"""), {"e": f"{type(e).__name__}: {str(e)[:300]}", "f": fails, "nx": now + back, "m": MAX_FAILURES, "i": s.id})
        audit.record("REPORT_SCHEDULE_FAILED", "failure", org_id=s.org_id, actor_type="system", actor_label="report scheduler", resource_type="report_schedule",
                     resource_id=str(s.id), details={"error": type(e).__name__, "failures": fails})
        log.warning("scheduled report failed: %s", type(e).__name__)
        return False


def run_due(conn: Connection, settings: Settings, limit: int = 10) -> int:
    due = conn.execute(text("SELECT * FROM novrsoc.report_schedules WHERE enabled AND next_run_at <= now() ORDER BY next_run_at LIMIT :n FOR UPDATE SKIP LOCKED"), {"n": limit}).all()
    return sum(1 for s in due if run_schedule(conn, settings, s))


def _backoff(attempts: int) -> timedelta:
    return timedelta(minutes=min(5 * 2 ** (attempts - 1), 360))


def deliver_pending(conn: Connection, settings: Settings, limit: int = 50) -> dict:
    out = {"sent": 0, "failed": 0, "skipped": 0, "retry": 0}
    rows = conn.execute(text("""SELECT d.*, r.report_type FROM novrsoc.report_deliveries d JOIN novrsoc.report_requests r ON r.id = d.report_id
                                WHERE d.status = 'pending' AND d.next_attempt_at <= now() ORDER BY d.next_attempt_at LIMIT :n FOR UPDATE OF d SKIP LOCKED"""), {"n": limit}).all()
    people = {m.user_id: m for m in members(conn)}
    for d in rows:
        who = people.get(d.recipient_user_id)
        pref = conn.execute(text("SELECT * FROM novrsoc.notification_pref(:u)"), {"u": d.recipient_user_id}).first()
        status, err = "sent", ""
        if who is None:
            status, err = "skipped", "The recipient is no longer a member of the organization"
        elif pref and ((d.channel == "email" and not pref.email_enabled) or (d.channel == "in_app" and not pref.in_app_enabled) or "report_ready" in (pref.muted_kinds or [])):
            status, err = "skipped", "The recipient turned this notification off"
        elif d.channel == "in_app":
            conn.execute(text("""INSERT INTO novrsoc.notifications (org_id, user_id, kind, title, body, link) VALUES (:o, :u, 'report_ready', :t, :b, :l)"""),
                         {"o": d.org_id, "u": d.recipient_user_id, "t": "A scheduled report is ready", "b": d.report_type.replace("_", " "), "l": f"/app/reports/{d.report_id}"})
        else:
            result = email.send(settings, [str(who.email)], "A scheduled report is ready", f"Your {d.report_type.replace('_', ' ')} report is ready. Sign in to read it.",
                                link_path=f"/app/reports/{d.report_id}")
            if result != "sent":
                status, err = "failed", result[:300]
        attempts = d.attempts + 1
        if status == "failed" and attempts < MAX_ATTEMPTS and not err.startswith("not configured"):
            conn.execute(text("UPDATE novrsoc.report_deliveries SET attempts = :a, last_error = :e, next_attempt_at = :n WHERE id = :i"), {"a": attempts, "e": err, "n": _now() + _backoff(attempts), "i": d.id})
            out["retry"] += 1
            continue
        conn.execute(text("UPDATE novrsoc.report_deliveries SET status = :s, attempts = :a, last_error = :e, delivered_at = CASE WHEN :s = 'sent' THEN now() END WHERE id = :i"),
                     {"s": status, "a": attempts, "e": err, "i": d.id})
        out[status] += 1
        audit.record("REPORT_DELIVERY_" + status.upper(), "success" if status == "sent" else "failure", org_id=d.org_id, actor_type="system", actor_label="report scheduler",
                     resource_type="report", resource_id=str(d.report_id), details={"channel": d.channel, "attempts": attempts})
    return out
