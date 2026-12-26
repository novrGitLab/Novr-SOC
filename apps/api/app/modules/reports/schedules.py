"""Report schedules, recipients and delivery history (reports:manage to change, reports:read to see). Organization scoped by row-level
security; recipients are members of the same organization (the database refuses anyone else)."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from app import reporting
from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.notify import email
from novrsoc_contracts.v1.reporting import (ChannelList, ChannelState, DeliveryList, DeliveryView, MemberCandidate, MemberCandidateList, RecipientAdd,
                                           RecipientView, ScheduleCreate, ScheduleList, ScheduleUpdate, ScheduleView)

from app.modules.reports import SUPPORTED_TYPES, router  # noqa: E402


def _view(conn: Connection, s) -> ScheduleView:
    rec = conn.execute(text("SELECT id, user_id, channel FROM novrsoc.report_recipients WHERE schedule_id = :s ORDER BY created_at"), {"s": s.id}).all()
    people = {m.user_id: m for m in reporting.members(conn)}
    return ScheduleView(id=s.id, name=s.name, type=s.report_type, period_days=s.period_days, format=s.format, recurrence=s.recurrence, next_run_at=s.next_run_at,
                        enabled=s.enabled, created_label=s.created_label, last_run_at=s.last_run_at, last_report_id=s.last_report_id, last_status=s.last_status,
                        last_error=s.last_error, consecutive_failures=s.consecutive_failures,
                        recipients=[RecipientView(id=r.id, user_id=r.user_id, email=str(people[r.user_id].email) if r.user_id in people else "(no longer a member)",
                                                  display_name=people[r.user_id].display_name if r.user_id in people else "", channel=r.channel) for r in rec])


def _get(conn: Connection, sid: uuid.UUID):
    s = conn.execute(text("SELECT * FROM novrsoc.report_schedules WHERE id = :i"), {"i": sid}).first()
    if not s:
        raise not_found("Report schedule not found")
    return s


def _add_recipient(conn: Connection, p: Principal, sid: uuid.UUID, user_id: uuid.UUID, channel: str) -> None:
    try:
        with conn.begin_nested():
            conn.execute(text("INSERT INTO novrsoc.report_recipients (org_id, schedule_id, user_id, channel, created_by) VALUES (:o, :s, :u, :c, :b) ON CONFLICT DO NOTHING"),
                         {"o": p.org_id, "s": sid, "u": user_id, "c": channel, "b": p.user_id})
    except DBAPIError as e:
        raise ApiError(422, "recipient_not_member", "A report can only be sent to members of this organization") from e


@router.get("/schedules", response_model=ScheduleList, summary="Report schedules of the active organization")
def list_schedules(p: Principal = Depends(require("reports:read")), conn: Connection = Depends(request_connection)) -> ScheduleList:
    rows = conn.execute(text("SELECT * FROM novrsoc.report_schedules ORDER BY enabled DESC, next_run_at LIMIT 200")).all()
    return ScheduleList(items=[_view(conn, s) for s in rows])


@router.get("/schedules/candidates", response_model=MemberCandidateList, summary="Members of the organization a report may be sent to")
def candidates(p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection)) -> MemberCandidateList:
    return MemberCandidateList(items=[MemberCandidate(user_id=m.user_id, email=str(m.email), display_name=m.display_name, role=m.role_key) for m in reporting.members(conn)])


@router.get("/schedules/channels", response_model=ChannelList, summary="Delivery channels and whether each is available")
def channels(p: Principal = Depends(require("reports:read")), settings: Settings = Depends(get_settings)) -> ChannelList:
    ok, why = email.configured(settings)
    return ChannelList(items=[ChannelState(channel="in_app", available=True, detail="A notification inside NovrSOC"),
                              ChannelState(channel="email", available=ok, detail="Email with a link to the report" if ok else f"Email delivery is {why}")])


@router.post("/schedules", response_model=ScheduleView, status_code=201, summary="Create a report schedule (reports:manage)")
def create_schedule(body: ScheduleCreate, request: Request, p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection)) -> ScheduleView:
    if body.type not in SUPPORTED_TYPES:
        raise ApiError(422, "report_type_unavailable", f"Report type {body.type.value} is not available")
    now = datetime.now(timezone.utc)
    first = body.first_run_at or (now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1))
    if first < now - timedelta(minutes=1):
        raise ApiError(422, "invalid_first_run", "The first run cannot be in the past")
    sid = conn.execute(text("""INSERT INTO novrsoc.report_schedules (org_id, name, report_type, period_days, format, recurrence, next_run_at, created_by, created_label)
                               VALUES (:o, :n, :t, :d, :f, :r, :nx, :u, :l) RETURNING id"""),
                       {"o": p.org_id, "n": body.name, "t": body.type.value, "d": body.period_days, "f": body.format, "r": body.recurrence, "nx": first, "u": p.user_id, "l": p.email}).scalar_one()
    for r in body.recipients:
        _add_recipient(conn, p, sid, r.user_id, r.channel)
    audit.record("REPORT_SCHEDULE_CREATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report_schedule", resource_id=str(sid),
                 request_id=request.state.request_id, ip=client_ip(request), details={"type": body.type.value, "recurrence": body.recurrence, "recipients": len(body.recipients)})
    return _view(conn, _get(conn, sid))


@router.patch("/schedules/{schedule_id}", response_model=ScheduleView, summary="Change or pause a schedule (reports:manage)")
def update_schedule(schedule_id: uuid.UUID, body: ScheduleUpdate, request: Request, p: Principal = Depends(require("reports:manage")),
                    conn: Connection = Depends(request_connection)) -> ScheduleView:
    s = _get(conn, schedule_id)
    ch = body.model_dump(exclude_none=True)
    if ch:
        sets = {"name": "name", "enabled": "enabled", "recurrence": "recurrence", "period_days": "period_days", "format": "format"}
        conn.execute(text("UPDATE novrsoc.report_schedules SET " + ", ".join(f"{sets[k]} = :{k}" for k in ch) + ", consecutive_failures = CASE WHEN :re THEN 0 ELSE consecutive_failures END WHERE id = :i"),  # nosec B608  # column names come from the fixed map above
                     {**ch, "re": body.enabled is True, "i": schedule_id})
        audit.record("REPORT_SCHEDULE_UPDATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report_schedule", resource_id=str(schedule_id),
                     request_id=request.state.request_id, ip=client_ip(request), details={"changed": sorted(ch)})
    return _view(conn, _get(conn, schedule_id))


@router.delete("/schedules/{schedule_id}", status_code=204, summary="Delete a schedule and its recipients (reports:manage; reports already generated stay)")
def delete_schedule(schedule_id: uuid.UUID, request: Request, p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection)) -> None:
    _get(conn, schedule_id)
    conn.execute(text("DELETE FROM novrsoc.report_schedules WHERE id = :i"), {"i": schedule_id})
    audit.record("REPORT_SCHEDULE_DELETED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report_schedule", resource_id=str(schedule_id),
                 request_id=request.state.request_id, ip=client_ip(request))


@router.post("/schedules/{schedule_id}/run", response_model=ScheduleView, summary="Run a schedule now (reports:manage)")
def run_now(schedule_id: uuid.UUID, request: Request, p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection),
            settings: Settings = Depends(get_settings)) -> ScheduleView:
    s = _get(conn, schedule_id)
    # a manual run uses its own idempotency stamp, so it never collides with the scheduled one
    conn.execute(text("UPDATE novrsoc.report_schedules SET next_run_at = now() WHERE id = :i"), {"i": schedule_id})
    reporting.run_schedule(conn, settings, _get(conn, schedule_id))
    audit.record("REPORT_SCHEDULE_RUN_REQUESTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report_schedule", resource_id=str(schedule_id),
                 request_id=request.state.request_id, ip=client_ip(request))
    return _view(conn, _get(conn, schedule_id))


@router.post("/schedules/{schedule_id}/recipients", response_model=ScheduleView, status_code=201, summary="Add a recipient (a member of this organization)")
def add_recipient(schedule_id: uuid.UUID, body: RecipientAdd, request: Request, p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection)) -> ScheduleView:
    _get(conn, schedule_id)
    _add_recipient(conn, p, schedule_id, body.user_id, body.channel)
    audit.record("REPORT_RECIPIENT_ADDED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report_schedule", resource_id=str(schedule_id),
                 request_id=request.state.request_id, ip=client_ip(request), details={"channel": body.channel})
    return _view(conn, _get(conn, schedule_id))


@router.delete("/schedules/{schedule_id}/recipients/{recipient_id}", status_code=204, summary="Remove a recipient")
def remove_recipient(schedule_id: uuid.UUID, recipient_id: uuid.UUID, request: Request, p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection)) -> None:
    n = conn.execute(text("DELETE FROM novrsoc.report_recipients WHERE id = :r AND schedule_id = :s"), {"r": recipient_id, "s": schedule_id}).rowcount
    if not n:
        raise not_found("Recipient not found")
    audit.record("REPORT_RECIPIENT_REMOVED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report_schedule", resource_id=str(schedule_id),
                 request_id=request.state.request_id, ip=client_ip(request))


@router.get("/deliveries", response_model=DeliveryList, summary="Delivery history: every attempt and its outcome")
def deliveries(status: str | None = Query(None, pattern="^(pending|sent|failed|skipped)$"), limit: int = Query(100, ge=1, le=500),
               p: Principal = Depends(require("reports:read")), conn: Connection = Depends(request_connection)) -> DeliveryList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.report_deliveries WHERE (CAST(:s AS text) IS NULL OR status = :s) ORDER BY created_at DESC LIMIT :n"""), {"s": status, "n": limit}).all()
    people = {m.user_id: m for m in reporting.members(conn)}
    by = {r[0]: int(r[1]) for r in conn.execute(text("SELECT status, count(*) FROM novrsoc.report_deliveries GROUP BY 1"))}
    return DeliveryList(items=[DeliveryView(id=d.id, schedule_id=d.schedule_id, report_id=d.report_id, recipient_label=str(people[d.recipient_user_id].email) if d.recipient_user_id in people else "(former member)",
                                            channel=d.channel, status=d.status, attempts=d.attempts, last_error=d.last_error, next_attempt_at=d.next_attempt_at, created_at=d.created_at,
                                            delivered_at=d.delivered_at) for d in rows], by_status=by)


@router.post("/deliveries/{delivery_id}/retry", response_model=DeliveryView, summary="Retry a failed delivery now (reports:manage)")
def retry_delivery(delivery_id: uuid.UUID, request: Request, p: Principal = Depends(require("reports:manage")), conn: Connection = Depends(request_connection)) -> DeliveryView:
    d = conn.execute(text("SELECT * FROM novrsoc.report_deliveries WHERE id = :i"), {"i": delivery_id}).first()
    if not d:
        raise not_found("Delivery not found")
    if d.status != "failed":
        raise ApiError(409, "conflict", "Only a failed delivery can be retried")
    conn.execute(text("UPDATE novrsoc.report_deliveries SET status = 'pending', attempts = 0, next_attempt_at = now() WHERE id = :i"), {"i": delivery_id})
    audit.record("REPORT_DELIVERY_RETRY", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="report", resource_id=str(d.report_id),
                 request_id=request.state.request_id, ip=client_ip(request))
    d = conn.execute(text("SELECT * FROM novrsoc.report_deliveries WHERE id = :i"), {"i": delivery_id}).one()
    people = {m.user_id: m for m in reporting.members(conn)}
    return DeliveryView(id=d.id, schedule_id=d.schedule_id, report_id=d.report_id, recipient_label=str(people[d.recipient_user_id].email) if d.recipient_user_id in people else "(former member)",
                        channel=d.channel, status=d.status, attempts=d.attempts, last_error=d.last_error, next_attempt_at=d.next_attempt_at, created_at=d.created_at, delivered_at=d.delivered_at)
