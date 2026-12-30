"""CTI milestone 4: intelligence briefs, reports and exports (all tenant scoped).

Requests answer 202 with a job id; the document is frozen at request time. Reading a report needs `intel:read`; requesting one needs `intel:manage`.
Downloads re-check permission and expiry on EVERY request, so a user whose access was removed can no longer fetch a link they were given.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Path, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.cti import exposure as ex, reporting as rp
from app.db.session import request_connection
from app.modules.cti import _meta, _now, router
from app.modules.cti.exposure_api import _lim, _next, _off
from novrsoc_contracts.v1.cti import (CtiExportCreate, CtiExportList, CtiExportView, CtiJob, CtiReportCreate, CtiReportList, CtiReportView, CtiScheduleCreate, CtiScheduleList,
                                      CtiScheduleUpdate, CtiScheduleView)

UUID = r"^[0-9a-fA-F-]{36}$"


def _audit(request: Request, p: Principal, action: str, kind: str, rid: str, details: dict | None = None) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type=kind, resource_id=rid,
                 request_id=request.state.request_id, ip=client_ip(request), details=details or {})


def _report(r, body: bool) -> CtiReportView:
    return CtiReportView(id=str(r.id), kind=r.kind, title=r.title, status=r.status, period_start=r.period_start, period_end=r.period_end, counts=r.counts, credits=list(r.credits),
                         requested_by=r.requested_by, scheduled=r.schedule_id is not None, error=r.error, created_at=r.created_at, finished_at=r.finished_at, expires_at=r.expires_at,
                         body=r.body if body and r.status == "complete" else None)


def _export(r) -> CtiExportView:
    return CtiExportView(id=str(r.id), dataset=r.dataset, status=r.status, row_count=r.row_count, credits=list(r.credits), requested_by=r.requested_by, error=r.error,
                         created_at=r.created_at, finished_at=r.finished_at, expires_at=r.expires_at, downloadable=r.status == "complete" and r.expires_at > _now())


# ---------------------------------------------------------------- reports and briefs
@router.post("/reports", response_model=CtiJob, status_code=202, summary="Request an intelligence brief or report; the interval and its revisions are frozen now (intel:manage)")
def report_create(body: CtiReportCreate, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> CtiJob:
    end = (body.end or _now()).astimezone(timezone.utc) if body.end else _now()
    start = body.start.astimezone(timezone.utc) if body.start else end - timedelta(days=body.days)
    if (body.start is None) != (body.end is None):
        raise ApiError(422, "interval_incomplete", "Send both start and end, or neither.")
    title = body.title.strip() or f"{'Intelligence brief' if body.kind == 'brief' else 'Intelligence report'} {start:%Y-%m-%d} to {end:%Y-%m-%d}"
    try:
        rid = rp.create_report(conn, kind=body.kind, start=start, end=end, title=title, user=p.email)
    except ex.RuleError as e:
        raise ApiError(e.status, e.code, str(e)) from None
    _audit(request, p, "CTI_REPORT_REQUESTED", "cti_report", rid, {"kind": body.kind})
    rp.process_report(conn, rid)                                            # small and bounded: rendered now; a leftover queued job is picked up by the jobs worker
    st = conn.execute(text("SELECT status FROM novrsoc.cti_reports WHERE id = :i"), {"i": rid}).scalar_one()
    return CtiJob(job_id=rid, status=st)


@router.get("/reports", response_model=CtiReportList, summary="Your organization's briefs and reports (intel:read)")
def report_list(kind: str | None = Query(None, pattern="^(brief|report)$"), cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
                conn: Connection = Depends(request_connection)) -> CtiReportList:
    rp.maintain(conn)
    n, off = _lim(limit), _off(cursor)
    where, args = ("WHERE kind = :k" if kind else ""), ({"k": kind} if kind else {})
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.cti_reports {where}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"SELECT * FROM novrsoc.cti_reports {where} ORDER BY created_at DESC, id LIMIT :n OFFSET :o"), {**args, "n": n, "o": off}).all()  # nosec B608
    return CtiReportList(items=[_report(r, False) for r in rows], **_meta(conn, total, _next(off, n, total)))


@router.get("/reports/schedules", response_model=CtiScheduleList, summary="Your scheduled briefs and reports (intel:read)")
def schedule_list(p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiScheduleList:
    rows = conn.execute(text("SELECT * FROM novrsoc.cti_report_schedules WHERE user_id = :u ORDER BY created_at, id"), {"u": p.user_id}).all()
    return CtiScheduleList(items=[CtiScheduleView(id=str(r.id), kind=r.kind, cadence=r.cadence, paused=r.paused, next_run_at=r.next_run_at) for r in rows], **_meta(conn, len(rows), None))


@router.post("/reports/schedules", response_model=CtiScheduleView, status_code=201, summary="Schedule a recurring brief or report; delivery is an in-app link only (intel:manage)")
def schedule_create(body: CtiScheduleCreate, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> CtiScheduleView:
    r = conn.execute(text("""INSERT INTO novrsoc.cti_report_schedules (org_id, user_id, kind, cadence, next_run_at) VALUES (novrsoc.app_org(), :u, :k, :c, :n)
                             ON CONFLICT (org_id, user_id, kind, cadence) DO UPDATE SET paused = false RETURNING *"""),
                     {"u": p.user_id, "k": body.kind, "c": body.cadence, "n": _now() + rp.CADENCE[body.cadence]}).one()
    _audit(request, p, "CTI_REPORT_SCHEDULED", "cti_report_schedule", str(r.id), {"cadence": body.cadence})
    return CtiScheduleView(id=str(r.id), kind=r.kind, cadence=r.cadence, paused=r.paused, next_run_at=r.next_run_at)


@router.patch("/reports/schedules/{schedule_id}", response_model=CtiScheduleView, summary="Pause or resume one of your schedules (intel:manage)")
def schedule_update(body: CtiScheduleUpdate, schedule_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("intel:manage")),
                    conn: Connection = Depends(request_connection)) -> CtiScheduleView:
    r = conn.execute(text("UPDATE novrsoc.cti_report_schedules SET paused = :p WHERE id = :i AND user_id = :u RETURNING *"), {"p": body.paused, "i": schedule_id, "u": p.user_id}).first()
    if r is None:
        raise not_found("Schedule not found")
    return CtiScheduleView(id=str(r.id), kind=r.kind, cadence=r.cadence, paused=r.paused, next_run_at=r.next_run_at)


@router.delete("/reports/schedules/{schedule_id}", status_code=204, summary="Delete one of your schedules (intel:manage)")
def schedule_delete(schedule_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> None:
    conn.execute(text("DELETE FROM novrsoc.cti_report_schedules WHERE id = :i AND user_id = :u"), {"i": schedule_id, "u": p.user_id})


@router.get("/reports/{report_id}", response_model=CtiReportView, summary="One brief or report, with its content once complete (intel:read)")
def report_get(report_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiReportView:
    rp.maintain(conn)
    r = conn.execute(text("SELECT * FROM novrsoc.cti_reports WHERE id = :i"), {"i": report_id}).first()
    if r is None:
        raise not_found("Report not found")
    return _report(r, True)


@router.get("/reports/{report_id}/download", response_model=None, summary="Download a completed report as JSON; permission and expiry are re-checked now (intel:read)")
def report_download(request: Request, report_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)):
    rp.maintain(conn)
    r = conn.execute(text("SELECT * FROM novrsoc.cti_reports WHERE id = :i"), {"i": report_id}).first()
    if r is None:
        raise not_found("Report not found")
    if r.status == "expired":
        raise ApiError(410, "expired", "This report has expired. Request a new one.")
    if r.status != "complete":
        raise ApiError(409, "not_ready", f"The report is {r.status}.")
    conn.execute(text("UPDATE novrsoc.cti_reports SET downloads = downloads + 1 WHERE id = :i"), {"i": report_id})
    _audit(request, p, "CTI_REPORT_DOWNLOADED", "cti_report", report_id)
    doc = {"title": r.title, "kind": r.kind, "interval": r.body["interval"], "counts": r.counts, "sections": r.body["sections"], "credits": list(r.credits), "frozen_at": r.body["frozen_at"]}
    return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="cti-{r.kind}-{str(r.id)[:8]}.json"', "Cache-Control": "no-store"})


# ---------------------------------------------------------------- exports
@router.post("/exports", response_model=CtiJob, status_code=202, summary="Request a CSV export of one of your datasets; a snapshot is taken now (intel:manage)")
def export_create(body: CtiExportCreate, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> CtiJob:
    eid = rp.create_export(conn, dataset=body.dataset, user=p.email, user_id=p.user_id)
    _audit(request, p, "CTI_EXPORT_REQUESTED", "cti_export", eid, {"dataset": body.dataset})
    rp.process_export(conn, eid)
    return CtiJob(job_id=eid, status=conn.execute(text("SELECT status FROM novrsoc.cti_exports WHERE id = :i"), {"i": eid}).scalar_one())


@router.get("/exports", response_model=CtiExportList, summary="Your organization's exports (intel:read)")
def export_list(cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiExportList:
    rp.maintain(conn)
    n, off = _lim(limit), _off(cursor)
    total = conn.execute(text("SELECT count(*) FROM novrsoc.cti_exports")).scalar_one()
    rows = conn.execute(text("SELECT * FROM novrsoc.cti_exports ORDER BY created_at DESC, id LIMIT :n OFFSET :o"), {"n": n, "o": off}).all()
    return CtiExportList(items=[_export(r) for r in rows], **_meta(conn, total, _next(off, n, total)))


@router.get("/exports/{export_id}/download", response_model=None, summary="Download a completed export as CSV; permission and expiry are re-checked now (intel:read)")
def export_download(request: Request, export_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)):
    rp.maintain(conn)
    r = conn.execute(text("SELECT * FROM novrsoc.cti_exports WHERE id = :i"), {"i": export_id}).first()
    if r is None:
        raise not_found("Export not found")
    if r.status == "expired":
        raise ApiError(410, "expired", "This export has expired. Request a new one.")
    if r.status != "complete":
        raise ApiError(409, "not_ready", f"The export is {r.status}.")
    conn.execute(text("UPDATE novrsoc.cti_exports SET downloads = downloads + 1 WHERE id = :i"), {"i": export_id})
    _audit(request, p, "CTI_EXPORT_DOWNLOADED", "cti_export", export_id, {"dataset": r.dataset})
    return Response(r.content, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="cti-{r.dataset}-{str(r.id)[:8]}.csv"', "Cache-Control": "no-store",
                                                                             "X-Content-Type-Options": "nosniff"})
