"""VLM remediation: the board, ownership, approvals, fix reports and risk acceptance (Remediate, Verify, Close).

Closure is evidence, not assertion: a person can report a fix (the finding then waits for verification) but only a completed scan or
a Wazuh reassessment verifies it. A risk is accepted only through an approved acceptance, decided by someone other than the requester,
with an expiry after which the finding is open again.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.modules.vlm.findings_api import acceptance_view
from app.routers._responses import ERRORS
from app.vlm import remediation as rem
from novrsoc_contracts.v1.vlm import (FixReport, RemediationApprovalDecision, RemediationApprovalRequest, RemediationAssign, RemediationBoard,
                                      RemediationBoardRow, RiskAcceptanceDecision, RiskAcceptanceRequest, RiskAcceptanceView)

router = APIRouter(responses=ERRORS)
_CLOSED = ("verified", "risk_accepted", "false_positive")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aud(p: Principal, request: Request, action: str, fid: uuid.UUID, details: dict) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vms_finding", resource_id=str(fid),
                 request_id=request.state.request_id, ip=client_ip(request), details=details)


def _finding_and_task(conn: Connection, finding_id: uuid.UUID):
    f = conn.execute(text("SELECT * FROM novrsoc.vms_findings WHERE id = :i"), {"i": finding_id}).first()
    if f is None:
        raise not_found("Finding not found")
    t = conn.execute(text("SELECT * FROM novrsoc.vms_remediation_tasks WHERE finding_id = :i FOR UPDATE"), {"i": finding_id}).first()
    return f, t


@router.get("/remediation/board", response_model=RemediationBoard, summary="Every remediation task with the stage it is in (overdue first)")
def board(stage: str | None = Query(None, pattern=r"^[a-z_]{3,30}$"), limit: int = Query(300, ge=1, le=1000),
          p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> RemediationBoard:
    rows = conn.execute(text(f"""SELECT * FROM (SELECT t.id AS task_id, f.id AS finding_id, f.title, f.host, t.priority, t.owner_label, t.due_at,
                                       t.approval_state, t.status AS task_status, {rem.STAGE_SQL} AS stage
                                FROM novrsoc.vms_remediation_tasks t JOIN novrsoc.vms_findings f ON f.id = t.finding_id AND f.org_id = t.org_id) x
                                WHERE (CAST(:s AS text) IS NULL OR stage = :s)
                                ORDER BY (stage IN ('open', 'assigned', 'awaiting_approval', 'in_progress') AND due_at < now()) DESC, due_at LIMIT :n"""),  # nosec B608  # STAGE_SQL is a module constant
                        {"s": stage, "n": limit}).all()
    counts = {r[0]: r[1] for r in conn.execute(text(f"""SELECT stage, count(*) FROM (SELECT {rem.STAGE_SQL} AS stage FROM novrsoc.vms_remediation_tasks t
                                JOIN novrsoc.vms_findings f ON f.id = t.finding_id AND f.org_id = t.org_id) x GROUP BY stage"""))}  # nosec B608  # STAGE_SQL is a module constant
    now = _now()
    items = [RemediationBoardRow(task_id=r.task_id, finding_id=r.finding_id, title=r.title[:200], host=r.host, priority=r.priority, stage=r.stage,
                                 owner_label=r.owner_label, due_at=r.due_at,
                                 overdue=r.stage in ("open", "assigned", "awaiting_approval", "in_progress") and r.due_at < now,
                                 approval_state=r.approval_state) for r in rows]
    return RemediationBoard(items=items, by_stage=counts, overdue=sum(1 for i in items if i.overdue))


@router.post("/findings/{finding_id}/assign", status_code=204, summary="Set the remediation owner (vms:manage)")
def assign(finding_id: uuid.UUID, body: RemediationAssign, request: Request, p: Principal = Depends(require("vms:manage")),
           conn: Connection = Depends(request_connection)):
    f, t = _finding_and_task(conn, finding_id)
    if t is None or f.status in _CLOSED:
        raise ApiError(409, "conflict", "A closed finding has no remediation to assign")
    if body.assignee_id is not None and conn.execute(text("""SELECT 1 FROM novrsoc.memberships m JOIN novrsoc.users u ON u.id = m.user_id
                                                            WHERE m.org_id = :o AND m.user_id = :u AND u.status = 'active'"""),
                                                       {"o": p.org_id, "u": body.assignee_id}).first() is None:
        raise ApiError(422, "validation_error", "The assignee must be an active member of this organization")
    if body.assignee_id is None and not body.owner_label.strip():
        raise ApiError(422, "validation_error", "Name an assignee or an owner (a team or an external party)")
    conn.execute(text("""UPDATE novrsoc.vms_remediation_tasks SET assignee_id = coalesce(:a, assignee_id), owner_label = :ol, updated_at = now() WHERE id = :i"""),
                 {"a": body.assignee_id, "ol": body.owner_label.strip()[:200], "i": t.id})
    rem.event(conn, finding_id, "assigned", p, (body.note or body.owner_label or "assigned")[:1000])
    _aud(p, request, "VLM_REMEDIATION_ASSIGNED", finding_id, {"assignee": str(body.assignee_id) if body.assignee_id else None, "owner": body.owner_label[:80]})
    return Response(status_code=204)


@router.post("/findings/{finding_id}/approval", status_code=204, summary="Ask for approval to remediate (vms:manage)")
def request_approval(finding_id: uuid.UUID, body: RemediationApprovalRequest, request: Request, p: Principal = Depends(require("vms:manage")),
                     conn: Connection = Depends(request_connection)):
    f, t = _finding_and_task(conn, finding_id)
    if t is None or f.status in _CLOSED:
        raise ApiError(409, "conflict", "A closed finding needs no approval")
    if t.approval_state == "requested":
        raise ApiError(409, "conflict", "An approval is already waiting for a decision")
    conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET approval_state = 'requested', approved_by = NULL, approved_at = NULL, updated_at = now() WHERE id = :i"),
                 {"i": t.id})
    rem.event(conn, finding_id, "approval_requested", p, body.note)
    _aud(p, request, "VLM_REMEDIATION_APPROVAL_REQUESTED", finding_id, {})
    return Response(status_code=204)


@router.post("/findings/{finding_id}/approval/decision", status_code=204, summary="Approve or reject the remediation plan (vms:scope; not the requester)")
def decide_approval(finding_id: uuid.UUID, body: RemediationApprovalDecision, request: Request, p: Principal = Depends(require("vms:scope")),
                    conn: Connection = Depends(request_connection)):
    f, t = _finding_and_task(conn, finding_id)
    if t is None or t.approval_state != "requested":
        raise ApiError(409, "conflict", "No approval is waiting for a decision")
    req = conn.execute(text("""SELECT actor_id FROM novrsoc.vlm_remediation_events WHERE finding_id = :f AND kind = 'approval_requested'
                               ORDER BY at DESC LIMIT 1"""), {"f": finding_id}).first()
    if req is not None and req.actor_id == p.user_id:
        raise ApiError(403, "forbidden", "The person who asked for the approval cannot decide it")
    conn.execute(text("""UPDATE novrsoc.vms_remediation_tasks SET approval_state = :s, approved_by = :u, approved_at = now(), updated_at = now() WHERE id = :i"""),
                 {"s": "approved" if body.approve else "rejected", "u": p.user_id, "i": t.id})
    rem.event(conn, finding_id, "approved" if body.approve else "rejected", p, body.note)
    _aud(p, request, "VLM_REMEDIATION_APPROVAL_DECIDED", finding_id, {"approved": body.approve})
    return Response(status_code=204)


@router.post("/findings/{finding_id}/fix", status_code=204, summary="Report that the fix was applied: the finding waits for verification (vms:manage)")
def report_fix(finding_id: uuid.UUID, body: FixReport, request: Request, p: Principal = Depends(require("vms:manage")),
               conn: Connection = Depends(request_connection)):
    f, t = _finding_and_task(conn, finding_id)
    if f.status in _CLOSED or f.status == "fixed_pending_verification":
        raise ApiError(409, "conflict", f"A {f.status} finding cannot be reported fixed")
    if t is not None and t.approval_state in ("requested", "rejected"):
        raise ApiError(409, "conflict", "The remediation plan is waiting for approval or was rejected")
    conn.execute(text("UPDATE novrsoc.vms_findings SET status = 'fixed_pending_verification' WHERE id = :i"), {"i": finding_id})
    conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET status = 'in_progress', note = :n, updated_at = now() WHERE finding_id = :i"),
                 {"n": body.note[:1000], "i": finding_id})
    rem.event(conn, finding_id, "fix_reported", p, body.note)
    _aud(p, request, "VLM_FIX_REPORTED", finding_id, {})
    return Response(status_code=204)


# ---------------------------------------------------------------- risk acceptance
@router.get("/acceptances", response_model=list[RiskAcceptanceView], summary="Risk acceptances, newest first")
def list_acceptances(state: str | None = Query(None, pattern=r"^(pending|approved|rejected|expired|revoked)$"), p: Principal = Depends(require("vms:read")),
                     conn: Connection = Depends(request_connection)) -> list[RiskAcceptanceView]:
    rows = conn.execute(text("""SELECT * FROM novrsoc.vlm_risk_acceptances WHERE (CAST(:s AS text) IS NULL OR state = :s)
                                ORDER BY requested_at DESC LIMIT 200"""), {"s": state}).all()
    return [acceptance_view(r) for r in rows]


@router.post("/findings/{finding_id}/acceptance", response_model=RiskAcceptanceView, status_code=201,
             summary="Ask to accept the risk of a finding, with a justification and an expiry (vms:manage)")
def request_acceptance(finding_id: uuid.UUID, body: RiskAcceptanceRequest, request: Request, p: Principal = Depends(require("vms:manage")),
                       conn: Connection = Depends(request_connection)) -> RiskAcceptanceView:
    f, _ = _finding_and_task(conn, finding_id)
    if f.status in _CLOSED:
        raise ApiError(409, "conflict", f"A {f.status} finding needs no risk acceptance")
    try:
        with conn.begin_nested():
            a = conn.execute(text("""INSERT INTO novrsoc.vlm_risk_acceptances (org_id, finding_id, justification, compensating_controls, requested_by,
                                                                              requested_label, expires_at)
                                     VALUES (:o, :f, :j, :c, :u, :l, :e) RETURNING *"""),
                             {"o": p.org_id, "f": finding_id, "j": body.justification, "c": body.compensating_controls, "u": p.user_id, "l": p.email,
                              "e": _now() + timedelta(days=body.valid_days)}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "This finding already has a pending or approved risk acceptance") from None
    rem.event(conn, finding_id, "risk_acceptance_requested", p, body.justification[:500])
    _aud(p, request, "VLM_RISK_ACCEPTANCE_REQUESTED", finding_id, {"valid_days": body.valid_days})
    return acceptance_view(a)


@router.post("/acceptances/{acceptance_id}/decision", response_model=RiskAcceptanceView, summary="Approve or reject a risk acceptance (vms:scope; not the requester)")
def decide_acceptance(acceptance_id: uuid.UUID, body: RiskAcceptanceDecision, request: Request, p: Principal = Depends(require("vms:scope")),
                      conn: Connection = Depends(request_connection)) -> RiskAcceptanceView:
    a = conn.execute(text("SELECT * FROM novrsoc.vlm_risk_acceptances WHERE id = :i FOR UPDATE"), {"i": acceptance_id}).first()
    if a is None:
        raise not_found("Risk acceptance not found")
    if a.state != "pending":
        raise ApiError(409, "conflict", f"This acceptance is already {a.state}")
    if a.requested_by == p.user_id:
        raise ApiError(403, "forbidden", "The person who asked for the acceptance cannot approve it")
    if a.expires_at <= _now():
        raise ApiError(409, "conflict", "The requested validity has already passed; ask again")
    new = "approved" if body.approve else "rejected"
    a = conn.execute(text("""UPDATE novrsoc.vlm_risk_acceptances SET state = :s, decided_by = :u, decided_label = :l, decided_at = now(), decision_note = :n
                             WHERE id = :i RETURNING *"""), {"s": new, "u": p.user_id, "l": p.email, "n": body.note, "i": acceptance_id}).one()
    if body.approve:
        conn.execute(text("""UPDATE novrsoc.vms_findings SET status = 'risk_accepted', resolution_basis = 'risk_accepted', resolved_at = now() WHERE id = :i"""),
                     {"i": a.finding_id})
        conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET status = 'cancelled', updated_at = now() WHERE finding_id = :i"), {"i": a.finding_id})
    rem.event(conn, a.finding_id, "risk_accepted" if body.approve else "risk_acceptance_rejected", p, body.note)
    _aud(p, request, "VLM_RISK_ACCEPTANCE_DECIDED", a.finding_id, {"approved": body.approve, "expires_at": a.expires_at.isoformat()})
    return acceptance_view(a)


@router.post("/acceptances/{acceptance_id}/revoke", response_model=RiskAcceptanceView, summary="End an approved risk acceptance now (vms:scope)")
def revoke_acceptance(acceptance_id: uuid.UUID, body: RiskAcceptanceDecision, request: Request, p: Principal = Depends(require("vms:scope")),
                      conn: Connection = Depends(request_connection)) -> RiskAcceptanceView:
    a = conn.execute(text("SELECT * FROM novrsoc.vlm_risk_acceptances WHERE id = :i FOR UPDATE"), {"i": acceptance_id}).first()
    if a is None:
        raise not_found("Risk acceptance not found")
    if a.state != "approved":
        raise ApiError(409, "conflict", "Only an approved acceptance can be revoked")
    a = conn.execute(text("UPDATE novrsoc.vlm_risk_acceptances SET state = 'revoked', decision_note = :n WHERE id = :i RETURNING *"),
                     {"n": body.note, "i": acceptance_id}).one()
    conn.execute(text("UPDATE novrsoc.vms_findings SET status = 'reopened', resolution_basis = '', resolved_at = NULL WHERE id = :i AND status = 'risk_accepted'"),
                 {"i": a.finding_id})
    conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET status = 'open', updated_at = now() WHERE finding_id = :i AND status = 'cancelled'"), {"i": a.finding_id})
    rem.event(conn, a.finding_id, "reopened", p, f"Risk acceptance revoked: {body.note}")
    _aud(p, request, "VLM_RISK_ACCEPTANCE_REVOKED", a.finding_id, {})
    return acceptance_view(a)
