"""Ownership / control verification endpoints (permission `vms:scope`). Every step is audited; nothing here starts a scan."""
from __future__ import annotations

from fastapi import Depends, Path, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError
from app.db.session import request_connection
from app.modules.vms import router
from app.vms import ownership as vo
from novrsoc_contracts.v1.vms import VmsOwnershipCreate, VmsOwnershipInvalidate, VmsOwnershipList, VmsOwnershipView

UUID = r"^[0-9a-fA-F-]{36}$"


def _view(conn: Connection, r) -> VmsOwnershipView:
    n = conn.execute(text("SELECT count(*) FROM novrsoc.vms_scopes WHERE ownership_id = :i AND valid_until > now()"), {"i": r.id}).scalar_one()
    return VmsOwnershipView(id=r.id, kind=r.kind, value=r.value, method=r.method, status=r.status, token=r.token, instructions=vo.instructions(r.kind, r.value, r.method, r.token),
                            created_at=r.created_at, verified_at=r.verified_at, valid_until=r.valid_until, last_checked_at=r.last_checked_at, last_failure=r.last_failure,
                            invalidated_at=r.invalidated_at, invalidated_reason=r.invalidated_reason, active_scopes=n)


def _fail(e: vo.OwnershipError) -> ApiError:
    return ApiError(e.status, e.code, str(e))


def _audit(request: Request, p: Principal, action: str, rid, outcome: str = "success", details: dict | None = None) -> None:
    audit.record(action, outcome, org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vms_ownership", resource_id=str(rid),
                 request_id=request.state.request_id, ip=client_ip(request), details=details or {})


@router.get("/ownership", response_model=VmsOwnershipList, summary="Ownership claims for public targets (vms:read)")
def ownership_list(p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> VmsOwnershipList:
    return VmsOwnershipList(items=[_view(conn, r) for r in conn.execute(text("SELECT * FROM novrsoc.vms_ownership ORDER BY created_at DESC"))])


@router.post("/ownership", response_model=VmsOwnershipView, status_code=201, summary="Start proving control of a public domain or IP address you own (vms:scope)")
def ownership_create(body: VmsOwnershipCreate, request: Request, p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> VmsOwnershipView:
    try:
        r = vo.create(conn, p.user_id, body.kind, body.value, body.method)
    except vo.OwnershipError as e:
        raise _fail(e) from None
    _audit(request, p, "VMS_OWNERSHIP_REQUESTED", r.id, details={"kind": r.kind, "value": r.value, "method": r.method})
    return _view(conn, r)


@router.post("/ownership/{ownership_id}/verify", response_model=VmsOwnershipView, summary="Check the proof now; also use it to re-check a verified claim (vms:scope)")
def ownership_verify(request: Request, ownership_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> VmsOwnershipView:
    try:
        r, ok = vo.verify(conn, ownership_id)
    except vo.OwnershipError as e:
        raise _fail(e) from None
    _audit(request, p, "VMS_OWNERSHIP_VERIFIED" if ok else "VMS_OWNERSHIP_CHECK_FAILED", r.id, "success" if ok else "failure", {"value": r.value, "method": r.method, "status": r.status})
    return _view(conn, r)


@router.post("/ownership/{ownership_id}/invalidate", response_model=VmsOwnershipView, summary="Withdraw a claim; every scope derived from it expires immediately (vms:scope)")
def ownership_invalidate(body: VmsOwnershipInvalidate, request: Request, ownership_id: str = Path(..., pattern=UUID), p: Principal = Depends(require("vms:scope")),
                         conn: Connection = Depends(request_connection)) -> VmsOwnershipView:
    if conn.execute(text("SELECT 1 FROM novrsoc.vms_ownership WHERE id = :i"), {"i": ownership_id}).first() is None:
        raise ApiError(404, "not_found", "Verification not found.")
    expired = vo.invalidate(conn, ownership_id, body.reason)
    _audit(request, p, "VMS_OWNERSHIP_INVALIDATED", ownership_id, details={"reason": body.reason, "scopes_expired": expired})
    return _view(conn, conn.execute(text("SELECT * FROM novrsoc.vms_ownership WHERE id = :i"), {"i": ownership_id}).one())
