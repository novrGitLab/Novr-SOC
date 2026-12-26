"""VLM credential bindings: which scope a vault credential may be used against, and what scans proved about it.

The credentials themselves stay in /api/v1/vault (write-only, envelope-encrypted). This router adds only the binding and its
test result; no route here reads, returns or logs a secret.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.vlm import CredentialBindingCreate, CredentialBindingList, CredentialBindingView

router = APIRouter(responses=ERRORS)
_SQL = """SELECT b.*, s.kind || ':' || s.value AS scope_label FROM novrsoc.vlm_credential_bindings b
          JOIN novrsoc.vms_scopes s ON s.id = b.scope_id AND s.org_id = b.org_id"""


def _view(r) -> CredentialBindingView:
    return CredentialBindingView(id=r.id, credential_id=r.credential_id, scope_id=r.scope_id, scope_label=r.scope_label[:200],
                                 last_test_state=r.last_test_state, last_test_detail=r.last_test_detail, last_tested_at=r.last_tested_at)


@router.get("/vault/bindings", response_model=CredentialBindingList, summary="Credential-to-scope bindings and their last scan-proven test result (vms:scope)")
def list_bindings(p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> CredentialBindingList:
    return CredentialBindingList(items=[_view(r) for r in conn.execute(text(_SQL + " ORDER BY b.created_at DESC")).all()])


@router.post("/vault/credentials/{cred_id}/bindings", response_model=CredentialBindingView, status_code=201,
             summary="Allow a credential to be used against a scope (vms:scope)")
def bind(cred_id: uuid.UUID, body: CredentialBindingCreate, request: Request, p: Principal = Depends(require("vms:scope")),
         conn: Connection = Depends(request_connection)) -> CredentialBindingView:
    c = conn.execute(text("SELECT id, kind, name FROM novrsoc.credential_vault WHERE id = :i AND purpose = 'vms_scan' AND revoked_at IS NULL"),
                     {"i": cred_id}).first()
    if c is None:
        raise not_found("Scan credential not found (or revoked)")
    s = conn.execute(text("SELECT id, valid_until FROM novrsoc.vms_scopes WHERE id = :i"), {"i": body.scope_id}).first()
    if s is None:
        raise not_found("Scope not found")
    row = conn.execute(text("""INSERT INTO novrsoc.vlm_credential_bindings (org_id, credential_id, scope_id, created_by)
                               VALUES (:o, :c, :s, :u) ON CONFLICT (credential_id, scope_id) DO UPDATE SET credential_id = EXCLUDED.credential_id
                               RETURNING id"""), {"o": p.org_id, "c": cred_id, "s": body.scope_id, "u": p.user_id}).one()
    audit.record("VLM_CREDENTIAL_BOUND", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vault_credential",
                 resource_id=str(cred_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"scope_id": str(body.scope_id), "kind": c.kind})
    return _view(conn.execute(text(_SQL + " WHERE b.id = :i"), {"i": row.id}).one())


@router.delete("/vault/credentials/{cred_id}/bindings/{scope_id}", status_code=204, summary="Stop allowing a credential against a scope (vms:scope)")
def unbind(cred_id: uuid.UUID, scope_id: uuid.UUID, request: Request, p: Principal = Depends(require("vms:scope")),
           conn: Connection = Depends(request_connection)):
    busy = conn.execute(text("""SELECT count(*) FROM novrsoc.vms_scan_jobs WHERE credential_id = :c AND scope_id = :s AND state IN ('queued', 'running')"""),
                        {"c": cred_id, "s": scope_id}).scalar()
    if busy:
        raise ApiError(409, "conflict", f"{busy} queued or running scan(s) use this binding; cancel them first")
    n = conn.execute(text("DELETE FROM novrsoc.vlm_credential_bindings WHERE credential_id = :c AND scope_id = :s"), {"c": cred_id, "s": scope_id}).rowcount
    if not n:
        raise not_found("Binding not found")
    audit.record("VLM_CREDENTIAL_UNBOUND", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vault_credential",
                 resource_id=str(cred_id), request_id=request.state.request_id, ip=client_ip(request), details={"scope_id": str(scope_id)})
    return Response(status_code=204)
