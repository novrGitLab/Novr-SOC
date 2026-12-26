"""VLM controlled risk migration: dry run, before/after comparison, batched apply, restore (vms:scope; reading needs vms:read)."""
from __future__ import annotations

import uuid

from fastapi import Depends, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError
from app.db.session import request_connection
from app.vlm import risk_migration as rm
from novrsoc_contracts.v1.vlm import RiskRunList, RiskRunStart, RiskRunSummary, RiskRunView

from app.modules.vlm.common import router  # noqa: E402


def _audit(request: Request, p: Principal, action: str, run_id, details: dict) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vlm_risk_run", resource_id=str(run_id),
                 request_id=request.state.request_id, ip=client_ip(request), details=details)


@router.get("/risk/runs", response_model=RiskRunList, summary="Risk formula 2.0 runs (dry runs and applied), newest first")
def list_risk_runs(p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> RiskRunList:
    rows = conn.execute(text("SELECT * FROM novrsoc.vlm_risk_runs ORDER BY created_at DESC LIMIT 50")).all()
    return RiskRunList(items=[RiskRunView(**rm._view(r)) for r in rows])


@router.post("/risk/runs", response_model=RiskRunView, status_code=201, summary="Start a dry run or an apply run (vms:scope; apply needs a completed dry run)")
def start_risk_run(body: RiskRunStart, request: Request, p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> RiskRunView:
    if body.mode == "apply" and not body.confirm:
        raise ApiError(422, "confirmation_required", "Applying changes stored priorities: confirm that the dry-run comparison was reviewed")
    rid = rm.start(conn, p.org_id, p.user_id, p.email, mode=body.mode, batch_size=body.batch_size, note=body.note)
    _audit(request, p, "VLM_RISK_RUN_STARTED", rid, {"mode": body.mode, "batch_size": body.batch_size})
    return RiskRunView(**rm._view(rm._run(conn, rid)))


@router.get("/risk/runs/{run_id}", response_model=RiskRunSummary, summary="One run with its before and after comparison")
def get_risk_run(run_id: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> RiskRunSummary:
    return RiskRunSummary.model_validate(rm.summary(conn, run_id))


@router.post("/risk/runs/{run_id}/step", response_model=RiskRunView, summary="Process the next batch now (the jobs worker also advances a running run each cycle)")
def step_risk_run(run_id: uuid.UUID, request: Request, p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> RiskRunView:
    return RiskRunView(**rm.step(conn, run_id))


@router.post("/risk/runs/{run_id}/cancel", response_model=RiskRunView, summary="Stop a running run; what it already applied stays and can be restored")
def cancel_risk_run(run_id: uuid.UUID, request: Request, p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> RiskRunView:
    v = rm.cancel(conn, run_id)
    _audit(request, p, "VLM_RISK_RUN_CANCELLED", run_id, {})
    return RiskRunView(**v)


@router.post("/risk/runs/{run_id}/restore", response_model=RiskRunSummary, summary="Put back the previous score and priority of every finding the run changed")
def restore_risk_run(run_id: uuid.UUID, request: Request, p: Principal = Depends(require("vms:scope")), conn: Connection = Depends(request_connection)) -> RiskRunSummary:
    v = rm.restore(conn, run_id)
    _audit(request, p, "VLM_RISK_RUN_RESTORED", run_id, {"restored": v["restored"]})
    return RiskRunSummary.model_validate({**rm.summary(conn, run_id), "restored": v["restored"]})
