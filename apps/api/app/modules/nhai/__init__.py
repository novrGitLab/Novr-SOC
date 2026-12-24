"""Novr Human-Assisted Intelligence (NHAAI) API (Phase 5, workstream F).

The API never calls the model. It assembles the context bundle (server-side, the active organization only,
redacted, bounded), queues an asynchronous job, and serves jobs, draft results and human reviews. The NHAAI worker
(app/nhai/worker.py) runs inference and deterministic validation. A result is a DRAFT until a human with
nhai:review accepts or rejects it; nothing is ever executed from a result.

Consolidation: the same worker, gateway and validator serve VMS finding explanations, asset summaries and NovrChat
answers. Every request, result, failure, recommendation and review is written to ai_activity (SOAR activity centre).
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import activity
from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.nhai import usage as ai_usage
from app.nhai.egress import NEVER_EXTERNAL_REF_TYPES, policy_from_settings
from app.nhai.evidence import alert_bundle, asset_bundle, case_bundle, finding_bundle
from app.nhai.posture import organization_bundle, platform_bundle
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.common import ActorRef, ResourceRef
from novrsoc_contracts.v1.nhai import (AlertExplanationRequest, AssetSummaryRequest, CaseAssistanceRequest, ContextBundle,
                                       FindingExplanationRequest, HumanReview, NhaiJob, NhaiJobList, NhaiOrgActivity, NhaiOverview,
                                       NhaiAdminStatus, NhaiBudgetStatus, NhaiExternalGate, NhaiOrgControls, NhaiOrgControlsSet, NhaiOutcomeCount, NhaiReadiness,
                                       NhaiResult, NhaiReviewRequest, NhaiStatusCheck, NhaiUsageDay, PostureAnalysisRequest)

MODULE = ModuleInfo(name="nhai", workstream="F", prefix="/api/v1/nhai",
                    summary="Novr Human-Assisted Intelligence: asynchronous, evidence-grounded drafts for human review")
router = APIRouter(prefix="/api/v1/nhai", tags=["nhai"], responses=ERRORS)

_COLS = """id, task, subject_type, subject_id, status, requested_by, requested_label, queued_at, started_at, finished_at,
           deadline_at, attempts, error_code, result, review_decision, reviewer_id, reviewer_label, review_note, reviewed_at"""


def _job(r) -> NhaiJob:
    result = None
    if r.result is not None:
        result = NhaiResult.model_validate(r.result)
        if r.review_decision is not None:
            review = HumanReview(reviewer=ActorRef(type="user", id=r.reviewer_id, label=r.reviewer_label or ""),
                                 decision=r.review_decision, note=r.review_note, reviewed_at=r.reviewed_at)
            result = result.model_copy(update={"review": review, "status": "rejected" if r.review_decision == "reject" else "accepted"})
    return NhaiJob(id=r.id, task=r.task, subject=ResourceRef(type=r.subject_type, id=r.subject_id), status=r.status,
                   requested_by=ActorRef(type="user" if r.requested_by else "system", id=r.requested_by, label=r.requested_label),
                   queued_at=r.queued_at,
                   started_at=r.started_at, finished_at=r.finished_at, deadline_at=r.deadline_at, attempts=r.attempts,
                   error_code=r.error_code, result=result)


def _get(conn: Connection, job_id: uuid.UUID):
    r = conn.execute(text(f"SELECT {_COLS} FROM novrsoc.nhai_jobs WHERE id = :id"), {"id": job_id}).first()  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
    if r is None:
        raise not_found("NHAAI job not found")
    return r


MODULE_OF = {"alert": "soc", "vms_finding": "vms", "asset": "assets", "chat_message": "chat", "case": "soc",
             "organization": "nhai", "platform": "nhai"}


def org_controls(conn: Connection) -> dict:
    """The active organization's AI controls (no row: AI on, platform defaults)."""
    r = conn.execute(text("SELECT ai_enabled, blocked_ref_types, updated_at FROM novrsoc.ai_org_controls")).first()
    return {"ai_enabled": True, "blocked_ref_types": [], "updated_at": None} if r is None else \
        {"ai_enabled": r.ai_enabled, "blocked_ref_types": list(r.blocked_ref_types), "updated_at": r.updated_at}


def assert_ai_enabled(conn: Connection) -> None:
    if not org_controls(conn)["ai_enabled"]:
        raise ApiError(403, "ai_disabled_for_org", "AI analysis is turned off for this organization")


def queue_job(conn: Connection, p: Principal, settings: Settings, request: Request, bundle: ContextBundle):
    """Queue one NHAAI job for the bundle's subject (an identical queued/running job is returned instead).
    Returns (job row, created)."""
    assert_ai_enabled(conn)
    task, stype, sid = bundle.task.value, bundle.subject.type, bundle.subject.id
    existing = conn.execute(text(f"""SELECT {_COLS} FROM novrsoc.nhai_jobs WHERE task = :t AND subject_type = :st
                                     AND subject_id = :s AND status IN ('queued', 'running')"""), {"t": task, "st": stype, "s": sid}).first()  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
    if existing is not None:
        return existing, False
    deadline = datetime.now(timezone.utc) + timedelta(seconds=settings.nhai_job_deadline_seconds)
    r = conn.execute(text(f"""INSERT INTO novrsoc.nhai_jobs (org_id, task, subject_type, subject_id, requested_by, requested_label,
                                                              deadline_at, bundle)
                              VALUES (:o, :t, :st, :s, :u, :l, :d, CAST(:b AS jsonb)) RETURNING {_COLS}"""),  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
                     {"o": p.org_id, "t": task, "st": stype, "s": sid, "u": p.user_id, "l": p.email, "d": deadline,
                      "b": bundle.model_dump_json()}).one()
    activity.ai(conn, "analysis_requested", MODULE_OF.get(stype, "nhai"), task=task, subject_type=stype, subject_id=sid,
                actor_id=p.user_id, actor_label=p.email, outcome="pending", nhai_job_id=r.id,
                summary=f"NHAAI {task.replace('_', ' ')} requested ({len(bundle.evidence)} evidence items)",
                details={"evidence_items": len(bundle.evidence)})
    audit.record("NHAI_JOB_QUEUED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="nhai_job",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"task": task, "subject": sid, "evidence_items": len(bundle.evidence)})
    return r, True


def queue_system_job(conn: Connection, settings: Settings, actor, bundle: ContextBundle):
    """Queue one NHAAI job on behalf of a SOAR run (case analysis inside the standard workflow, never per alert). The
    requester is the run's person, or the automation (requested_by NULL, label 'NovrSOAR automation'; migration 0025).
    An identical queued/running job is returned instead. Returns (job row, created)."""
    assert_ai_enabled(conn)
    task, stype, sid = bundle.task.value, bundle.subject.type, bundle.subject.id
    existing = conn.execute(text(f"""SELECT {_COLS} FROM novrsoc.nhai_jobs WHERE task = :t AND subject_type = :st
                                     AND subject_id = :s AND status IN ('queued', 'running')"""), {"t": task, "st": stype, "s": sid}).first()  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
    if existing is not None:
        return existing, False
    deadline = datetime.now(timezone.utc) + timedelta(seconds=settings.nhai_job_deadline_seconds)
    label = actor.label if actor.user_id else "NovrSOAR automation"
    r = conn.execute(text(f"""INSERT INTO novrsoc.nhai_jobs (org_id, task, subject_type, subject_id, requested_by, requested_label,
                                                              deadline_at, bundle)
                              VALUES (:o, :t, :st, :s, :u, :l, :d, CAST(:b AS jsonb)) RETURNING {_COLS}"""),  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
                     {"o": actor.org_id, "t": task, "st": stype, "s": sid, "u": actor.user_id, "l": label, "d": deadline,
                      "b": bundle.model_dump_json()}).one()
    activity.ai(conn, "analysis_requested", MODULE_OF.get(stype, "nhai"), task=task, subject_type=stype, subject_id=sid,
                actor_type="user" if actor.user_id else "system", actor_id=actor.user_id, actor_label=label, outcome="pending",
                nhai_job_id=r.id, summary=f"NHAAI {task.replace('_', ' ')} requested by the SOAR workflow "
                                          f"({len(bundle.evidence)} evidence items)",
                details={"evidence_items": len(bundle.evidence), "origin": "soar"})
    audit.record("NHAI_JOB_QUEUED", "success", org_id=actor.org_id, actor_type="user" if actor.user_id else "system",
                 actor_id=actor.user_id, actor_label=label, resource_type="nhai_job", resource_id=str(r.id),
                 details={"task": task, "subject": sid, "evidence_items": len(bundle.evidence), "origin": "soar"})
    return r, True


def _require_backend(settings: Settings) -> None:
    if settings.nhai_backend == "unconfigured":
        raise ApiError(503, "integration_unconfigured", "NHAAI inference is not configured for this installation")


def _answer(row, created: bool):
    return _job(row) if created else JSONResponse(_job(row).model_dump(mode="json"), status_code=200)


@router.post("/alert-explanations", response_model=NhaiJob, status_code=202,
             summary="Queue an evidence-grounded explanation of one alert (asynchronous)")
def request_alert_explanation(body: AlertExplanationRequest, request: Request, p: Principal = Depends(require("nhai:analyze")),
                              conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    _require_backend(settings)
    bundle = alert_bundle(conn, p.org_id, p.user_id, body.alert_id, max_chars=settings.nhai_max_prompt_chars,
                          include_findings=p.has("vms:read"))
    return _answer(*queue_job(conn, p, settings, request, bundle))


@router.post("/finding-explanations", response_model=NhaiJob, status_code=202,
             summary="Queue an explanation of one VMS finding, with its CVE intelligence and asset (asynchronous)")
def request_finding_explanation(body: FindingExplanationRequest, request: Request, p: Principal = Depends(require("nhai:analyze")),
                                conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    _require_backend(settings)
    if not p.has("vms:read"):
        raise ApiError(403, "forbidden", "Insufficient permissions", {"required": "vms:read"})
    bundle = finding_bundle(conn, p.org_id, p.user_id, body.finding_id, max_chars=settings.nhai_max_prompt_chars)
    return _answer(*queue_job(conn, p, settings, request, bundle))


@router.post("/asset-summaries", response_model=NhaiJob, status_code=202,
             summary="Queue an evidence-grounded summary of one asset across SIEM, VMS and intelligence (asynchronous)")
def request_asset_summary(body: AssetSummaryRequest, request: Request, p: Principal = Depends(require("nhai:analyze")),
                          conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    _require_backend(settings)
    if not p.has("assets:read"):
        raise ApiError(403, "forbidden", "Insufficient permissions", {"required": "assets:read"})
    bundle = asset_bundle(conn, p.org_id, p.user_id, body.asset_id, max_chars=settings.nhai_max_prompt_chars)
    return _answer(*queue_job(conn, p, settings, request, bundle))


@router.post("/case-assistance", response_model=NhaiJob, status_code=202,
             summary="Queue investigation assistance for one case: linked alerts, timeline, intelligence matches (asynchronous)")
def request_case_assistance(body: CaseAssistanceRequest, request: Request, p: Principal = Depends(require("nhai:analyze")),
                            conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    _require_backend(settings)
    if not p.has("cases:read"):
        raise ApiError(403, "forbidden", "Insufficient permissions", {"required": "cases:read"})
    bundle = case_bundle(conn, p.org_id, p.user_id, body.case_id, max_chars=settings.nhai_max_prompt_chars,
                         include_findings=p.has("vms:read"))
    return _answer(*queue_job(conn, p, settings, request, bundle))


def jobs_for_subject(conn: Connection, subject_type: str, subject_id: str, limit: int = 5) -> list[NhaiJob]:
    rows = conn.execute(text(f"""SELECT {_COLS} FROM novrsoc.nhai_jobs WHERE subject_type = :t AND subject_id = :s
                                 ORDER BY queued_at DESC LIMIT :n"""), {"t": subject_type, "s": subject_id, "n": limit}).all()  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
    return [_job(r) for r in rows]


@router.get("/jobs", response_model=NhaiJobList, summary="NHAAI jobs of the active organization (newest first)")
def list_jobs(subject_id: str | None = Query(None, max_length=200), limit: int = Query(50, ge=1, le=200),
              p: Principal = Depends(require("nhai:analyze")), conn: Connection = Depends(request_connection)) -> NhaiJobList:
    rows = conn.execute(text(f"""SELECT {_COLS} FROM novrsoc.nhai_jobs WHERE (CAST(:s AS text) IS NULL OR subject_id = :s)
                                 ORDER BY queued_at DESC LIMIT :n"""), {"s": subject_id, "n": limit}).all()  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
    return NhaiJobList(items=[_job(r) for r in rows])


@router.get("/jobs/{job_id}", response_model=NhaiJob, summary="One NHAAI job, with its draft result when finished")
def get_job(job_id: uuid.UUID, p: Principal = Depends(require("nhai:analyze")), conn: Connection = Depends(request_connection)) -> NhaiJob:
    return _job(_get(conn, job_id))


@router.post("/jobs/{job_id}/review", response_model=NhaiJob, summary="Accept or reject a draft (human review)")
def review_job(job_id: uuid.UUID, body: NhaiReviewRequest, request: Request, p: Principal = Depends(require("nhai:review")),
               conn: Connection = Depends(request_connection)) -> NhaiJob:
    r = _get(conn, job_id)
    if r.status != "succeeded":
        raise ApiError(409, "conflict", "Only a finished draft can be reviewed")
    if r.review_decision is not None:
        raise ApiError(409, "conflict", "This draft was already reviewed")
    if body.decision == "reject" and len(body.note.strip()) < 3:
        raise ApiError(422, "validation_error", "A rejection needs a note")
    r = conn.execute(text(f"""UPDATE novrsoc.nhai_jobs SET review_decision = :d, reviewer_id = :u, reviewer_label = :l,
                              review_note = :n, reviewed_at = now() WHERE id = :id AND review_decision IS NULL RETURNING {_COLS}"""),  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
                     {"d": body.decision, "u": p.user_id, "l": p.email, "n": body.note, "id": job_id}).one()
    job_row = conn.execute(text("SELECT task, subject_type, subject_id FROM novrsoc.nhai_jobs WHERE id = :id"), {"id": job_id}).one()
    activity.ai(conn, "review", MODULE_OF.get(job_row.subject_type, "nhai"), task=job_row.task, subject_type=job_row.subject_type,
                subject_id=job_row.subject_id, actor_id=p.user_id, actor_label=p.email,
                outcome="success" if body.decision != "reject" else "refused", nhai_job_id=job_id,
                summary=f"Human review: {body.decision}" + (f" ({body.note[:200]})" if body.note else ""))
    audit.record("NHAI_RESULT_REVIEWED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="nhai_job", resource_id=str(job_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"decision": body.decision})
    return _job(r)


# ---------------------------------------------------------------- combined analysis, readiness, retry
WORKER_FRESH = timedelta(minutes=5)
QUEUE_STUCK_SECONDS = 600
_SIZE = re.compile(r"[:\-]e?(\d+(?:\.\d+)?)b\b")


def _pilot(model: str | None) -> tuple[bool, str]:
    """A model under 7B parameters runs NHAAI as a limited, labelled pilot (its drafts are less reliable)."""
    m = _SIZE.search(model or "")
    if m and float(m.group(1)) < 7:
        return True, (f"{model} is a small model: NHAAI runs as a limited pilot. Drafts are less reliable; every statement "
                      "must still cite evidence, deterministic checks still apply, and an analyst reviews each draft.")
    return False, ""


def _queue_stats(conn: Connection):
    return conn.execute(text("""SELECT count(*) FILTER (WHERE status = 'queued') AS queued, count(*) FILTER (WHERE status = 'running') AS running,
               extract(epoch FROM now() - min(queued_at) FILTER (WHERE status = 'queued'))::int AS oldest,
               count(*) FILTER (WHERE status = 'succeeded' AND finished_at > now() - interval '24 hours') AS ok24,
               count(*) FILTER (WHERE status IN ('failed', 'timed_out') AND finished_at > now() - interval '24 hours') AS bad24,
               count(*) FILTER (WHERE status = 'succeeded' AND review_decision IS NULL) AS review,
               max(finished_at) FILTER (WHERE status = 'succeeded') AS last_ok
        FROM novrsoc.nhai_jobs""")).one()


def readiness(conn: Connection, settings: Settings) -> NhaiReadiness:
    q = _queue_stats(conn)
    hb = conn.execute(text("SELECT * FROM novrsoc.nhai_worker_status()")).first()
    reasons, worker_state, seen, model = [], "unknown", None, None
    if hb is not None:
        seen = hb.last_seen_at
        fresh = datetime.now(timezone.utc) - hb.last_seen_at < WORKER_FRESH
        worker_state = hb.state if fresh else "failing"
        m = re.search(r"model=([a-z0-9._:/-]{1,80})", hb.detail or "")
        model = m.group(1) if m else None
        if not fresh:
            reasons.append(f"The NHAAI worker has not reported since {hb.last_seen_at:%Y-%m-%d %H:%M} UTC.")
        elif hb.state != "ok":
            reasons.append(f"The NHAAI worker reports {hb.state}: {hb.detail}")
    else:
        reasons.append("The NHAAI worker has never reported a heartbeat.")
    configured = settings.nhai_backend != "unconfigured"
    if not configured:
        reasons.insert(0, "NHAAI inference is not configured for this installation.")
    if q.oldest is not None and q.oldest > QUEUE_STUCK_SECONDS:
        reasons.append(f"The oldest queued job has waited {q.oldest // 60} minutes.")
    if q.bad24 and not q.ok24:
        reasons.append(f"{q.bad24} job(s) failed in the last 24 hours and none succeeded.")
    state = "unavailable" if not configured else ("ready" if not reasons else "degraded")
    pilot, note = _pilot(model)
    return NhaiReadiness(state=state, reasons=reasons, backend_configured=configured, model=model, pilot=pilot, pilot_note=note,
                         worker_state=worker_state, worker_last_seen_at=seen, queued=q.queued, running=q.running,
                         oldest_queued_seconds=q.oldest, succeeded_24h=q.ok24, failed_24h=q.bad24, awaiting_review=q.review,
                         last_success_at=q.last_ok)


@router.get("/readiness", response_model=NhaiReadiness, summary="NHAAI readiness from records: backend, worker heartbeat, queue, outcomes")
def get_readiness(p: Principal = Depends(require("nhai:analyze")), conn: Connection = Depends(request_connection),
                  settings: Settings = Depends(get_settings)) -> NhaiReadiness:
    return readiness(conn, settings)


def admin_status(conn: Connection, settings: Settings) -> NhaiAdminStatus:
    """Operational status for administrators, from records and settings only. The API never contacts the model or a
    provider, so a component is `healthy` only when the worker's own recent heartbeat says so. Nothing returned here is a
    secret, a prompt, a completion or evidence; failure codes are the fixed codes of connectors/inference_errors.py."""
    now = datetime.now(timezone.utc)
    q = _queue_stats(conn)
    hb = conn.execute(text("SELECT * FROM novrsoc.nhai_worker_status()")).first()
    seen, model = None, None
    if hb is None:
        worker = NhaiStatusCheck(key="worker", label="NHAAI worker", state="unknown", detail="The worker has never reported a heartbeat.")
    else:
        seen = hb.last_seen_at
        m = re.search(r"model=([a-z0-9._:/-]{1,80})", hb.detail or "")
        model = m.group(1) if m else None
        if now - hb.last_seen_at >= WORKER_FRESH:
            worker = NhaiStatusCheck(key="worker", label="NHAAI worker", state="unavailable",
                                     detail=f"No heartbeat since {hb.last_seen_at:%Y-%m-%d %H:%M} UTC.")
        elif hb.state == "ok":
            worker = NhaiStatusCheck(key="worker", label="NHAAI worker", state="healthy", detail="Heartbeat is recent and reports ok.")
        else:
            worker = NhaiStatusCheck(key="worker", label="NHAAI worker", state="degraded", detail=f"The worker reports {hb.state}.")
    name = settings.nhai_backend
    if name == "unconfigured":
        backend = NhaiStatusCheck(key="backend", label="Inference backend", state="unconfigured",
                                  detail="No inference backend is configured. NHAAI requests are refused.")
    elif name == "test_adapter":
        backend = NhaiStatusCheck(key="backend", label="Inference backend", state="degraded",
                                  detail="Deterministic test adapter. It is not a real model and is for development only.")
    elif worker.state == "healthy":
        backend = NhaiStatusCheck(key="backend", label="Inference backend", state="healthy",
                                  detail="NVIDIA is the only inference provider and the worker reports ok. There is no local model and no "
                                         "fallback. The API does not call the provider itself.")
    else:
        backend = NhaiStatusCheck(key="backend", label="Inference backend",
                                  state="unknown" if worker.state == "unknown" else ("unavailable" if worker.state == "unavailable" else "degraded"),
                                  detail="NVIDIA is configured but the worker is not reporting healthy. AI requests fail with a clear error "
                                         "until it is.")
    policy = policy_from_settings(settings)
    if not settings.nhai_external_provider_enabled:
        gate_state = "closed"
    elif not policy.allows_anything:
        gate_state = "open_without_approved_types"
    else:
        gate_state = "open"
    gate = NhaiExternalGate(state=gate_state, provider="nvidia_nim", provider_implemented=True,
                            approved_ref_types=sorted(policy.allowed_ref_types - NEVER_EXTERNAL_REF_TYPES),
                            never_external_ref_types=sorted(NEVER_EXTERNAL_REF_TYPES))
    last_fail = conn.execute(text("""SELECT finished_at, error_code FROM novrsoc.nhai_jobs
                                      WHERE status IN ('failed', 'timed_out') ORDER BY finished_at DESC NULLS LAST LIMIT 1""")).first()
    used = ai_usage.tokens_used_today(conn)
    budget = NhaiBudgetStatus(state="unlimited", daily_budget=0, used_today=used, remaining=None)   # no cap: metering only
    days = conn.execute(text("""SELECT (created_at AT TIME ZONE 'UTC')::date AS d, count(*) AS n,
                                        COALESCE(sum(prompt_tokens), 0)::bigint AS p, COALESCE(sum(completion_tokens), 0)::bigint AS c
                                   FROM novrsoc.ai_usage_events WHERE created_at > now() - interval '7 days'
                                  GROUP BY 1 ORDER BY 1""")).all()
    outcomes = conn.execute(text("""SELECT outcome, count(*) AS n FROM novrsoc.ai_usage_events
                                     WHERE created_at > now() - interval '24 hours' GROUP BY 1 ORDER BY 2 DESC""")).all()
    checks = [
        NhaiStatusCheck(key="backend_selected", label="Backend selected", state="healthy" if name != "unconfigured" else "unconfigured",
                        detail=f"NOVRSOC_NHAI_BACKEND={name}"),
        NhaiStatusCheck(key="worker_heartbeat", label="Worker heartbeat", state=worker.state, detail=worker.detail),
        NhaiStatusCheck(key="external_provider", label="NVIDIA provider",
                        state="disabled" if gate_state == "closed" else "unknown",
                        detail="The platform switch for sending evidence to NVIDIA is off, so no AI request can run." if gate_state == "closed"
                        else "The outbound gate is open. The API does not hold the provider key or call the provider: the worker "
                             "reports whether it answers."),
        NhaiStatusCheck(key="external_evidence_types", label="Approved outbound evidence types",
                        state="disabled" if not policy.allows_anything else "healthy",
                        detail="No evidence type is approved: nothing is sent." if not policy.allows_anything
                        else "Only the listed types may be sent, after redaction and identifier masking; credentials, keys and secrets never are."),
        NhaiStatusCheck(key="token_budget", label="Token cap", state="disabled",
                        detail="No daily or per-organization token cap (owner decision). Usage is metered below."),
        NhaiStatusCheck(key="usage_ledger", label="Usage ledger", state="healthy" if days or used else "unknown",
                        detail="Rows exist for this organization." if days or used else "No usage recorded for this organization in the last 7 days."),
    ]
    reasons_bad = [c for c in (worker, backend) if c.state in ("unavailable", "unconfigured")]
    service = "unconfigured" if backend.state == "unconfigured" else ("unavailable" if reasons_bad else (
        "healthy" if worker.state == "healthy" and backend.state == "healthy" else ("unknown" if worker.state == "unknown" else "degraded")))
    return NhaiAdminStatus(
        generated_at=now, service=service, worker=worker, worker_last_seen_at=seen, backend=backend, backend_name=name,
        model=model, external_gate=gate, queued=q.queued, running=q.running,
        oldest_queued_seconds=q.oldest, succeeded_24h=q.ok24, failed_24h=q.bad24, last_success_at=q.last_ok,
        last_failure_at=last_fail.finished_at if last_fail else None, last_failure_code=last_fail.error_code if last_fail else None,
        budget=budget, usage_7d=[NhaiUsageDay(day=r.d.isoformat(), requests=r.n, prompt_tokens=r.p, completion_tokens=r.c) for r in days],
        outcomes_24h=[NhaiOutcomeCount(outcome=r.outcome, count=r.n) for r in outcomes],
        usage_retention_days=int(settings.retention_ai_usage_days), checks=checks)


@router.get("/admin/status", response_model=NhaiAdminStatus,
            summary="NHAAI administrator status: worker, backend, queue, usage, budget and the external gate (read-only)")
def get_admin_status(p: Principal = Depends(require("ai_gateway:manage")), conn: Connection = Depends(request_connection),
                     settings: Settings = Depends(get_settings)) -> NhaiAdminStatus:
    return admin_status(conn, settings)


@router.get("/org-controls", response_model=NhaiOrgControls,
            summary="The organization's AI controls: AI on or off and blocked evidence types")
def get_org_controls(p: Principal = Depends(require("nhai:analyze")), conn: Connection = Depends(request_connection)) -> NhaiOrgControls:
    return NhaiOrgControls(**org_controls(conn))


@router.put("/org-controls", response_model=NhaiOrgControls,
            summary="Set the organization's AI controls (can only narrow what the platform sends to NVIDIA)")
def set_org_controls(body: NhaiOrgControlsSet, request: Request, p: Principal = Depends(require("ai_gateway:manage")),
                     conn: Connection = Depends(request_connection)) -> NhaiOrgControls:
    before = org_controls(conn)
    blocked = sorted({t.lower() for t in body.blocked_ref_types})
    conn.execute(text("""INSERT INTO novrsoc.ai_org_controls (org_id, ai_enabled, blocked_ref_types, updated_by, updated_at)
                         VALUES (:o, :e, :b, :u, now())
                         ON CONFLICT (org_id) DO UPDATE SET ai_enabled = EXCLUDED.ai_enabled, blocked_ref_types = EXCLUDED.blocked_ref_types,
                                                            updated_by = EXCLUDED.updated_by, updated_at = now()"""),
                 {"o": p.org_id, "e": body.ai_enabled, "b": blocked, "u": p.user_id})
    audit.record("NHAI_ORG_CONTROLS_SET", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="organization",
                 resource_id=str(p.org_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"ai_enabled": [before["ai_enabled"], body.ai_enabled], "blocked_ref_types": blocked})
    return NhaiOrgControls(**org_controls(conn))


@router.get("/overview", response_model=NhaiOverview, summary="NHAAI across the command scope (platform staff), per organization")
def overview(p: Principal = Depends(require("nhai:analyze")), conn: Connection = Depends(request_connection),
             settings: Settings = Depends(get_settings)) -> NhaiOverview:
    from app.modules.command import command_scope
    scope = command_scope(conn, p)
    rows = []
    try:
        for o in scope.orgs:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(o.id)})
            q = _queue_stats(conn)
            rows.append(NhaiOrgActivity(org_id=o.id, org_name=o.name, queued=q.queued, running=q.running, succeeded_24h=q.ok24,
                                        failed_24h=q.bad24, awaiting_review=q.review, last_success_at=q.last_ok))
    finally:
        conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(p.org_id)})
    return NhaiOverview(readiness=readiness(conn, settings), organizations=rows)


@router.post("/posture-analyses", response_model=NhaiJob, status_code=202,
             summary="Queue a combined analysis: SIEM, VMS, assets, cases, Threat Insights, SOAR, remediation and posture")
def request_posture_analysis(body: PostureAnalysisRequest, request: Request, p: Principal = Depends(require("nhai:analyze")),
                             conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    _require_backend(settings)
    if body.scope == "platform":
        from app.modules.command import command_scope
        scope = command_scope(conn, p)            # 403 for anybody outside NovrSOC platform staff
        kind = conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": p.org_id}).scalar()
        if kind != "platform":
            raise ApiError(409, "platform_organization_required",
                           "A platform-wide analysis is stored in the platform organization: switch to it first")
        bundle = platform_bundle(conn, p, scope.orgs, body.window_days, max_chars=settings.nhai_max_prompt_chars)
    else:
        bundle = organization_bundle(conn, p, body.window_days, max_chars=settings.nhai_max_prompt_chars)
    return _answer(*queue_job(conn, p, settings, request, bundle))


@router.post("/jobs/{job_id}/retry", response_model=NhaiJob, status_code=202,
             summary="Queue the same request again for a failed or timed-out job (evidence assembled afresh)")
def retry_job(job_id: uuid.UUID, request: Request, p: Principal = Depends(require("nhai:analyze")),
              conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    _require_backend(settings)
    r = conn.execute(text("SELECT task, subject_type, subject_id, status, bundle FROM novrsoc.nhai_jobs WHERE id = :id"), {"id": job_id}).first()
    if r is None:
        raise not_found("NHAAI job not found")
    if r.status not in ("failed", "timed_out"):
        raise ApiError(409, "conflict", "Only a failed or timed-out job can be retried")
    mc = settings.nhai_max_prompt_chars
    if r.task == "posture_analysis":
        window = next((json.loads(e["excerpt"]).get("window_days", 7) for e in (r.bundle or {}).get("evidence", [])
                       if e["ref"]["type"] == "analysis_scope"), 7)
        if r.subject_type == "platform":
            from app.modules.command import command_scope
            bundle = platform_bundle(conn, p, command_scope(conn, p).orgs, window, max_chars=mc)
        else:
            bundle = organization_bundle(conn, p, window, max_chars=mc)
    elif r.task == "alert_explanation":
        bundle = alert_bundle(conn, p.org_id, p.user_id, uuid.UUID(r.subject_id), max_chars=mc, include_findings=p.has("vms:read"))
    elif r.task == "finding_explanation" and p.has("vms:read"):
        bundle = finding_bundle(conn, p.org_id, p.user_id, uuid.UUID(r.subject_id), max_chars=mc)
    elif r.task == "asset_summary" and p.has("assets:read"):
        bundle = asset_bundle(conn, p.org_id, p.user_id, uuid.UUID(r.subject_id), max_chars=mc)
    elif r.task == "investigation_assistance" and r.subject_type == "case" and p.has("cases:read"):
        bundle = case_bundle(conn, p.org_id, p.user_id, uuid.UUID(r.subject_id), max_chars=mc, include_findings=p.has("vms:read"))
    else:
        raise ApiError(409, "not_retryable", "This job cannot be retried here (ask again from its page, or you lack the permission)")
    audit.record("NHAI_JOB_RETRIED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="nhai_job",
                 resource_id=str(job_id), request_id=request.state.request_id, ip=client_ip(request), details={"task": r.task})
    return _answer(*queue_job(conn, p, settings, request, bundle))
