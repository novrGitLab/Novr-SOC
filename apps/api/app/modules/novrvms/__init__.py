"""NovrVMS: endpoint vulnerability assessment (agent protocol), package findings and approval-gated remediation.

Agent side (PUBLIC routes; the device credential issued at NovrAgent enrollment is the only key, stored only as a SHA-256):
  POST /agent/register              the agent announces version, platform and capabilities (never reactivates a revoked agent)
  POST /agent/heartbeat             health; returns whether an assessment is due and how many commands wait
  POST /agent/assessments           package inventory; idempotent per assessment id; the ack says queued/processed/failed, not "received"
  GET  /agent/assessments/{id}      processing state of one submission
  GET  /agent/commands              due commands (assess, or a typed remediate operation); each is delivered once
  POST /agent/commands/{id}/result  the command's outcome (a remediation still needs a reassessment to verify it)
Operator side (permissions in brackets):
  GET /vulnerabilities, GET /vulnerabilities/{id} [vms:read]; POST /vulnerabilities/{id}/status [vms:manage]
  POST /vulnerabilities/{id}/remediation (propose) [vms:manage]; POST /remediation/{id}/decision (approve/reject) [response:approve]
  POST /remediation/{id}/cancel|retry [vms:manage]; GET /remediation [vms:read]
  GET /assets/{id}/status, GET /assessments [vms:read]; POST /assets/{id}/assess [vms:scan]
  POST /assessments/{id}/retry [vms:manage]; POST /advisories [intel:manage]
  GET /assessments (filters, paging), GET /assessments/{id} (the full report), GET /assessments/{id}/packages, GET /assessments/{id}/export [vms:read]
  POST /agent/assessments/failed   the agent could not collect an inventory at all (recorded as a failed assessment)
Vulnerability findings here are package findings; they never become SOAR cases and never share state with Wazuh alerts.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.core.ratelimit import limited
from app.core.security import sha256
from app.db.session import request_connection, set_context
from app.modules import ModuleInfo
from app.novrvms import osv, reports, service as svc
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.novrvms import (AdvisoryImport, AdvisoryImportResult, AssessmentFailureReport, AssessmentReport, ReportPackageList, AgentCommand, AgentCommandAck, AgentCommandList, AgentCommandResult,
                                          AgentHeartbeat, AgentHeartbeatAck, AgentRegister, AgentRegisterAck, AssessmentAck, AssessmentList,
                                          AssessmentSubmit, AssessmentView, CaseVulnerabilityContext, AssessRequest, FindingStatusChange, GuidanceView, NovrvmsAssetStatus, OsvImport, OsvImportResult,
                                          RemediationActionList, RemediationActionView, RemediationDecision, RemediationPropose, VulnerabilityDetail,
                                          VulnerabilityEvent, VulnerabilityList, VulnerabilityView)

MODULE = ModuleInfo(name="novrvms", workstream="B", prefix="/api/v1/novrvms",
                    summary="NovrVMS endpoint assessment agent protocol, package vulnerability findings and approval-gated remediation")
router = APIRouter(prefix="/api/v1/novrvms", tags=["novrvms"], responses=ERRORS)
_REFUSED = ApiError(401, "unauthorized", "The device credential is not valid.")
MAX_BODY = 8 * 1024 * 1024


class _Agent:
    def __init__(self, asset_id: uuid.UUID, org_id: uuid.UUID):
        self.asset_id, self.org_id = asset_id, org_id


def agent_ctx(authorization: str | None = Header(default=None), conn: Connection = Depends(request_connection)) -> _Agent:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not (20 <= len(token) <= 200):
        raise _REFUSED
    digest = sha256(token)
    org_id = conn.execute(text("SELECT novrsoc.novragent_device_org(:h)"), {"h": digest}).scalar()
    if org_id is None:
        raise _REFUSED
    set_context(conn, org_id=org_id)
    asset_id = conn.execute(text("""SELECT asset_id FROM novrsoc.asset_components WHERE credential_hash = :h AND component = 'novragent'
                                    AND status NOT IN ('revoked', 'removed')"""), {"h": digest}).scalar()
    if asset_id is None:
        raise _REFUSED
    return _Agent(asset_id, org_id)


def _size_guard(request: Request) -> None:
    try:
        n = int(request.headers.get("content-length", "0"))
    except ValueError:
        n = 0
    if n > MAX_BODY:
        raise ApiError(413, "payload_too_large", f"The submission exceeds {MAX_BODY // (1024 * 1024)} MiB; send an incremental assessment.")


def _revoked(conn: Connection, asset_id: uuid.UUID) -> bool:
    return bool(conn.execute(text("""SELECT 1 FROM novrsoc.asset_components WHERE asset_id = :a AND component = 'novrvms' AND status = 'revoked'
                                     AND NOT EXISTS (SELECT 1 FROM novrsoc.asset_components n WHERE n.asset_id = :a AND n.component = 'novrvms'
                                                     AND n.status NOT IN ('revoked', 'removed'))"""), {"a": asset_id}).first())


@router.post("/agent/register", response_model=AgentRegisterAck, dependencies=[Depends(limited("device"))],
             summary="NovrVMS agent: register this endpoint's assessment component (device credential)")
def agent_register(body: AgentRegister, a: _Agent = Depends(agent_ctx), conn: Connection = Depends(request_connection)) -> AgentRegisterAck:
    if _revoked(conn, a.asset_id):
        raise ApiError(403, "agent_revoked", "This agent was revoked by an administrator; it must be reinstalled through a new enrollment.")
    cid = svc.register_agent(conn, a.asset_id, body.model_dump(mode="json"))
    return AgentRegisterAck(component_id=cid, assessment_interval_minutes=svc.ASSESSMENT_INTERVAL_MINUTES, heartbeat_interval_seconds=svc.HEARTBEAT_SECONDS,
                            assess_now=True)


@router.post("/agent/heartbeat", response_model=AgentHeartbeatAck, dependencies=[Depends(limited("device"))],
             summary="NovrVMS agent: health report; returns whether an assessment is due")
def agent_heartbeat(body: AgentHeartbeat, a: _Agent = Depends(agent_ctx), conn: Connection = Depends(request_connection)) -> AgentHeartbeatAck:
    out = svc.heartbeat(conn, a.asset_id, body.model_dump(mode="json"))
    return AgentHeartbeatAck(accepted=True, assess_now=out["assess_now"], pending_commands=out["pending_commands"],
                             assessment_interval_minutes=svc.ASSESSMENT_INTERVAL_MINUTES, server_time=datetime.now(timezone.utc))


@router.post("/agent/assessments", response_model=AssessmentAck, status_code=202, dependencies=[Depends(limited("device")), Depends(_size_guard)],
             summary="NovrVMS agent: submit a package inventory (idempotent per assessment id)")
def agent_submit(body: AssessmentSubmit, request: Request, a: _Agent = Depends(agent_ctx), conn: Connection = Depends(request_connection)) -> AssessmentAck:
    comp = svc.novrvms_component(conn, a.asset_id)
    if comp is None:
        raise ApiError(409, "not_registered", "Register the NovrVMS agent before submitting assessments.")
    out = svc.submit_assessment(conn, a.asset_id, comp.id, body.model_dump(mode="json"))
    audit.record("NOVRVMS_ASSESSMENT_SUBMITTED", "success" if out["state"] != "failed" else "failure", org_id=a.org_id, actor_type="service",
                 actor_label="novrvms-agent", resource_type="asset", resource_id=str(a.asset_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"assessment_id": body.assessment_id, "state": out["state"], "packages": len(body.packages), "duplicate": out["duplicate"]})
    return AssessmentAck(**out)


@router.post("/agent/assessments/failed", response_model=AssessmentAck, status_code=202, dependencies=[Depends(limited("device")), Depends(_size_guard)],
             summary="NovrVMS agent: report that an inventory could not be collected (recorded as a failed assessment)")
def agent_failed(body: AssessmentFailureReport, request: Request, a: _Agent = Depends(agent_ctx), conn: Connection = Depends(request_connection)) -> AssessmentAck:
    comp = svc.novrvms_component(conn, a.asset_id)
    if comp is None:
        raise ApiError(409, "not_registered", "Register the NovrVMS agent before reporting assessments.")
    out = svc.record_failed_collection(conn, a.asset_id, comp.id, body.model_dump(mode="json"))
    audit.record("NOVRVMS_ASSESSMENT_FAILED", "failure", org_id=a.org_id, actor_type="service", actor_label="novrvms-agent", resource_type="asset",
                 resource_id=str(a.asset_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"assessment_id": body.assessment_id, "duplicate": out["duplicate"]})
    return AssessmentAck(**out)


@router.get("/agent/assessments/{assessment_id}", response_model=AssessmentAck, dependencies=[Depends(limited("device"))],
            summary="NovrVMS agent: processing state of one of its submissions")
def agent_assessment(assessment_id: str, a: _Agent = Depends(agent_ctx), conn: Connection = Depends(request_connection)) -> AssessmentAck:
    r = conn.execute(text("""SELECT assessment_id, state, new_findings, updated_findings, resolved_findings, error FROM novrsoc.novrvms_assessments
                             WHERE assessment_id = :i AND asset_id = :a"""), {"i": assessment_id, "a": a.asset_id}).first()
    if r is None:
        raise not_found("Assessment not found")
    return AssessmentAck(assessment_id=r.assessment_id, state=r.state, new_findings=r.new_findings, updated_findings=r.updated_findings,
                         resolved_findings=r.resolved_findings, error=r.error)


@router.get("/agent/commands", response_model=AgentCommandList, dependencies=[Depends(limited("device"))],
            summary="NovrVMS agent: collect due commands (each is delivered once)")
def agent_commands(a: _Agent = Depends(agent_ctx), conn: Connection = Depends(request_connection)) -> AgentCommandList:
    if svc.novrvms_component(conn, a.asset_id) is None:
        raise ApiError(409, "not_registered", "Register the NovrVMS agent first.")
    return AgentCommandList(commands=[AgentCommand(**c) for c in svc.fetch_commands(conn, a.asset_id)])


@router.post("/agent/commands/{command_id}/result", response_model=AgentCommandAck, dependencies=[Depends(limited("device"))],
             summary="NovrVMS agent: report a command's outcome")
def agent_result(command_id: uuid.UUID, body: AgentCommandResult, request: Request, a: _Agent = Depends(agent_ctx),
                 conn: Connection = Depends(request_connection)) -> AgentCommandAck:
    state = svc.command_result(conn, a.asset_id, command_id, body.model_dump(mode="json"))
    audit.record("NOVRVMS_COMMAND_RESULT", "success" if body.outcome == "succeeded" else "failure", org_id=a.org_id, actor_type="service",
                 actor_label="novrvms-agent", resource_type="asset", resource_id=str(a.asset_id), request_id=request.state.request_id,
                 ip=client_ip(request), details={"command": str(command_id), "outcome": body.outcome, "exit_code": body.exit_code, "error_code": body.error_code})
    return AgentCommandAck(state=state)


# ----------------------------------------------------------------------------------------------- operator side

_V = """v.id, v.asset_id, a.display_name AS asset_name, v.cve_id, v.package_name, v.ecosystem, v.installed_version, v.fixed_version, v.severity, v.cvss, v.epss,
        v.kev, v.priority, v.priority_score, v.priority_factors, v.confidence, v.match_reason, v.status, v.detection_sources, v.first_detected_at,
        v.last_observed_at, v.justification"""


def _vview(r) -> VulnerabilityView:
    return VulnerabilityView(id=r.id, asset_id=r.asset_id, asset_name=r.asset_name, cve_id=r.cve_id, package_name=r.package_name, ecosystem=r.ecosystem,
                             installed_version=r.installed_version, fixed_version=r.fixed_version, severity=r.severity,
                             cvss=float(r.cvss) if r.cvss is not None else None, epss=float(r.epss) if r.epss is not None else None, kev=r.kev,
                             priority=r.priority, priority_score=r.priority_score, priority_factors=r.priority_factors or [], confidence=r.confidence,
                             match_reason=r.match_reason, status=r.status, detection_sources=list(r.detection_sources), first_detected_at=r.first_detected_at,
                             last_observed_at=r.last_observed_at, justification=r.justification)


@router.get("/vulnerabilities", response_model=VulnerabilityList, summary="Package vulnerability findings, highest remediation priority first")
def list_vulnerabilities(status: str | None = Query(None, pattern=r"^[a-z_]{2,40}$"), severity: str | None = Query(None, pattern=r"^[a-z]{3,10}$"),
                         asset_id: uuid.UUID | None = None, assessment_id: uuid.UUID | None = None, q: str | None = Query(None, max_length=100), active: bool = False, limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0),
                         p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> VulnerabilityList:
    where = ["(CAST(:s AS text) IS NULL OR v.status = :s)", "(CAST(:v AS text) IS NULL OR v.severity = :v)", "(CAST(:a AS uuid) IS NULL OR v.asset_id = :a)",
             "(NOT :act OR v.status NOT IN ('remediated', 'accepted_risk', 'false_positive'))",
             "(CAST(:as_ AS uuid) IS NULL OR EXISTS (SELECT 1 FROM novrsoc.novrvms_assessment_findings f WHERE f.vulnerability_id = v.id AND f.assessment_pk = :as_))",
             "(CAST(:q AS text) IS NULL OR v.cve_id ILIKE :q OR v.package_name ILIKE :q OR a.display_name ILIKE :q)"]
    like = "%" + q.replace("%", "").replace("_", "").strip() + "%" if q and q.strip() else None
    prm = {"s": status, "v": severity, "a": asset_id, "as_": assessment_id, "q": like, "act": active, "l": limit, "o": offset}
    # Safe: only module constants and fixed literals are interpolated into this SQL; every value is a bound parameter.
    rows = conn.execute(text(f"""SELECT {_V} FROM novrsoc.asset_vulnerabilities v JOIN novrsoc.assets a ON a.id = v.asset_id WHERE {' AND '.join(where)}
                                 ORDER BY v.priority_score DESC, v.last_observed_at DESC LIMIT :l OFFSET :o"""), prm).all()  # nosec B608
    # Safe: only module constants and fixed literals are interpolated into this SQL; every value is a bound parameter.
    count_sql = f"SELECT count(*) FROM novrsoc.asset_vulnerabilities v JOIN novrsoc.assets a ON a.id = v.asset_id WHERE {' AND '.join(where)}"  # nosec B608
    total = conn.execute(text(count_sql), {k: prm[k] for k in ("s", "v", "a", "as_", "q", "act")}).scalar()
    by_s = {r.status: r.n for r in conn.execute(text("SELECT status, count(*) AS n FROM novrsoc.asset_vulnerabilities GROUP BY status")).all()}
    by_v = {r.severity: r.n for r in conn.execute(text("""SELECT severity, count(*) AS n FROM novrsoc.asset_vulnerabilities
                                                          WHERE status NOT IN ('remediated', 'accepted_risk', 'false_positive') GROUP BY severity""")).all()}
    return VulnerabilityList(items=[_vview(r) for r in rows], total=total or 0, by_status=by_s, by_severity=by_v)


def _aview(r) -> RemediationActionView:
    res = r.result or {}
    return RemediationActionView(id=r.id, vulnerability_id=r.vulnerability_id, asset_id=r.asset_id, asset_name=getattr(r, "asset_name", "") or "",
                                 cve_id=getattr(r, "cve_id", "") or "", operation=r.operation, package=r.params.get("package", ""),
                                 target_version=r.params.get("target_version"), preview=r.preview, state=r.state, requested_label=r.requested_label,
                                 decided_label=r.decided_label, decided_at=r.decided_at, decision_note=r.decision_note, scheduled_for=r.scheduled_for,
                                 timeout_seconds=r.timeout_seconds, attempts=r.attempts, max_attempts=r.max_attempts, started_at=r.started_at,
                                 finished_at=r.finished_at, exit_code=r.exit_code, error_code=r.error_code, output_tail=res.get("output_tail", ""),
                                 created_at=r.created_at)


_A = """r.*, a.display_name AS asset_name, v.cve_id"""
_AJ = """FROM novrsoc.remediation_actions r JOIN novrsoc.assets a ON a.id = r.asset_id JOIN novrsoc.asset_vulnerabilities v ON v.id = r.vulnerability_id"""


@router.get("/vulnerabilities/{vid}", response_model=VulnerabilityDetail, summary="One finding: evidence history, guidance and remediation actions")
def vulnerability(vid: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> VulnerabilityDetail:
    # Safe: only module constants and fixed literals are interpolated into this SQL; every value is a bound parameter.
    r = conn.execute(text(f"SELECT {_V}, v.guidance, v.ecosystem AS eco, v.confidence AS conf, v.asset_id AS aid FROM novrsoc.asset_vulnerabilities v "
                          "JOIN novrsoc.assets a ON a.id = v.asset_id WHERE v.id = :i"), {"i": vid}).first()  # nosec B608
    if r is None:
        raise not_found("Finding not found")
    ok, why = svc.automated_support(conn, r)
    g = r.guidance or {}
    guidance = GuidanceView(fixed_version=g.get("fixed_version"), recommendation=g.get("recommendation", ""), reference=g.get("reference", ""),
                            verification=g.get("verification", ""), automated_supported=ok, automated_unavailable_reason=why, manual_path=g.get("manual_path", ""))
    ev = conn.execute(text("""SELECT occurred_at, kind, from_status, to_status, actor_label, details FROM novrsoc.asset_vulnerability_events
                              WHERE vulnerability_id = :i ORDER BY occurred_at DESC, id DESC LIMIT 200"""), {"i": vid}).all()
    acts = conn.execute(text(f"SELECT {_A} {_AJ} WHERE r.vulnerability_id = :i ORDER BY r.created_at DESC"), {"i": vid}).all()
    return VulnerabilityDetail(finding=_vview(r), guidance=guidance, events=[VulnerabilityEvent(**dict(e._mapping)) for e in ev], actions=[_aview(x) for x in acts],
                               observations=reports.observations(conn, vid))


@router.post("/vulnerabilities/{vid}/status", response_model=VulnerabilityView, summary="Confirm, accept risk, mark false positive or reopen (justification recorded)")
def set_status(vid: uuid.UUID, body: FindingStatusChange, request: Request, p: Principal = Depends(require("vms:manage")),
               conn: Connection = Depends(request_connection)) -> VulnerabilityView:
    final = svc.change_status(conn, vid, body.status, body.justification, actor=p.email)
    audit.record("NOVRVMS_FINDING_STATUS", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vulnerability",
                 resource_id=str(vid), request_id=request.state.request_id, ip=client_ip(request), details={"status": final, "justification": body.justification[:500]})
    # Safe: only module constants and fixed literals are interpolated into this SQL; every value is a bound parameter.
    r = conn.execute(text(f"SELECT {_V} FROM novrsoc.asset_vulnerabilities v JOIN novrsoc.assets a ON a.id = v.asset_id WHERE v.id = :i"), {"i": vid}).first()  # nosec B608
    return _vview(r)


@router.post("/vulnerabilities/{vid}/remediation", response_model=RemediationActionView, status_code=201,
             summary="Propose a remediation (preview shown; execution needs an approval)")
def propose(vid: uuid.UUID, body: RemediationPropose, request: Request, p: Principal = Depends(require("vms:manage")),
            conn: Connection = Depends(request_connection)) -> RemediationActionView:
    rid = svc.propose_remediation(conn, vid, actor=p.email, actor_id=p.user_id, note=body.note)
    audit.record("NOVRVMS_REMEDIATION_PROPOSED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="remediation",
                 resource_id=str(rid), request_id=request.state.request_id, ip=client_ip(request), details={"vulnerability": str(vid)})
    return _aview(conn.execute(text(f"SELECT {_A} {_AJ} WHERE r.id = :i"), {"i": rid}).first())


@router.post("/remediation/{rid}/decision", response_model=RemediationActionView, summary="Approve (optionally scheduled) or reject a proposed remediation")
def decide(rid: uuid.UUID, body: RemediationDecision, request: Request, p: Principal = Depends(require("response:approve")),
           conn: Connection = Depends(request_connection)) -> RemediationActionView:
    state = svc.decide_remediation(conn, rid, approve=body.approve, actor=p.email, actor_id=p.user_id, note=body.note, scheduled_for=body.scheduled_for)
    audit.record("NOVRVMS_REMEDIATION_APPROVED" if body.approve else "NOVRVMS_REMEDIATION_REJECTED", "success", org_id=p.org_id, actor_id=p.user_id,
                 actor_label=p.email, resource_type="remediation", resource_id=str(rid), request_id=request.state.request_id, ip=client_ip(request),
                 details={"state": state, "note": body.note[:500], "scheduled_for": body.scheduled_for})
    return _aview(conn.execute(text(f"SELECT {_A} {_AJ} WHERE r.id = :i"), {"i": rid}).first())


@router.post("/remediation/{rid}/cancel", response_model=RemediationActionView, summary="Cancel a remediation the agent has not collected")
def cancel(rid: uuid.UUID, request: Request, p: Principal = Depends(require("vms:manage")), conn: Connection = Depends(request_connection)) -> RemediationActionView:
    svc.cancel_remediation(conn, rid, actor=p.email)
    audit.record("NOVRVMS_REMEDIATION_CANCELLED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="remediation",
                 resource_id=str(rid), request_id=request.state.request_id, ip=client_ip(request))
    return _aview(conn.execute(text(f"SELECT {_A} {_AJ} WHERE r.id = :i"), {"i": rid}).first())


@router.post("/remediation/{rid}/retry", response_model=RemediationActionView, status_code=201, summary="Propose a retry of a failed remediation (needs approval again)")
def retry(rid: uuid.UUID, request: Request, p: Principal = Depends(require("vms:manage")), conn: Connection = Depends(request_connection)) -> RemediationActionView:
    new = svc.retry_remediation(conn, rid, actor=p.email, actor_id=p.user_id)
    audit.record("NOVRVMS_REMEDIATION_RETRY", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="remediation",
                 resource_id=str(new), request_id=request.state.request_id, ip=client_ip(request), details={"previous": str(rid)})
    return _aview(conn.execute(text(f"SELECT {_A} {_AJ} WHERE r.id = :i"), {"i": new}).first())


@router.get("/remediation", response_model=RemediationActionList, summary="Remediation actions of the organization (newest first)")
def list_remediation(state: str | None = Query(None, pattern=r"^[a-z_]{2,30}$"), asset_id: uuid.UUID | None = None, limit: int = Query(200, ge=1, le=500),
                     p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> RemediationActionList:
    rows = conn.execute(text(f"""SELECT {_A} {_AJ} WHERE (CAST(:s AS text) IS NULL OR r.state = :s) AND (CAST(:a AS uuid) IS NULL OR r.asset_id = :a)
                                 ORDER BY r.created_at DESC LIMIT :l"""), {"s": state, "a": asset_id, "l": limit}).all()
    return RemediationActionList(items=[_aview(r) for r in rows])


def _asview(r) -> AssessmentView:
    return AssessmentView(id=r.id, assessment_id=r.assessment_id, asset_id=r.asset_id, asset_name=getattr(r, "asset_name", "") or "", kind=r.kind, state=r.state,
                          outcome=r.outcome, started_at=r.started_at, duration_ms=r.duration_ms, warning_count=r.warning_count, error_count=r.error_count,
                          findings_summary=r.findings_summary or {}, agent_version=r.agent_version,
                          package_count=r.package_count, collected_at=r.collected_at, received_at=r.received_at, processed_at=r.processed_at,
                          new_findings=r.new_findings, updated_findings=r.updated_findings, resolved_findings=r.resolved_findings,
                          uncertain_matches=r.uncertain_matches, unsupported_packages=r.unsupported_packages, error=r.error)


_AS = """id, assessment_id, asset_id, kind, state, outcome, started_at, duration_ms, findings_summary, jsonb_array_length(warnings) AS warning_count,
         jsonb_array_length(errors) AS error_count, agent_version, package_count, collected_at, received_at, processed_at, new_findings, updated_findings,
         resolved_findings, uncertain_matches, unsupported_packages, error"""


@router.get("/assessments", response_model=AssessmentList, summary="Assessment history with outcome, filterable and paged")
def list_assessments(asset_id: uuid.UUID | None = None, outcome: str | None = Query(None, pattern=r"^(completed|completed_with_warnings|partial|failed|interrupted)$"),
                     kind: str | None = Query(None, pattern=r"^(full|incremental)$"), state: str | None = Query(None, pattern=r"^[a-z]{4,12}$"),
                     limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), p: Principal = Depends(require("vms:read")),
                     conn: Connection = Depends(request_connection)) -> AssessmentList:
    rows, total, by = reports.list_assessments(conn, asset_id=asset_id, outcome=outcome, kind=kind, state=state, limit=limit, offset=offset)
    return AssessmentList(items=[_asview(r) for r in rows], total=total, by_outcome=by)


@router.get("/assessments/{pk}", response_model=AssessmentReport, summary="The persisted report of one assessment")
def assessment_report(pk: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> AssessmentReport:
    return AssessmentReport(**reports.build_report(conn, pk))


@router.get("/assessments/{pk}/packages", response_model=ReportPackageList, summary="The package inventory one assessment submitted, with changes")
def assessment_packages(pk: uuid.UUID, change: str | None = Query(None, pattern=r"^(added|changed|unchanged|removed)$"), q: str | None = Query(None, max_length=100),
                        limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), p: Principal = Depends(require("vms:read")),
                        conn: Connection = Depends(request_connection)) -> ReportPackageList:
    return ReportPackageList(**reports.packages_page(conn, pk, change=change, q=q, limit=limit, offset=offset))


@router.get("/assessments/{pk}/export", summary="Export one assessment report (JSON, or CSV of findings or inventory)",
            responses={200: {"content": {"application/json": {}, "text/csv": {}}}})
def assessment_export(pk: uuid.UUID, request: Request, format: str = Query("json", pattern=r"^(json|csv)$"),
                      section: str = Query("findings", pattern=r"^(findings|inventory)$"), p: Principal = Depends(require("vms:read")),
                      conn: Connection = Depends(request_connection)) -> Response:
    body, media, name = reports.export(conn, pk, fmt=format, section=section)
    audit.record("NOVRVMS_REPORT_EXPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="assessment", resource_id=str(pk),
                 request_id=request.state.request_id, ip=client_ip(request), details={"format": format, "section": section, "bytes": len(body)})
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
                                                     "X-Content-Type-Options": "nosniff"})


@router.post("/assessments/{aid}/retry", response_model=AssessmentAck, summary="Retry processing a failed assessment (payload retained)")
def retry_assessment(aid: uuid.UUID, p: Principal = Depends(require("vms:manage")), conn: Connection = Depends(request_connection)) -> AssessmentAck:
    return AssessmentAck(**svc.retry_failed(conn, aid))


@router.get("/assets/{asset_id}/status", response_model=NovrvmsAssetStatus, summary="NovrVMS component health, last assessment and finding counts of one asset")
def asset_status(asset_id: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> NovrvmsAssetStatus:
    if conn.execute(text("SELECT 1 FROM novrsoc.assets WHERE id = :a"), {"a": asset_id}).first() is None:
        raise not_found("Asset not found")
    c = conn.execute(text("""SELECT id, status, version, last_seen_at FROM novrsoc.asset_components WHERE asset_id = :a AND component = 'novrvms'
                             AND status NOT IN ('removed') ORDER BY created_at DESC LIMIT 1"""), {"a": asset_id}).first()
    # Safe: only module constants and fixed literals are interpolated into this SQL; every value is a bound parameter.
    last = conn.execute(text(f"SELECT {_AS} FROM novrsoc.novrvms_assessments WHERE asset_id = :a ORDER BY received_at DESC LIMIT 1"), {"a": asset_id}).first()  # nosec B608
    n = conn.execute(text("""SELECT count(*) FILTER (WHERE status NOT IN ('remediated', 'accepted_risk', 'false_positive')) AS open,
                                    count(*) FILTER (WHERE status NOT IN ('remediated', 'accepted_risk', 'false_positive') AND severity IN ('critical', 'high')) AS ch
                             FROM novrsoc.asset_vulnerabilities WHERE asset_id = :a"""), {"a": asset_id}).first()
    pk = conn.execute(text("SELECT count(*) FROM novrsoc.asset_packages WHERE asset_id = :a AND present"), {"a": asset_id}).scalar()
    pend = conn.execute(text("SELECT 1 FROM novrsoc.agent_commands WHERE asset_id = :a AND kind = 'assess' AND state IN ('pending', 'delivered')"), {"a": asset_id}).first()
    enabled = svc.remediation_capability(conn, c.id)[0] if c is not None else False
    return NovrvmsAssetStatus(installed=c is not None, component_status=c.status if c else "", version=c.version if c else "", last_seen_at=c.last_seen_at if c else None,
                              remediation_enabled=enabled, last_assessment=_asview(last) if last else None, package_count=pk or 0, open_findings=n.open or 0,
                              critical_high=n.ch or 0, pending_assessment=pend is not None)


@router.post("/assets/{asset_id}/assess", status_code=202, summary="Ask the asset's NovrVMS agent to assess now (collected at its next check-in)")
def assess(asset_id: uuid.UUID, body: AssessRequest, request: Request, p: Principal = Depends(require("vms:scan")),
           conn: Connection = Depends(request_connection)) -> dict:
    if svc.novrvms_component(conn, asset_id) is None:
        raise ApiError(409, "not_installed", "No active NovrVMS agent is registered on this asset.")
    cid = svc.request_assessment(conn, asset_id, reason=body.reason)
    audit.record("NOVRVMS_ASSESSMENT_REQUESTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="asset",
                 resource_id=str(asset_id), request_id=request.state.request_id, ip=client_ip(request), details={"command": str(cid)})
    return {"command_id": str(cid), "state": "pending"}


@router.post("/advisories", response_model=AdvisoryImportResult, summary="Import vulnerability intelligence for the organization (applied to held inventories)")
def import_advisories(body: AdvisoryImport, request: Request, p: Principal = Depends(require("intel:manage")),
                      conn: Connection = Depends(request_connection)) -> AdvisoryImportResult:
    out = svc.import_advisories(conn, body.source, [i.model_dump(mode="json") for i in body.items], actor_id=p.user_id)
    audit.record("NOVRVMS_ADVISORIES_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="advisories",
                 resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request), details={**out, "count": len(body.items)})
    return AdvisoryImportResult(**out)


@router.post("/advisories/osv", response_model=OsvImportResult, summary="Import OSV records (Debian, Ubuntu, Rocky Linux, AlmaLinux) as distribution advisories")
def import_osv(body: OsvImport, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> OsvImportResult:
    items, skipped = osv.parse(body.records)
    if not items:
        raise ApiError(422, "nothing_importable", "None of the records maps to a supported distribution advisory.")
    out = svc.import_advisories(conn, body.source, items[:5000], actor_id=p.user_id)
    audit.record("NOVRVMS_ADVISORIES_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="advisories",
                 resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request), details={**out, "count": len(items), "skipped": skipped})
    return OsvImportResult(**out, skipped=skipped)


@router.get("/cases/{case_id}/vulnerabilities", response_model=CaseVulnerabilityContext,
            summary="Unresolved package findings on the assets of a SOAR case (read-only context; neither side changes the other)")
def case_context(case_id: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> CaseVulnerabilityContext:
    if conn.execute(text("SELECT 1 FROM novrsoc.cases WHERE id = :c"), {"c": case_id}).first() is None:
        raise not_found("Case not found")
    ids = conn.execute(text("""SELECT DISTINCT a.asset_id FROM novrsoc.case_alerts ca JOIN novrsoc.alerts a ON a.id = ca.alert_id
                               WHERE ca.case_id = :c AND a.asset_id IS NOT NULL"""), {"c": case_id}).scalars().all()
    # Safe: only module constants and fixed literals are interpolated into this SQL; every value is a bound parameter.
    rows = conn.execute(text(f"""SELECT {_V} FROM novrsoc.asset_vulnerabilities v JOIN novrsoc.assets a ON a.id = v.asset_id
                                 WHERE v.asset_id = ANY(:ids) AND v.status NOT IN ('remediated', 'accepted_risk', 'false_positive')
                                 ORDER BY v.priority_score DESC LIMIT 100"""), {"ids": ids}).all() if ids else []  # nosec B608
    return CaseVulnerabilityContext(asset_ids=ids, items=[_vview(r) for r in rows])
