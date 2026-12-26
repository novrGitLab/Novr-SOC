"""VLM findings: the two-layer detail with per-source evidence and explained risk, and the risk intelligence overview (Validate, Prioritize)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.config import Settings, get_settings
from app.core.errors import not_found
from app.db.session import request_connection
from app.routers._responses import ERRORS
from app.vlm import humanize, risk as vrisk, scoring
from novrsoc_contracts.v1.vlm import (EvidenceView, HumanLayer, RiskAcceptanceView, RiskExplanation, RiskFactor, RiskIntelOverview,
                                      RiskRefreshResult, RiskTopRow, TechnicalLayer, TimelineEvent, VlmFindingDetail)

router = APIRouter(responses=ERRORS)
_OPEN = "status NOT IN ('verified', 'risk_accepted', 'false_positive')"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def acceptance_view(a) -> RiskAcceptanceView:
    return RiskAcceptanceView(id=a.id, finding_id=a.finding_id, state=a.state, justification=a.justification,
                              compensating_controls=a.compensating_controls, requested_label=a.requested_label, requested_at=a.requested_at,
                              expires_at=a.expires_at, decided_label=a.decided_label, decided_at=a.decided_at, decision_note=a.decision_note)


def _explanation(conn: Connection, f) -> RiskExplanation:
    e = scoring.explain_row(conn, f)
    return RiskExplanation(score=e["score"], priority=e["priority"], formula_version=e["formula_version"], base=e["base"],
                           factors=[RiskFactor(**x) for x in e["factors"]], cvss=e["cvss"], epss=e["epss"], kev=e["kev"],
                           exploitability=e["exploitability"], asset_criticality=e["asset_criticality"], exposure=e["exposure"],
                           missing=[m[:200] for m in e["missing"]], stored_score=e["stored_score"], stored_priority=e["stored_priority"],
                           applied=e["applied"])


@router.get("/findings/{finding_id}", response_model=VlmFindingDetail, summary="One finding: human and technical layers, per-source evidence, explained risk, timeline")
def finding_detail(finding_id: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> VlmFindingDetail:
    f = conn.execute(text("SELECT f.*, a.display_name AS asset_name FROM novrsoc.vms_findings f LEFT JOIN novrsoc.assets a ON a.id = f.asset_id WHERE f.id = :i"),
                     {"i": finding_id}).first()
    if f is None:
        raise not_found("Finding not found")
    siblings = conn.execute(text("SELECT * FROM novrsoc.vms_findings WHERE group_key = :g ORDER BY first_seen_at"), {"g": f.group_key}).all()
    sib_ids = [s.id for s in siblings]
    stored = conn.execute(text("SELECT * FROM novrsoc.vlm_finding_evidence WHERE finding_id = ANY(:i) ORDER BY observed_at DESC LIMIT 100"), {"i": sib_ids}).all()
    have = {e.finding_id for e in stored}
    evidence = [EvidenceView(id=e.id, source=e.source, engine=e.engine, authenticated=e.authenticated, summary=e.summary, detail=e.detail,
                             solution=e.solution, qod=e.qod, observed_at=e.observed_at) for e in stored]
    for s in siblings:   # a source that never stored evidence (the Wazuh snapshot) is shown from its own finding row, labelled as such
        if s.id not in have:
            evidence.append(EvidenceView(id=s.id, source=s.source, engine=s.source, authenticated=False, summary=s.title[:2000],
                                         detail=f"Detection state {s.detection_state}; first seen {s.first_seen_at:%Y-%m-%d}, last assessed "
                                                f"{(s.last_assessed_at or s.last_seen_at):%Y-%m-%d %H:%M} UTC. Recorded from the source's own finding.",
                                         solution="", qod=None, observed_at=s.last_assessed_at or s.last_seen_at))
    risk_x = _explanation(conn, f)
    sources = sorted({s.source for s in siblings if s.status not in ("verified", "risk_accepted", "false_positive")} or {f.source})
    task = conn.execute(text("SELECT * FROM novrsoc.vms_remediation_tasks WHERE finding_id = :i"), {"i": finding_id}).first()
    overdue = bool(task and task.status in ("open", "in_progress") and task.due_at < _now())
    solution = next((e.solution for e in evidence if e.solution), "")
    events = conn.execute(text("SELECT * FROM novrsoc.vlm_remediation_events WHERE finding_id = :i ORDER BY at DESC LIMIT 100"), {"i": finding_id}).all()
    timeline = [TimelineEvent(kind=e.kind, at=e.at, actor=e.actor_label, detail=e.detail) for e in events]
    timeline.append(TimelineEvent(kind="first_seen", at=f.first_seen_at, detail=f"First reported by {f.source}"))
    for v in conn.execute(text("SELECT status, requested_label, note, created_at FROM novrsoc.vms_verification_requests WHERE finding_id = :i ORDER BY created_at DESC LIMIT 20"),
                          {"i": finding_id}):
        timeline.append(TimelineEvent(kind=f"retest_{v.status}", at=v.created_at, actor=v.requested_label, detail=(v.note or "")[:1000]))
    timeline.sort(key=lambda t: t.at, reverse=True)
    acc = conn.execute(text("SELECT * FROM novrsoc.vlm_risk_acceptances WHERE finding_id = :i ORDER BY requested_at DESC LIMIT 1"), {"i": finding_id}).first()
    rd = {"exploitability": risk_x.exploitability, "epss": risk_x.epss, "exposure": risk_x.exposure, "asset_criticality": risk_x.asset_criticality}
    return VlmFindingDetail(
        id=f.id, title=f.title[:200], host=f.host, asset_id=f.asset_id, asset_name=(f.asset_name or "")[:200], severity=f.severity, status=f.status,
        priority=f.priority,
        human=HumanLayer(headline=f.title[:200], why_it_matters=humanize.why_it_matters(risk=rd, severity=f.severity, asset_name=f.asset_name or f.host, sources=sources),
                         what_to_do=humanize.what_to_do(solution=solution, source=f.source, title=f.title),
                         affected=(f.asset_name or f.host)[:200], urgency=humanize.urgency(f.priority, overdue)),
        technical=TechnicalLayer(check_ids=sorted({s.check_id for s in siblings if s.check_id})[:20], cves=list(f.cves), port=f.port, protocol=f.protocol,
                                 sources=sources, authenticated_confirmation=bool(f.authenticated_confirmation), detection_state=f.detection_state,
                                 first_seen_at=f.first_seen_at, last_seen_at=f.last_seen_at, occurrences=f.occurrences),
        risk=risk_x, evidence=evidence, timeline=timeline, acceptance=acceptance_view(acc) if acc else None, task_id=task.id if task else None,
        owner_label=task.owner_label if task else "", approval_state=task.approval_state if task else "not_required", due_at=task.due_at if task else None)


@router.get("/risk", response_model=RiskIntelOverview, summary="Risk intelligence: explained priorities, exploitation, exposure and intelligence coverage")
def risk_overview(p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection),
                  settings: Settings = Depends(get_settings)) -> RiskIntelOverview:
    by = {r[0]: r[1] for r in conn.execute(text(f"SELECT priority, count(*) FROM novrsoc.vms_findings WHERE {_OPEN} GROUP BY priority"))}  # nosec B608  # constant clause
    total = sum(by.values())
    kev_open = conn.execute(text(f"""SELECT count(*) FROM novrsoc.vms_findings f WHERE {_OPEN} AND EXISTS (
        SELECT 1 FROM novrsoc.ti_cve_records c WHERE c.cve_id = ANY(f.cves) AND c.kev)""")).scalar() or 0  # nosec B608  # constant clause
    epss_open = conn.execute(text(f"""SELECT count(*) FROM novrsoc.vms_findings f WHERE {_OPEN} AND EXISTS (
        SELECT 1 FROM novrsoc.ti_cve_records c WHERE c.cve_id = ANY(f.cves) AND c.epss >= 0.5)""")).scalar() or 0  # nosec B608  # constant clause
    inet = conn.execute(text(f"""SELECT count(*) FROM novrsoc.vms_findings f JOIN novrsoc.assets a ON a.id = f.asset_id
                                 WHERE f.{_OPEN} AND a.exposure = 'internet_facing'""")).scalar() or 0  # nosec B608  # constant clause
    cvef = conn.execute(text(f"SELECT count(*) FROM novrsoc.vms_findings WHERE {_OPEN} AND cardinality(cves) > 0")).scalar() or 0  # nosec B608  # constant clause
    cvei = conn.execute(text(f"""SELECT count(*) FROM novrsoc.vms_findings f WHERE {_OPEN} AND cardinality(f.cves) > 0 AND EXISTS (
        SELECT 1 FROM novrsoc.ti_cve_records c WHERE c.cve_id = ANY(f.cves))""")).scalar() or 0  # nosec B608  # constant clause
    unexplained = conn.execute(text(f"SELECT count(*) FROM novrsoc.vms_findings WHERE {_OPEN} AND coalesce(risk_factors->>'formula_version', '') <> :v"),  # nosec B608  # constant clause
                               {"v": vrisk.FORMULA}).scalar() or 0
    rows = conn.execute(text(f"""SELECT * FROM novrsoc.vms_findings f WHERE {_OPEN} ORDER BY risk_score DESC, last_seen_at DESC LIMIT 15""")).all()  # nosec B608  # constant clause
    top = []
    for f in rows:
        e = scoring.explain_row(conn, f)
        top.append(RiskTopRow(finding_id=f.id, title=f.title[:200], host=f.host, asset_id=f.asset_id, score=e["score"], stored_priority=f.priority,
                              explained_priority=e["priority"], exploitability=e["exploitability"], kev=e["kev"], epss=e["epss"],
                              factors=[f"{x['label']} ({x['points']:+d})"[:200] for x in e["factors"]]))
    caveats = []
    if not settings.vlm_risk_v2:
        caveats.append("Stored priorities still use formula 1.0; the explained score is shown beside them (NOVRSOC_VLM_RISK_V2 is off).")
    if cvef and cvei < cvef:
        caveats.append(f"{cvef - cvei} open finding(s) with CVEs have no CVE intelligence yet (KEV and EPSS unknown).")
    if unexplained:
        caveats.append(f"{unexplained} open finding(s) have not been explained yet; refresh runs in batches.")
    return RiskIntelOverview(generated_at=_now(), formula_version=vrisk.FORMULA, applied=settings.vlm_risk_v2, open_total=total,
                             by_stored_priority={k: by.get(k, 0) for k in ("P1", "P2", "P3", "P4")}, kev_open=kev_open, epss_high_open=epss_open,
                             internet_facing_open=inet, cve_findings_open=cvef, cve_findings_with_intel=cvei, unexplained=unexplained, top=top,
                             caveats=caveats)


@router.post("/risk/refresh", response_model=RiskRefreshResult, summary="Explain the next batch of open findings (vms:manage)")
def risk_refresh(request: Request, p: Principal = Depends(require("vms:manage")), conn: Connection = Depends(request_connection)) -> RiskRefreshResult:
    n = scoring.refresh_stale_batch(conn, 500)
    left = conn.execute(text(f"SELECT count(*) FROM novrsoc.vms_findings WHERE {_OPEN} AND coalesce(risk_factors->>'formula_version', '') <> :v"),  # nosec B608  # constant clause
                        {"v": vrisk.FORMULA}).scalar() or 0
    audit.record("VLM_RISK_REFRESHED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vms_finding", resource_id="batch",
                 request_id=request.state.request_id, ip=client_ip(request), details={"explained": n, "remaining": left})
    return RiskRefreshResult(explained=n, remaining=left)
