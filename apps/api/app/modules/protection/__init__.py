"""Email Security and Brand Protection (workstream D, pilot): organization-scoped, offline adapters only.

Email: register domains (verification stays `pending` until a DNS verification adapter exists), upload DMARC aggregate
reports (parsed safely; the report's policy domain must be one of the organization's domains), read results.
Brand: watch subjects (executive subjects need a consent reference, NDPA), monitoring runs that generate lookalike
candidates and ask the configured resolver which are registered (unconfigured = no lookups, an honest
`source_unconfigured` run), findings with triage. Nothing here sends mail, queries live DNS or contacts a registrar.

Consolidation: email domains reconcile into the shared asset inventory (kind `domain`); a brand finding or a failing
DMARC report can open a case (deduplicated per source record); a lookalike domain can be added to Threat Insights as an
indicator so the organization's alerts are matched against it. Reports cover both modules.
"""
from __future__ import annotations

import json
import secrets
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from app.assets import reconcile
from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.protection import email_investigations, engine, live, ops
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.protection import (BrandFindingClassify, WatchSubjectUpdate, CorrelationRunResult, EmailInvestigation, EmailInvestigationDetail, EmailInvestigationList,
                                             InvestigationLookup, InvestigationMessage, InvestigationProviderState, InvestigationStatusSet,
                                             InvestigationTimelineEntry, BrandFindingList, BrandFindingTriage, BrandFindingView, DmarcRecord, DmarcReportList,
                                             DmarcReportView, DmarcUpload, EmailDomain, EmailDomainCreate, EmailDomainList,
                                             MonitoringRun, MonitoringRunList, WatchSubject, WatchSubjectCreate, WatchSubjectList)

MODULE = ModuleInfo(name="protection", workstream="D", prefix="/api/v1/protection",
                    summary="Email Security (domains, DMARC) and Brand Protection (watch subjects, lookalikes, findings)")
router = APIRouter(prefix="/api/v1/protection", tags=["protection"], responses=ERRORS)


def _audit(p: Principal, request: Request, action: str, rtype: str, rid: str, details: dict | None = None) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type=rtype, resource_id=rid,
                 request_id=request.state.request_id, ip=client_ip(request), details=details or {})


# ---------------------------------------------------------------- Email Security
def _domain(r) -> EmailDomain:
    chk = getattr(r, "auth_check", None) or {}
    return EmailDomain(id=r.id, domain=str(r.domain), verification=r.verification,
                       verification_txt_name=f"_novrsoc-verify.{r.domain}", dmarc_policy=r.dmarc_policy,
                       spf_valid=(bool(chk["spf"]["present"]) and not chk["spf"]["errors"]) if chk else None,
                       dkim_selectors_found=[d["selector"] for d in chk.get("dkim", [])][:20] if chk else [],
                       last_checked_at=getattr(r, "auth_checked_at", None))


@router.get("/email/domains", response_model=EmailDomainList, summary="Email domains of the organization")
def list_domains(p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> EmailDomainList:
    return EmailDomainList(items=[_domain(r) for r in conn.execute(text("SELECT * FROM novrsoc.email_domains ORDER BY domain"))])


@router.post("/email/domains", response_model=EmailDomain, status_code=201, summary="Register an email domain (verification pending)")
def add_domain(body: EmailDomainCreate, request: Request, p: Principal = Depends(require("protection:manage")),
               conn: Connection = Depends(request_connection)) -> EmailDomain:
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.email_domains (org_id, domain, verification_token) VALUES (:o, :d, :t) RETURNING *"""),
                             {"o": p.org_id, "d": body.domain, "t": secrets.token_urlsafe(24)}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "This domain is already registered for the organization")
    _audit(p, request, "EMAIL_DOMAIN_ADDED", "email_domain", body.domain)
    reconcile.upsert(conn, reconcile.Observation(source="email", kind="domain", display_name=str(r.domain),
                                                 identifiers=[("domain", str(r.domain))], attributes={"classification": "domain"}), p.email)
    return _domain(r)


def _report(r) -> DmarcReportView:
    return DmarcReportView(id=r.id, domain_id=r.domain_id, domain=str(r.domain), reporter=r.reporter, report_id=r.report_id,
                           period_start=r.period_start, period_end=r.period_end, messages_total=r.messages_total,
                           messages_failing=r.messages_failing, published_policy=r.published_policy, source=r.source,
                           records=[DmarcRecord(**x) for x in r.records])


_REPORT_SQL = "SELECT r.*, d.domain FROM novrsoc.dmarc_reports r JOIN novrsoc.email_domains d ON d.id = r.domain_id AND d.org_id = r.org_id"


@router.post("/email/dmarc-reports", response_model=DmarcReportView, status_code=201, summary="Upload a DMARC aggregate report (XML)")
def upload_dmarc(body: DmarcUpload, request: Request, p: Principal = Depends(require("protection:manage")),
                 conn: Connection = Depends(request_connection)) -> DmarcReportView:
    try:
        rep = engine.parse_dmarc(body.xml)
    except engine.DmarcError as e:
        raise ApiError(422, "invalid_report", str(e))
    d = conn.execute(text("SELECT id FROM novrsoc.email_domains WHERE domain = :d"), {"d": rep["domain"]}).first()
    if d is None:
        raise ApiError(422, "unknown_domain", "The report's policy domain is not registered for this organization")
    try:
        with conn.begin_nested():
            rid = conn.execute(text("""INSERT INTO novrsoc.dmarc_reports (org_id, domain_id, reporter, report_id, period_start, period_end,
                                         published_policy, messages_total, messages_failing, records, source)
                                       VALUES (:o, :d, :rep, :rid, :ps, :pe, :pol, :t, :f, CAST(:recs AS jsonb), :src) RETURNING id"""),
                               {"o": p.org_id, "d": d.id, "rep": rep["reporter"], "rid": rep["report_id"], "ps": rep["period_start"],
                                "pe": rep["period_end"], "pol": rep["policy"], "t": rep["total"], "f": rep["failing"],
                                "recs": json.dumps(rep["records"]), "src": body.source}).scalar()
    except IntegrityError:
        raise ApiError(409, "conflict", "This report (reporter, report id) was already imported")
    if rep["policy"] in ("none", "quarantine", "reject"):
        conn.execute(text("UPDATE novrsoc.email_domains SET dmarc_policy = :p WHERE id = :d"), {"p": rep["policy"], "d": d.id})
    _audit(p, request, "DMARC_REPORT_IMPORTED", "dmarc_report", rep["report_id"], {"messages": rep["total"], "failing": rep["failing"]})
    return _report(conn.execute(text(_REPORT_SQL + " WHERE r.id = :i"), {"i": rid}).one())


@router.get("/email/dmarc-reports", response_model=DmarcReportList, summary="DMARC aggregate reports (newest first)")
def list_dmarc(p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> DmarcReportList:
    return DmarcReportList(items=[_report(r) for r in conn.execute(text(_REPORT_SQL + " ORDER BY r.period_end DESC LIMIT 100"))])


# ---------------------------------------------------------------- Brand Protection
def _subject(r) -> WatchSubject:
    return WatchSubject(id=r.id, type=r.type, value=r.value, active=r.active, created_at=r.created_at, status=r.status,
                        owner_label=r.owner_label, platform=r.platform, watchlist=r.watchlist, notes=r.notes)


@router.get("/brand/subjects", response_model=WatchSubjectList, summary="Brand Protection watch subjects")
def list_subjects(p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> WatchSubjectList:
    return WatchSubjectList(items=[_subject(r) for r in conn.execute(text("SELECT * FROM novrsoc.brand_watch_subjects ORDER BY type, value"))])


@router.post("/brand/subjects", response_model=WatchSubject, status_code=201, summary="Add a watch subject")
def add_subject(body: WatchSubjectCreate, request: Request, p: Principal = Depends(require("protection:manage")),
                conn: Connection = Depends(request_connection)) -> WatchSubject:
    if body.type.value == "executive" and not body.consent_reference:
        raise ApiError(422, "validation_error", "An executive watch subject needs a consent reference (NDPA)")
    if body.type.value == "domain" and engine.lookalikes(body.value.lower()) == []:
        raise ApiError(422, "validation_error", "Not a registrable domain")
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.brand_watch_subjects (org_id, type, value, consent_reference, owner_id, owner_label,
                                       platform, watchlist, notes)
                                     VALUES (:o, :t, :v, :c, :u, :l, :pl, :w, :n) RETURNING *"""),
                             {"o": p.org_id, "t": body.type.value, "v": body.value.lower() if body.type.value == "domain" else body.value,
                              "c": body.consent_reference, "u": p.user_id, "l": p.email, "pl": body.platform, "w": body.watchlist,
                              "n": body.notes}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "This watch subject already exists")
    _audit(p, request, "BRAND_SUBJECT_ADDED", "brand_subject", str(r.id), {"type": body.type.value})
    return _subject(r)


@router.patch("/brand/subjects/{subject_id}", response_model=WatchSubject, summary="Change a subject's lifecycle, watchlist, notes or owner")
def update_subject(subject_id: uuid.UUID, body: WatchSubjectUpdate, request: Request, p: Principal = Depends(require("protection:manage")),
                   conn: Connection = Depends(request_connection)) -> WatchSubject:
    r = conn.execute(text("""UPDATE novrsoc.brand_watch_subjects SET
                               status = COALESCE(:st, status), active = (COALESCE(:st, status) = 'active'),
                               retired_at = CASE WHEN :st = 'retired' THEN now() WHEN :st IS NOT NULL THEN NULL ELSE retired_at END,
                               watchlist = COALESCE(:w, watchlist), notes = COALESCE(:n, notes),
                               owner_id = CASE WHEN :own THEN :u ELSE owner_id END, owner_label = CASE WHEN :own THEN :l ELSE owner_label END
                             WHERE id = :i RETURNING *"""),
                     {"st": body.status, "w": body.watchlist, "n": body.notes, "own": body.take_ownership, "u": p.user_id, "l": p.email,
                      "i": subject_id}).first()
    if r is None:
        raise not_found("Watch subject not found")
    _audit(p, request, "BRAND_SUBJECT_UPDATED", "brand_subject", str(r.id), body.model_dump(exclude_none=True))
    return _subject(r)


@router.post("/brand/subjects/{subject_id}/runs", response_model=MonitoringRun, status_code=201,
             summary="Run lookalike monitoring for a domain subject (through the configured resolver)")
def run_monitoring(subject_id: uuid.UUID, request: Request, p: Principal = Depends(require("protection:manage")),
                   conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> MonitoringRun:
    s = conn.execute(text("SELECT * FROM novrsoc.brand_watch_subjects WHERE id = :i"), {"i": subject_id}).first()
    if s is None:
        raise not_found("Watch subject not found")
    if s.status != "active":
        raise ApiError(409, "subject_not_active", "Only an active subject is monitored")
    outcome, new, source, results = ops.monitor(conn, settings, p.org_id, s)
    run = ops.record_run(conn, p.org_id, s.id, source, outcome, new, results)
    _audit(p, request, "BRAND_MONITORING_RUN", "brand_subject", str(s.id), {"outcome": outcome, "new_findings": new, "source": source})
    return MonitoringRun(id=run.id, subject_id=run.subject_id, started_at=run.started_at, finished_at=run.finished_at, outcome=run.outcome,
                         new_findings=run.new_findings, source_results=run.source_results or [])


@router.get("/brand/runs", response_model=MonitoringRunList, summary="Monitoring runs (newest first)")
def list_runs(p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> MonitoringRunList:
    rows = conn.execute(text("SELECT * FROM novrsoc.brand_monitoring_runs ORDER BY started_at DESC LIMIT 50")).all()
    return MonitoringRunList(items=[MonitoringRun(id=r.id, subject_id=r.subject_id, started_at=r.started_at, finished_at=r.finished_at,
                                                  outcome=r.outcome, new_findings=r.new_findings,
                                                  source_results=r.source_results or []) for r in rows])


def _finding(r) -> BrandFindingView:
    return BrandFindingView(id=r.id, subject_id=r.subject_id, source=r.source, url=r.url, summary=r.summary, severity=r.severity,
                            status=r.status, observed_at=r.observed_at, value=r.value, evidence=r.evidence or {},
                            first_observed_at=r.first_observed_at, classification=r.classification,
                            classification_note=r.classification_note, classified_at=r.classified_at)


@router.get("/brand/findings", response_model=BrandFindingList, summary="Brand Protection findings")
def list_findings(p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> BrandFindingList:
    return BrandFindingList(items=[_finding(r) for r in conn.execute(text("SELECT * FROM novrsoc.brand_findings ORDER BY observed_at DESC LIMIT 200"))])


@router.post("/brand/findings/{finding_id}/classify", response_model=BrandFindingView,
             summary="Classify a lead: confirmed impersonation (with the evidence relied on) or not impersonation")
def classify(finding_id: uuid.UUID, body: BrandFindingClassify, request: Request, p: Principal = Depends(require("protection:manage")),
             conn: Connection = Depends(request_connection)) -> BrandFindingView:
    r = conn.execute(text("""UPDATE novrsoc.brand_findings SET classification = :c, classification_note = :n, classified_by = :u,
                               classified_at = now() WHERE id = :i RETURNING *"""),
                     {"c": body.classification, "n": body.note, "u": p.user_id, "i": finding_id}).first()
    if r is None:
        raise not_found("Finding not found")
    _audit(p, request, "BRAND_FINDING_CLASSIFIED", "brand_finding", str(finding_id), {"classification": body.classification})
    return _finding(r)


@router.post("/brand/findings/{finding_id}/triage", response_model=BrandFindingView, summary="Triage a finding")
def triage(finding_id: uuid.UUID, body: BrandFindingTriage, request: Request, p: Principal = Depends(require("protection:manage")),
           conn: Connection = Depends(request_connection)) -> BrandFindingView:
    r = conn.execute(text("UPDATE novrsoc.brand_findings SET status = :s WHERE id = :i RETURNING *"), {"s": body.status, "i": finding_id}).first()
    if r is None:
        raise not_found("Finding not found")
    _audit(p, request, "BRAND_FINDING_TRIAGED", "brand_finding", str(finding_id), {"status": body.status, "note": body.note[:200]})
    return _finding(r)



# ---------------------------------------------------------------- consolidation: cases and Threat Insights from findings
from app.insights import engine as _ti  # noqa: E402
from app.modules.soc import create_case_for  # noqa: E402
from novrsoc_contracts.v1.insights import Indicator, IndicatorImportResult, IndicatorType, Tlp  # noqa: E402
from novrsoc_contracts.v1.soar import CasePromotionResult  # noqa: E402
from datetime import datetime as _dt, timezone as _tz  # noqa: E402

_CASE_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low"}


@router.post("/brand/findings/{finding_id}/case", response_model=CasePromotionResult, status_code=201,
             summary="Open a case from a brand finding (one case per finding)")
def brand_case(finding_id: uuid.UUID, request: Request, p: Principal = Depends(require("cases:write")),
               conn: Connection = Depends(request_connection)) -> CasePromotionResult:
    f = conn.execute(text("""SELECT f.*, s.value AS subject FROM novrsoc.brand_findings f JOIN novrsoc.brand_watch_subjects s ON s.id = f.subject_id
                             WHERE f.id = :i"""), {"i": finding_id}).first()
    if f is None:
        raise not_found("Finding not found")
    case_id, created = create_case_for(conn, p, title=f"Brand impersonation: {f.value}", severity=_CASE_SEV.get(f.severity, "medium"),
                                       source="brand_protection", source_id=str(f.id),
                                       summary=f"Brand Protection finding for watch subject '{f.subject}': {f.summary} (source {f.source}).")
    if created:
        _audit(p, request, "CASE_CREATED", "case", str(case_id), {"source": "brand_protection", "finding": str(f.id)})
    return CasePromotionResult(case_id=case_id, created=created, linked_alert_ids=[])


@router.post("/email/dmarc-reports/{report_id}/case", response_model=CasePromotionResult, status_code=201,
             summary="Open a case from a DMARC report with failing messages")
def dmarc_case(report_id: uuid.UUID, request: Request, p: Principal = Depends(require("cases:write")),
               conn: Connection = Depends(request_connection)) -> CasePromotionResult:
    r = conn.execute(text("""SELECT d.*, e.domain FROM novrsoc.dmarc_reports d JOIN novrsoc.email_domains e ON e.id = d.domain_id
                             WHERE d.id = :i"""), {"i": report_id}).first()
    if r is None:
        raise not_found("Report not found")
    if r.messages_failing == 0:
        raise ApiError(409, "conflict", "This report has no failing messages")
    share = r.messages_failing / max(1, r.messages_total)
    case_id, created = create_case_for(conn, p, title=f"DMARC failures for {r.domain}", severity="high" if share >= 0.2 else "medium",
                                       source="email_security", source_id=str(r.id),
                                       summary=f"{r.messages_failing} of {r.messages_total} messages failed DMARC for {r.domain} "
                                               f"({r.period_start:%Y-%m-%d} to {r.period_end:%Y-%m-%d}, reported by {r.reporter}).")
    if created:
        _audit(p, request, "CASE_CREATED", "case", str(case_id), {"source": "email_security", "report": str(r.id)})
    return CasePromotionResult(case_id=case_id, created=created, linked_alert_ids=[])


@router.post("/brand/findings/{finding_id}/indicator", response_model=IndicatorImportResult,
             summary="Add a lookalike domain to Threat Insights (matched against the organization's alerts)")
def brand_indicator(finding_id: uuid.UUID, request: Request, p: Principal = Depends(require("intel:manage")),
                    conn: Connection = Depends(request_connection)) -> IndicatorImportResult:
    f = conn.execute(text("SELECT * FROM novrsoc.brand_findings WHERE id = :i"), {"i": finding_id}).first()
    if f is None:
        raise not_found("Finding not found")
    if _ti.normalize("domain", f.value) is None:
        raise ApiError(422, "validation_error", "Only a domain finding can become an indicator")
    ind = Indicator(type=IndicatorType.DOMAIN, value=f.value, tlp=Tlp.AMBER, source="brand_protection", first_seen_at=f.observed_at or _dt.now(_tz.utc),
                    confidence=50)
    c = _ti.upsert_indicators(conn, p.org_id, [(ind, f"brand_finding:{f.id}", None)], source="brand_protection", tlp="amber",
                              user_id=p.user_id, label=p.email)
    _audit(p, request, "TI_INDICATORS_IMPORTED", "ti_indicators", "brand_protection", {"imported": c.imported, "finding": str(f.id)})
    return IndicatorImportResult(imported=c.imported, unchanged=c.unchanged)


# ---------------------------------------------------------------- Email Security (live checks, provider events) and Brand audit
from novrsoc_contracts.v1.mssp import (BrandAuditReport, BrandAuditSubject, EmailDomainCheck, EmailEventList,  # noqa: E402
                                       EmailEventTriage, EmailEventView)


@router.post("/email/domains/{domain_id}/check", response_model=EmailDomainCheck,
             summary="Check SPF, DKIM, DMARC and MX of a domain now (DNS over HTTPS)")
def check_domain(domain_id: uuid.UUID, request: Request, p: Principal = Depends(require("protection:manage")),
                 conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> EmailDomainCheck:
    r = conn.execute(text("SELECT * FROM novrsoc.email_domains WHERE id = :i"), {"i": domain_id}).first()
    if r is None:
        raise not_found("Domain not found")
    try:
        res = ops.check_email_domain(conn, settings, r)
    except live.LookupFailed as e:
        raise ApiError(503, "integration_unavailable", str(e)) from None
    _audit(p, request, "EMAIL_DOMAIN_CHECKED", "email_domain", str(r.domain), {"score": res["score"], "status": res["status"]})
    return EmailDomainCheck(**{k: res[k] for k in ("domain", "score", "status", "spf", "dmarc", "dkim", "dkim_note", "mx")},
                            checked_at=res["checked_at"])


@router.get("/email/domains/{domain_id}/check", response_model=EmailDomainCheck, summary="The last authentication check of a domain")
def last_check(domain_id: uuid.UUID, p: Principal = Depends(require("protection:read")),
               conn: Connection = Depends(request_connection)) -> EmailDomainCheck:
    r = conn.execute(text("SELECT auth_check FROM novrsoc.email_domains WHERE id = :i"), {"i": domain_id}).first()
    if r is None or not r.auth_check:
        raise not_found("This domain has not been checked yet")
    c = r.auth_check
    return EmailDomainCheck(**{k: c[k] for k in ("domain", "score", "status", "spf", "dmarc", "dkim", "dkim_note", "mx")},
                            checked_at=c["checked_at"])


def _event(r) -> EmailEventView:
    return EmailEventView(id=r.id, provider=r.provider, received_at=r.received_at, sender=r.sender, sender_domain=r.sender_domain,
                          recipient=r.recipient, subject=r.subject, source_ip=str(r.source_ip) if r.source_ip else None, urls=r.urls,
                          categories=list(r.categories), action=r.action, action_by=r.action_by, risk=r.risk, risk_signals=r.risk_signals,
                          status=r.status, case_id=r.case_id, alert_id=getattr(r, "alert_id", None))


@router.get("/email/events", response_model=EmailEventList, summary="Email threats reported by the connected providers (metadata only)")
def email_events(risk: str | None = None, status: str | None = None, p: Principal = Depends(require("protection:read")),
                 conn: Connection = Depends(request_connection)) -> EmailEventList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.email_events WHERE (CAST(:r AS text) IS NULL OR risk = :r)
                                AND (CAST(:s AS text) IS NULL OR status = :s) ORDER BY received_at DESC LIMIT 300"""),
                        {"r": risk, "s": status}).all()
    n = conn.execute(text("""SELECT count(*) FROM novrsoc.integration_connectors WHERE disconnected_at IS NULL
                             AND provider IN ('microsoft_graph', 'google_workspace')""")).scalar()
    return EmailEventList(items=[_event(r) for r in rows], connectors=n,
                          state="no_connector" if not n else "collecting" if rows else "no_events")


@router.post("/email/events/{event_id}/triage", response_model=EmailEventView, summary="Triage an email threat")
def triage_email(event_id: uuid.UUID, body: EmailEventTriage, request: Request, p: Principal = Depends(require("protection:manage")),
                 conn: Connection = Depends(request_connection)) -> EmailEventView:
    r = conn.execute(text("UPDATE novrsoc.email_events SET status = :s WHERE id = :i RETURNING *"), {"s": body.status, "i": event_id}).first()
    if r is None:
        raise not_found("Email event not found")
    _audit(p, request, "EMAIL_EVENT_TRIAGED", "email_event", str(event_id), {"status": body.status, "note": body.note})
    return _event(r)


@router.post("/email/events/{event_id}/case", response_model=CasePromotionResult, status_code=201,
             summary="Open a case from an email threat (one case per event)")
def email_case(event_id: uuid.UUID, request: Request, p: Principal = Depends(require("cases:write")),
               conn: Connection = Depends(request_connection)) -> CasePromotionResult:
    e = conn.execute(text("SELECT * FROM novrsoc.email_events WHERE id = :i"), {"i": event_id}).first()
    if e is None:
        raise not_found("Email event not found")
    sev = {"critical": "critical", "high": "high", "medium": "medium"}.get(e.risk, "low")
    case_id, created = create_case_for(conn, p, title=f"Email threat: {(e.subject or e.sender or 'message')[:150]}", severity=sev,
                                       source="email_security", source_id=f"email_event:{e.id}",
                                       summary=f"{', '.join(e.categories)} from {e.sender or 'unknown sender'} to {e.recipient or 'a mailbox'} "
                                               f"({e.provider}, action {e.action}). URLs: "
                                               f"{', '.join(u.get('domain', '') for u in (e.urls or [])[:10]) or 'none'}.")
    conn.execute(text("UPDATE novrsoc.email_events SET case_id = :c, status = 'investigating' WHERE id = :i"), {"c": case_id, "i": e.id})
    if created:
        _audit(p, request, "CASE_CREATED", "case", str(case_id), {"source": "email_security", "email_event": str(e.id)})
    return CasePromotionResult(case_id=case_id, created=created, linked_alert_ids=[])


@router.get("/brand/audit", response_model=BrandAuditReport, summary="Brand audit: findings per watch subject, sources and monitoring history")
def brand_audit(p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection),
                settings: Settings = Depends(get_settings)) -> BrandAuditReport:
    subjects = []
    for s in conn.execute(text("SELECT * FROM novrsoc.brand_watch_subjects ORDER BY value")).all():
        f = conn.execute(text("SELECT severity, source, status, classification FROM novrsoc.brand_findings WHERE subject_id = :s"), {"s": s.id}).all()
        run = conn.execute(text("""SELECT started_at, outcome FROM novrsoc.brand_monitoring_runs WHERE subject_id = :s
                                   ORDER BY started_at DESC LIMIT 1"""), {"s": s.id}).first()
        by_sev: dict[str, int] = {}
        by_src: dict[str, int] = {}
        for x in f:
            by_sev[x.severity] = by_sev.get(x.severity, 0) + 1
            by_src[x.source] = by_src.get(x.source, 0) + 1
        subjects.append(BrandAuditSubject(subject_id=s.id, value=s.value, findings_total=len(f),
                                          open_findings=sum(1 for x in f if x.status in ("new", "triaged")), by_severity=by_sev,
                                          by_source=by_src, last_run_at=run.started_at if run else None,
                                          last_outcome=run.outcome if run else None,
                                          leads=sum(1 for x in f if x.classification == "lead" and x.status != "dismissed"),
                                          confirmed_impersonation=sum(1 for x in f if x.classification == "confirmed_impersonation"),
                                          status=s.status, owner_label=s.owner_label))
    limits = []
    if settings.brand_resolver == "unconfigured":
        limits.append("No monitoring source is configured (NOVRSOC_BRAND_RESOLVER): no lookalike registration was checked.")
    if not settings.doh_url:
        limits.append("DNS over HTTPS is not configured (NOVRSOC_DOH_URL): mail-exchanger checks of lookalikes are skipped.")
    limits.append("Social media, app store, code-host, executive-identity and takedown sources are not connected in this release: "
                  "a run for those subject types records `source_unconfigured`, never an all-clear.")
    limits.append("A finding is a LEAD (a similar registered name) until an analyst classifies it as confirmed impersonation with evidence.")
    return BrandAuditReport(generated_at=_dt.now(_tz.utc), resolver=settings.brand_resolver, subjects=subjects, limitations=limits)


# ---------------------------------------------------------------- Email Security: cross-message investigations
def _investigation(conn: Connection, r) -> EmailInvestigation:
    n = conn.execute(text("""SELECT count(*) AS m, count(DISTINCT lower(recipient)) AS r FROM novrsoc.email_events
                             WHERE investigation_id = :i"""), {"i": r.id}).one()
    return EmailInvestigation(id=r.id, kind=r.kind, correlation_key=r.correlation_key, title=r.title, status=r.status, case_id=r.case_id,
                              message_count=n.m, recipient_count=n.r, first_seen_at=r.first_seen_at, last_seen_at=r.last_seen_at)


@router.get("/email/investigations", response_model=EmailInvestigationList, summary="Related phishing messages grouped into investigations")
def email_investigations_list(status: str | None = None, p: Principal = Depends(require("protection:read")),
                              conn: Connection = Depends(request_connection)) -> EmailInvestigationList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.email_investigations WHERE (CAST(:s AS text) IS NULL OR status = :s)
                                ORDER BY last_seen_at DESC LIMIT 200"""), {"s": status}).all()
    return EmailInvestigationList(items=[_investigation(conn, r) for r in rows])


@router.get("/email/investigations/{investigation_id}", response_model=EmailInvestigationDetail,
            summary="One investigation: per-recipient messages, timeline, lookup outcomes and provider state")
def email_investigation(investigation_id: uuid.UUID, p: Principal = Depends(require("protection:read")),
                        conn: Connection = Depends(request_connection)) -> EmailInvestigationDetail:
    r = conn.execute(text("SELECT * FROM novrsoc.email_investigations WHERE id = :i"), {"i": investigation_id}).first()
    if r is None:
        raise not_found("Investigation not found")
    base = _investigation(conn, r)
    msgs = conn.execute(text("SELECT * FROM novrsoc.email_events WHERE investigation_id = :i ORDER BY received_at"), {"i": r.id}).all()
    tl = conn.execute(text("""SELECT * FROM novrsoc.email_investigation_timeline WHERE investigation_id = :i
                              ORDER BY occurred_at, id"""), {"i": r.id}).all()
    lk = conn.execute(text("""SELECT l.* FROM novrsoc.email_lookups l JOIN novrsoc.email_events e ON e.id = l.event_id AND e.org_id = l.org_id
                              WHERE e.investigation_id = :i ORDER BY l.checked_at"""), {"i": r.id}).all()
    prov = conn.execute(text("""SELECT provider, status, last_success_at, last_error FROM novrsoc.integration_connectors
                                WHERE disconnected_at IS NULL AND provider IN ('microsoft_graph', 'google_workspace')""")).all()
    return EmailInvestigationDetail(
        **base.model_dump(),
        messages=[InvestigationMessage(event_id=m.id, recipient=m.recipient, sender=m.sender, subject=m.subject, received_at=m.received_at,
                                       risk=m.risk, action=m.action, alert_id=m.alert_id, case_id=m.case_id) for m in msgs],
        timeline=[InvestigationTimelineEntry(kind=t.kind, occurred_at=t.occurred_at, actor=t.actor_label, detail=t.detail or {}) for t in tl],
        lookups=[InvestigationLookup(event_id=x.event_id, kind=x.kind, subject=x.subject, outcome=x.outcome, detail=x.detail) for x in lk],
        providers=[InvestigationProviderState(provider=x.provider, status=x.status, last_success_at=x.last_success_at, last_error=x.last_error)
                   for x in prov])


@router.post("/email/investigations/{investigation_id}/case", response_model=CasePromotionResult, status_code=201,
             summary="Open (or reuse) the ONE case of an investigation; every member message links to it")
def email_investigation_case(investigation_id: uuid.UUID, request: Request, p: Principal = Depends(require("cases:write")),
                             conn: Connection = Depends(request_connection)) -> CasePromotionResult:
    def creator(c, title, severity, source_id, summary):
        return create_case_for(c, p, title=title, severity=severity, source="email_investigation", source_id=source_id, summary=summary)
    try:
        case_id, created = email_investigations.case_for_investigation(conn, p.org_id, investigation_id, creator=creator, actor_label=p.email)
    except LookupError:
        raise not_found("Investigation not found")
    if created:
        _audit(p, request, "CASE_CREATED", "case", str(case_id), {"source": "email_investigation", "investigation": str(investigation_id)})
    return CasePromotionResult(case_id=case_id, created=created, linked_alert_ids=[])


@router.post("/email/investigations/{investigation_id}/status", response_model=EmailInvestigation, summary="Set the investigation verdict")
def email_investigation_status(investigation_id: uuid.UUID, body: InvestigationStatusSet, request: Request,
                               p: Principal = Depends(require("protection:manage")),
                               conn: Connection = Depends(request_connection)) -> EmailInvestigation:
    r = conn.execute(text("UPDATE novrsoc.email_investigations SET status = :s WHERE id = :i RETURNING *"),
                     {"s": body.status, "i": investigation_id}).first()
    if r is None:
        raise not_found("Investigation not found")
    email_investigations._timeline(conn, p.org_id, r.id, None, "status_changed", {"status": body.status, "note": body.note[:300]}, p.email)
    _audit(p, request, "EMAIL_INVESTIGATION_STATUS", "email_investigation", str(r.id), {"status": body.status})
    return _investigation(conn, r)


@router.post("/email/correlate", response_model=CorrelationRunResult, summary="Correlate stored, not yet correlated messages now")
def email_correlate(request: Request, p: Principal = Depends(require("protection:manage")),
                    conn: Connection = Depends(request_connection)) -> CorrelationRunResult:
    out = email_investigations.correlate(conn, p.org_id)
    _audit(p, request, "EMAIL_CORRELATION_RUN", "email_investigation", "-", out)
    return CorrelationRunResult(**out)
