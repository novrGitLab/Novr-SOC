"""Threat Insights (Phase 5, workstream F): organization-scoped indicators, deterministic matching against the
organization's own alerts, correlation groups and STIX 2.1 export. No model is involved; no data crosses
organizations (RLS on every table, the engine never takes an organization argument for reads).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, ServicePrincipal, client_ip, current_service, require
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.insights import cti, engine, enrichment, stix_store
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.insights import (EnrichRequest, EnrichmentConsentSet, EnrichmentProviderList, EnrichmentProviderState, EnrichmentResponse,
                                           EnrichmentResult, IndicatorSubmit, IndicatorVerificationSet, CorrelationGroup, CorrelationList, FeedRun, FeedRunList, FeedSourceStatus, FeedStatus,
                                           IndicatorContext, IndicatorImport,
                                           IndicatorImportResult, IndicatorList, RelatedObject, StixIngest, StixIngestResult,
                                           IndicatorProvenance, IndicatorRecord, InsightFeedback, InsightMatchList,
                                           InsightMatchView, MatchConfidence, MatchRunResult, Observable, RetentionDryRun, RetentionStatus)

MODULE = ModuleInfo(name="insights", workstream="F", prefix="/api/v1/insights",
                    summary="Threat Insights: organization-scoped indicators, deterministic matching, correlation, STIX 2.1")
router = APIRouter(prefix="/api/v1/insights", tags=["insights"], responses=ERRORS)

_IND_COLS = "id, type, value, tlp, confidence, valid_from, valid_until, stix_id, source, source_ref, imported_label, imported_at, verification, origin"


def _record(r) -> IndicatorRecord:
    return IndicatorRecord(id=r.id, type=r.type, value=r.value, tlp=r.tlp, confidence=r.confidence, valid_from=r.valid_from,
                           valid_until=r.valid_until, stix_id=r.stix_id,
                           provenance=IndicatorProvenance(source=r.source, source_ref=r.source_ref, imported_by=r.imported_label,
                                                          imported_at=r.imported_at),
                           verification=r.verification, origin=r.origin)


@router.post("/indicators", response_model=IndicatorImportResult, summary="Import indicators (plain or a STIX 2.1 bundle)")
def import_indicators(body: IndicatorImport, request: Request, p: Principal = Depends(require("intel:manage")),
                      conn: Connection = Depends(request_connection)) -> IndicatorImportResult:
    items, skipped = [], []
    for ind in body.indicators:
        if engine.normalize(ind.type.value, ind.value) is None:
            skipped.append(f"{ind.type.value}: value is not valid")
            continue
        items.append((ind.model_copy(update={"source": body.source}), "", None))
    if body.stix_bundle is not None:
        parsed, why = engine.parse_stix_bundle(body.stix_bundle)
        items.extend(parsed)
        skipped.extend(why)
    if not items and not skipped:
        raise ApiError(422, "validation_error", "Nothing to import")
    c = engine.upsert_indicators(conn, p.org_id, items, source=body.source, tlp=body.tlp.value, user_id=p.user_id, label=p.email)
    audit.record("TI_INDICATORS_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="ti_indicators", resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request),
                 details={"imported": c.imported, "unchanged": c.unchanged, "skipped": len(skipped)})
    return IndicatorImportResult(imported=c.imported, unchanged=c.unchanged, skipped=skipped[:200])


def _audit_ti(p: Principal, request: Request, action: str, rtype: str, rid: str, details: dict) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type=rtype, resource_id=rid,
                 request_id=request.state.request_id, ip=client_ip(request), details=details)


@router.post("/indicators/submit", response_model=IndicatorImportResult, status_code=201,
             summary="Submit an observation as an UNVERIFIED indicator (confirmed later by a manager)")
def submit_indicator(body: IndicatorSubmit, request: Request, p: Principal = Depends(require("cases:write")),
                     conn: Connection = Depends(request_connection)) -> IndicatorImportResult:
    from novrsoc_contracts.v1.insights import Indicator
    value = engine.normalize(body.type.value, body.value)
    if value is None:
        raise ApiError(422, "validation_error", "The value is not valid for this indicator type")
    ind = Indicator(type=body.type, value=value, tlp=body.tlp, confidence=body.confidence, first_seen_at=datetime.now(timezone.utc), source="analyst-submission")
    c = engine.upsert_indicators(conn, p.org_id, [(ind, body.note[:300], datetime.now(timezone.utc) + timedelta(days=body.valid_days))],
                                 source="analyst-submission", tlp=body.tlp.value, user_id=p.user_id, label=p.email, verification="submitted", origin="manual")
    _audit_ti(p, request, "TI_INDICATOR_SUBMITTED", "ti_indicators", "analyst-submission", {"type": body.type.value, "imported": c.imported})
    return IndicatorImportResult(imported=c.imported, unchanged=c.unchanged, skipped=[])


@router.post("/sightings/from-alert/{alert_id}", response_model=IndicatorImportResult, status_code=201,
             summary="Record the observables of one of the organization's alerts as UNVERIFIED sightings (30 days)")
def sightings_from_alert(alert_id: uuid.UUID, request: Request, p: Principal = Depends(require("cases:write")),
                         conn: Connection = Depends(request_connection)) -> IndicatorImportResult:
    from novrsoc_contracts.v1.insights import Indicator, Tlp
    a = conn.execute(text("SELECT id, host(src_ip) AS src_ip, raw, agent_id FROM novrsoc.alerts WHERE id = :i"), {"i": alert_id}).first()
    if a is None:
        raise not_found("Alert not found")
    now = datetime.now(timezone.utc)
    obs = [o for o in engine.extract_observables(a.raw or {}, src_ip=a.src_ip) if o.type.value in ("ipv4", "ipv6", "domain", "url", "sha256")]
    items = [(Indicator(type=o.type, value=o.value, tlp=Tlp.AMBER, confidence=30, first_seen_at=now, source="wazuh-sighting"), f"alert:{alert_id}", now + timedelta(days=30))
             for o in obs[:50]]
    c = engine.upsert_indicators(conn, p.org_id, items, source="wazuh-sighting", tlp="amber", user_id=p.user_id, label=p.email,
                                 verification="submitted", origin="wazuh_sighting") if items else None
    _audit_ti(p, request, "TI_SIGHTINGS_RECORDED", "alert", str(alert_id), {"observables": len(items)})
    return IndicatorImportResult(imported=c.imported if c else 0, unchanged=c.unchanged if c else 0, skipped=[])


@router.post("/indicators/{indicator_id}/verification", response_model=IndicatorRecord, summary="Confirm or reject an unverified indicator")
def set_verification(indicator_id: uuid.UUID, body: IndicatorVerificationSet, request: Request, p: Principal = Depends(require("intel:manage")),
                     conn: Connection = Depends(request_connection)) -> IndicatorRecord:
    r = conn.execute(text("""UPDATE novrsoc.ti_indicators SET verification = :v, verified_by = :u, verified_at = now(), verification_note = :n
                             WHERE id = :i RETURNING """ + _IND_COLS),  # nosec B608  # module constant only; values bound
                     {"v": body.verification, "u": p.user_id, "n": body.note, "i": indicator_id}).first()
    if r is None:
        raise not_found("Indicator not found")
    _audit_ti(p, request, "TI_INDICATOR_VERIFIED", "ti_indicators", str(indicator_id), {"verification": body.verification})
    return _record(r)


@router.get("/enrichment/providers", response_model=EnrichmentProviderList, summary="External enrichment providers: credential, consent and what each one receives")
def enrichment_providers(p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection),
                         settings: Settings = Depends(get_settings)) -> EnrichmentProviderList:
    return EnrichmentProviderList(items=[EnrichmentProviderState(**x) for x in enrichment.provider_state(conn, settings, p.org_id)])


@router.put("/enrichment/providers/{provider}", response_model=EnrichmentProviderList,
            summary="Record the organization's consent for (or withdraw it from) one enrichment provider")
def set_enrichment_consent(provider: str, body: EnrichmentConsentSet, request: Request, p: Principal = Depends(require("intel:manage")),
                           conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> EnrichmentProviderList:
    if provider not in enrichment.PROVIDERS:
        raise not_found("Unknown or unimplemented provider")
    if body.enabled and len(body.consent_note.strip()) < 10:
        raise ApiError(422, "validation_error", "Recording consent needs a note of at least 10 characters (who approved, on what basis)")
    conn.execute(text("""INSERT INTO novrsoc.ti_enrichment_consent (org_id, provider, enabled, consent_note, decided_by)
                         VALUES (:o, :p, :e, :n, :u) ON CONFLICT (org_id, provider) DO UPDATE SET enabled = EXCLUDED.enabled,
                           consent_note = EXCLUDED.consent_note, decided_by = EXCLUDED.decided_by, decided_at = now()"""),
                 {"o": p.org_id, "p": provider, "e": body.enabled, "n": body.consent_note.strip(), "u": p.user_id})
    _audit_ti(p, request, "TI_ENRICHMENT_CONSENT_SET", "ti_enrichment_consent", provider, {"enabled": body.enabled})
    return EnrichmentProviderList(items=[EnrichmentProviderState(**x) for x in enrichment.provider_state(conn, settings, p.org_id)])


@router.post("/enrich", response_model=EnrichmentResponse, summary="Look one observable up with the consented, credentialed providers")
def enrich_observable(body: EnrichRequest, request: Request, p: Principal = Depends(require("intel:read")),
                      conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> EnrichmentResponse:
    try:
        results = enrichment.enrich(conn, settings, p.org_id, p.user_id, body.type, body.value, refresh=body.refresh)
    except (enrichment.NotExternal, ValueError) as e:
        raise ApiError(422, "not_external", str(e) or "This value must not leave the platform")
    _audit_ti(p, request, "TI_ENRICH", "ti_enrichment", body.type, {"type": body.type, "providers": [r["provider"] for r in results if r["outcome"] not in ("not_enabled", "not_configured")]})
    return EnrichmentResponse(type=body.type, value=body.value, results=[EnrichmentResult(**r) for r in results])


@router.get("/indicators", response_model=IndicatorList, summary="Indicators of the active organization")
def list_indicators(limit: int = Query(200, ge=1, le=1000), p: Principal = Depends(require("intel:read")),
                    conn: Connection = Depends(request_connection)) -> IndicatorList:
    rows = conn.execute(text(f"SELECT {_IND_COLS} FROM novrsoc.ti_indicators ORDER BY imported_at DESC LIMIT :n"), {"n": limit}).all()  # nosec B608  # interpolates the module constant(s) _IND_COLS only; values bound
    return IndicatorList(items=[_record(r) for r in rows])


@router.post("/match", response_model=MatchRunResult, summary="Match indicators against the organization's recent alerts")
def run_match(request: Request, hours: int = Query(24, ge=1, le=24 * 31), p: Principal = Depends(require("intel:manage")),
              conn: Connection = Depends(request_connection)) -> MatchRunResult:
    scanned, observables, new = engine.match_alerts(conn, since=datetime.now(timezone.utc) - timedelta(hours=hours))
    audit.record("TI_MATCH_RUN", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_matches",
                 request_id=request.state.request_id, ip=client_ip(request), details={"scanned": scanned, "new": new})
    return MatchRunResult(alerts_scanned=scanned, observables=observables, new_matches=new)


@router.get("/matches", response_model=InsightMatchList, summary="Indicator matches in the organization's alerts")
def list_matches(alert_id: uuid.UUID | None = None, limit: int = Query(200, ge=1, le=1000),
                 p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> InsightMatchList:
    rows = conn.execute(text(f"""SELECT m.id AS mid, m.alert_id, m.observable_type, m.observable_value, m.source_field, m.matched_at,
                                        m.confidence AS score, m.confidence_band, m.confidence_reasons, m.verdict,
                                        {', '.join('i.' + c for c in _IND_COLS.split(', '))}
                                 FROM novrsoc.ti_matches m JOIN novrsoc.ti_indicators i ON i.id = m.indicator_id AND i.org_id = m.org_id
                                 WHERE (CAST(:a AS uuid) IS NULL OR m.alert_id = CAST(:a AS uuid))
                                 ORDER BY m.matched_at DESC LIMIT :n"""), {"a": alert_id, "n": limit}).all()  # nosec B608  # constant column list, prefixed in code
    return InsightMatchList(items=[InsightMatchView(
        id=r.mid, indicator=_record(r), alert_id=r.alert_id, matched_at=r.matched_at, verdict=r.verdict,
        observable=Observable(type=r.observable_type, value=r.observable_value, source_field=r.source_field),
        confidence=MatchConfidence(score=r.score, band=r.confidence_band, reasons=list(r.confidence_reasons))) for r in rows])


@router.post("/matches/{match_id}/verdict", response_model=InsightMatchList, summary="Analyst verdict on a match")
def set_verdict(match_id: uuid.UUID, body: InsightFeedback, request: Request, p: Principal = Depends(require("intel:manage")),
                conn: Connection = Depends(request_connection)) -> InsightMatchList:
    if body.match_id != match_id:
        raise ApiError(422, "validation_error", "match_id in the body must match the path")
    r = conn.execute(text("""UPDATE novrsoc.ti_matches SET verdict = :v, verdict_by = :u, verdict_note = :n, verdict_at = now()
                             WHERE id = :id RETURNING alert_id"""), {"v": body.verdict, "u": p.user_id, "n": body.note, "id": match_id}).first()
    if r is None:
        raise not_found("Match not found")
    audit.record("TI_MATCH_VERDICT", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_match",
                 resource_id=str(match_id), request_id=request.state.request_id, ip=client_ip(request), details={"verdict": body.verdict})
    return list_matches(alert_id=r.alert_id, limit=200, p=p, conn=conn)


@router.get("/correlations", response_model=CorrelationList, summary="Correlation groups over the organization's alerts")
def correlations(hours: int = Query(24, ge=1, le=24 * 31), p: Principal = Depends(require("intel:read")),
                 conn: Connection = Depends(request_connection)) -> CorrelationList:
    groups = engine.correlate(conn, since=datetime.now(timezone.utc) - timedelta(hours=hours))
    return CorrelationList(window_hours=hours, items=[CorrelationGroup(**g) for g in groups])


@router.get("/stix", summary="STIX 2.1 bundle: the organization's indicators and sightings in its alerts")
def stix_export(kind: Literal["indicators", "all"] = "all", p: Principal = Depends(require("intel:read")),
                conn: Connection = Depends(request_connection)) -> dict:
    inds = conn.execute(text(f"SELECT {_IND_COLS} FROM novrsoc.ti_indicators ORDER BY imported_at LIMIT 5000")).all()  # nosec B608  # interpolates the module constant(s) _IND_COLS only; values bound
    objects = [engine.stix_indicator(r) for r in inds]
    if kind == "all":
        by_id = {r.id: r.stix_id for r in inds}
        for m in conn.execute(text("""SELECT id, indicator_id, matched_at, confidence FROM novrsoc.ti_matches
                                      WHERE verdict <> 'false_positive' ORDER BY matched_at LIMIT 5000""")).all():
            if m.indicator_id in by_id:
                ts = engine._ts(m.matched_at)
                objects.append({"type": "sighting", "spec_version": "2.1", "id": f"sighting--{m.id}", "created": ts,
                                "modified": ts, "sighting_of_ref": by_id[m.indicator_id], "count": 1,
                                "first_seen": ts, "last_seen": ts, "confidence": m.confidence})
    return engine.stix_bundle(objects)


# ---------------------------------------------------------------- STIX 2.1 store and TAXII feed ingest
@router.post("/stix/bundles", response_model=StixIngestResult, summary="Upload a STIX 2.1 bundle (validated, stored, related)")
def upload_bundle(body: StixIngest, request: Request, p: Principal = Depends(require("intel:manage")),
                  conn: Connection = Depends(request_connection)) -> StixIngestResult:
    _catalogue_gate(conn, p.org_id, body.source, provider="stix_upload", runner="manual", registered_by=p.email)
    out = stix_store.ingest_bundle(conn, p.org_id, body.bundle, source=body.source, collection=body.collection, user_id=p.user_id, label=p.email)
    cti.record_success(conn, body.source)
    audit.record("TI_STIX_INGESTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_feed",
                 resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request),
                 details={k: v for k, v in out.items() if k != "rejected"})
    return StixIngestResult(**out)


@router.post("/ingest/stix", response_model=StixIngestResult, summary="TAXII feeder (machine identity): deliver a STIX 2.1 bundle")
def feeder_ingest(body: StixIngest, request: Request, s: ServicePrincipal = Depends(current_service),
                  conn: Connection = Depends(request_connection)) -> StixIngestResult:
    if s.kind != "ti_feeder" or "intel:ingest" not in s.scopes:
        audit.record("TI_FEED_REFUSED", "denied", org_id=s.org_id, actor_type="service", actor_id=s.identity_id,
                     resource_type="service_identity", resource_id=str(s.identity_id), request_id=request.state.request_id, ip=client_ip(request))
        raise ApiError(403, "forbidden", "Only a ti_feeder identity with the intel:ingest scope may deliver feeds")
    conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(s.org_id)})
    row = conn.execute(text("SELECT enabled FROM novrsoc.ti_sources WHERE name = :n"), {"n": body.source}).first()
    if row is not None and not row.enabled:
        audit.record("TI_FEED_REFUSED", "denied", org_id=s.org_id, actor_type="service", actor_id=s.identity_id, resource_type="ti_source",
                     resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request), details={"reason": "source_disabled"})
        raise ApiError(409, "source_disabled", "This source is disabled in the organization's intelligence source catalogue")
    _catalogue_gate(conn, s.org_id, body.source, provider=cti.guess_provider(body.source, body.collection), runner="edge_feeder",
                    registered_by=f"feeder:{s.identity_id}")
    out = stix_store.ingest_bundle(conn, s.org_id, body.bundle, source=body.source, collection=body.collection, label=f"feeder:{s.identity_id}")
    cti.record_success(conn, body.source)
    audit.record("TI_STIX_INGESTED", "success", org_id=s.org_id, actor_type="service", actor_id=s.identity_id, resource_type="ti_feed",
                 resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request),
                 details={k: v for k, v in out.items() if k != "rejected"})
    return StixIngestResult(**out)


@router.get("/feed-runs", response_model=FeedRunList, summary="Recent STIX/TAXII ingest runs")
def feed_runs(p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> FeedRunList:
    rows = conn.execute(text("SELECT * FROM novrsoc.ti_feed_runs ORDER BY received_at DESC LIMIT 50")).all()
    return FeedRunList(items=[_run(r) for r in rows])


def _run(r) -> FeedRun:
    return FeedRun(id=r.id, source=r.source, collection=r.collection, objects_received=r.objects_received, objects_stored=r.objects_stored,
                   indicators_imported=r.indicators_imported, rejected=r.rejected, received_at=r.received_at,
                   outcome=getattr(r, "outcome", "succeeded") or "succeeded", error_code=getattr(r, "error_code", None))


def _catalogue_gate(conn: Connection, org_id, source: str, *, provider: str, runner: str, registered_by: str) -> None:
    """Register a delivering source on first use; refuse a source the catalogue holds as disabled."""
    if not cti.CATALOGUE_NAME.match(source):        # a legacy name the catalogue cannot hold: delivered, not catalogued
        return
    row = cti.ensure_source(conn, org_id, source, provider=provider, kind="stix", runner=runner, registered_by=registered_by)
    if not row.enabled:
        raise ApiError(409, "source_disabled", "This source is disabled in the organization's intelligence source catalogue")


@router.get("/feed-status", response_model=FeedStatus,
            summary="Per-source ingestion status for the organization: last delivery, 7-day totals, indicators and TLP (read-only)")
def feed_status(p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> FeedStatus:
    """Built only from records the organization already holds (RLS-scoped), so another organization's feeds never appear.
    A source with no delivery is `never`, not `failed`: the API cannot observe a feeder that fails before it delivers."""
    now = datetime.now(timezone.utc)
    runs = {r.source: r for r in conn.execute(text("""
        SELECT source,
               (array_agg(id ORDER BY received_at DESC))[1] AS last_id,
               (array_agg(collection ORDER BY received_at DESC))[1] AS last_collection,
               max(received_at) AS last_at,
               count(*) FILTER (WHERE received_at > now() - interval '7 days') AS runs7,
               COALESCE(sum(objects_received) FILTER (WHERE received_at > now() - interval '7 days'), 0)::bigint AS recv7,
               COALESCE(sum(objects_stored) FILTER (WHERE received_at > now() - interval '7 days'), 0)::bigint AS stored7,
               COALESCE(sum(indicators_imported) FILTER (WHERE received_at > now() - interval '7 days'), 0)::bigint AS ind7,
               COALESCE(sum(rejected) FILTER (WHERE received_at > now() - interval '7 days'), 0)::bigint AS rej7
          FROM novrsoc.ti_feed_runs GROUP BY source""")).all()}
    inds = {r.source: r for r in conn.execute(text("""
        SELECT source, count(*) AS total,
               count(*) FILTER (WHERE valid_until IS NULL OR valid_until > now()) AS active,
               max(imported_at) AS last_imported,
               count(*) FILTER (WHERE tlp = 'clear') AS clear_n, count(*) FILTER (WHERE tlp = 'green') AS green_n,
               count(*) FILTER (WHERE tlp = 'amber') AS amber_n, count(*) FILTER (WHERE tlp = 'amber_strict') AS amber_strict_n,
               count(*) FILTER (WHERE tlp = 'red') AS red_n
          FROM novrsoc.ti_indicators GROUP BY source""")).all()}
    out = []
    for name in sorted(set(runs) | set(inds)):
        r, i = runs.get(name), inds.get(name)
        state = "never" if r is None else ("receiving" if now - r.last_at <= timedelta(hours=24) else "stale")
        tlp = {k: int(getattr(i, f"{k}_n")) for k in ("clear", "green", "amber", "amber_strict", "red") if i and getattr(i, f"{k}_n")}
        out.append(FeedSourceStatus(
            source=name, state=state, last_run_id=r.last_id if r else None, last_delivery_at=r.last_at if r else None,
            last_collection=(r.last_collection if r else "") or "", runs_7d=int(r.runs7) if r else 0,
            objects_received_7d=int(r.recv7) if r else 0, objects_stored_7d=int(r.stored7) if r else 0,
            indicators_imported_7d=int(r.ind7) if r else 0, rejected_7d=int(r.rej7) if r else 0,
            indicators_total=int(i.total) if i else 0, indicators_active=int(i.active) if i else 0,
            last_indicator_imported_at=i.last_imported if i else None, tlp_counts=tlp))
    return FeedStatus(generated_at=now, sources=out)


@router.get("/retention", response_model=RetentionStatus,
            summary="Retention dry-run report: what a purge WOULD affect, the last run and its history (nothing is ever deleted)")
def retention_status(p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection),
                     settings: Settings = Depends(get_settings)) -> RetentionStatus:
    from app.insights import retention
    rows = [RetentionDryRun(id=r.id, ran_at=r.ran_at, status=r.status, indicators_days=r.indicators_days, ai_usage_days=r.ai_usage_days,
                            indicator_candidates=r.indicator_candidates, indicator_with_matches=r.indicator_with_matches,
                            ai_usage_candidates=r.ai_usage_candidates, duration_ms=r.duration_ms, error_code=r.error_code)
            for r in retention.history(conn, 10)]
    ok = next((r for r in rows if r.status == "succeeded"), None)
    if not retention.configured(settings):
        state = "disabled"
    elif not rows:
        state = "never_run"
    else:
        state = "ok" if rows[0].status == "succeeded" else "last_failed"
    return RetentionStatus(state=state, indicators_days=settings.retention_indicators_days, ai_usage_days=settings.retention_ai_usage_days,
                           interval_hours=settings.retention_dry_run_interval_hours, apply_requested=settings.retention_apply_enabled,
                           destructive_available=False, latest=rows[0] if rows else None,
                           last_success_at=ok.ran_at if ok else None, history=rows)


@router.get("/indicators/{indicator_id}/context", response_model=IndicatorContext, summary="STIX relationship context of an indicator")
def indicator_context(indicator_id: uuid.UUID, p: Principal = Depends(require("intel:read")),
                      conn: Connection = Depends(request_connection)) -> IndicatorContext:
    r = conn.execute(text(f"SELECT {_IND_COLS} FROM novrsoc.ti_indicators WHERE id = :i"), {"i": indicator_id}).first()  # nosec B608  # interpolates the module constant(s) _IND_COLS only; values bound
    if r is None:
        raise not_found("Indicator not found")
    ids = {r.stix_id, *stix_store.indicator_stix_ids(conn, r.type, r.value)}
    related = [x for sid in sorted(ids) for x in stix_store.related(conn, sid)]
    country, observations = _ip_context(conn, r)
    return IndicatorContext(indicator=_record(r), related=[RelatedObject(**x) for x in related], country=country, ip_observations=observations)


_IP_PROVIDERS = ("ipregistry", "afrinic", "ripestat")


def _ip_context(conn: Connection, r) -> tuple[dict | None, list[dict]]:
    """For an IP indicator only: the offline country estimate and the newest stored observation per provider.
    Read-only. Nothing is looked up here, so nothing leaves the platform when an analyst opens an indicator."""
    if r.type not in ("ipv4", "ipv6"):
        return None, []
    from app.insights.country import estimate
    rows = conn.execute(text("""SELECT DISTINCT ON (content->>'provider') content->>'provider' AS provider, content->'fields' AS fields, captured_at
                                FROM novrsoc.ti_snapshots
                                WHERE kind = 'ioc' AND subject = :id AND captured_by IS NULL AND content->>'format' = 'ip-context.v1'
                                  AND content->>'provider' = ANY(:providers)
                                ORDER BY content->>'provider', captured_at DESC"""),
                        {"id": str(r.id), "providers": list(_IP_PROVIDERS)}).mappings().all()
    return estimate(r.value), [{"provider": x["provider"], "captured_at": x["captured_at"],
                                "fields": {str(k)[:60]: str(v)[:300] for k, v in (x["fields"] or {}).items()}} for x in rows]


# ---------------------------------------------------------------- consolidation: threat actors
# Attribution is explicit: verified (cited sources), suspected, or unknown. NovrSOC never names an actor itself; an
# actor is "observed in this organization" only through a VERIFIED link to the organization's own records.
from novrsoc_contracts.v1.insights import (ActorLinkCreate, ActorLinkView, ActorSource, CveImport, CveImportResult,  # noqa: E402
                                           CveIntelList, CveIntelView, SnapshotCreate, SnapshotList, SnapshotView, ThreatActorCreate,
                                           ThreatActorList, ThreatActorView)
import hashlib as _hashlib  # noqa: E402
import json as _json  # noqa: E402
import re as _re  # noqa: E402

_LINK_EXISTS = {
    "indicator": "SELECT 1 FROM novrsoc.ti_indicators WHERE id = CAST(:r AS uuid)",
    "alert": "SELECT 1 FROM novrsoc.alerts WHERE id = CAST(:r AS uuid)",
    "case": "SELECT 1 FROM novrsoc.cases WHERE id = CAST(:r AS uuid)",
    "asset": "SELECT 1 FROM novrsoc.assets WHERE id = CAST(:r AS uuid)",
}
_UUID = _re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CVE = _re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _link_exists(conn: Connection, link_type: str, ref: str) -> bool:
    if link_type == "cve":
        return bool(_CVE.match(ref))
    if not _UUID.match(ref.lower()):
        return False
    return conn.execute(text(_LINK_EXISTS[link_type]), {"r": ref}).first() is not None


def _actor(conn: Connection, r) -> ThreatActorView:
    links = conn.execute(text("SELECT * FROM novrsoc.ti_actor_links WHERE actor_id = :a ORDER BY created_at"), {"a": r.id}).all()
    views = [ActorLinkView(id=l.id, link_type=l.link_type, ref_id=l.ref_id, association=l.association, rationale=l.rationale,
                           created_label=l.created_label, created_at=l.created_at, exists=_link_exists(conn, l.link_type, l.ref_id)) for l in links]
    observed = any(v.association == "verified" and v.exists and v.link_type in ("alert", "case", "asset") for v in views)
    return ThreatActorView(id=r.id, name=r.name, aliases=list(r.aliases), attribution=r.attribution, confidence=r.confidence,
                           description=r.description, motivations=list(r.motivations), target_sectors=list(r.target_sectors),
                           target_regions=list(r.target_regions), techniques=list(r.techniques), first_seen=r.first_seen, last_seen=r.last_seen,
                           sources=[ActorSource(**s) for s in (r.sources or [])], created_label=r.created_label, created_at=r.created_at,
                           updated_at=r.updated_at, links=views, observed_in_organization=observed, shared=bool(getattr(r, "shared", False)),
                           central=r.org_id != conn.execute(text("SELECT novrsoc.app_org()")).scalar())


@router.get("/actors", response_model=ThreatActorList, summary="Threat actor profiles of the organization (nothing pre-loaded)")
def list_actors(q: str | None = Query(None, max_length=120), attribution: Literal["verified", "suspected", "unknown"] | None = None,
                p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> ThreatActorList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.ti_threat_actors WHERE (CAST(:a AS text) IS NULL OR attribution = :a)
                                AND (CAST(:q AS text) IS NULL OR name ILIKE :ql OR :qx = ANY(aliases) OR :qx = ANY(target_sectors))
                                ORDER BY CASE attribution WHEN 'verified' THEN 0 WHEN 'suspected' THEN 1 ELSE 2 END, name"""),
                        {"a": attribution, "q": q, "ql": f"%{q}%" if q else None, "qx": q}).all()
    return ThreatActorList(items=[_actor(conn, r) for r in rows])


def _central_only(conn: Connection, p: Principal) -> None:
    """Threat actor profiles are maintained by NovrSOC operators (platform-home staff), never by a client organization's
    own members. Profiles of the platform organization marked `shared` are readable by every organization."""
    if conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": p.home.org_id}).scalar() != "platform":
        raise ApiError(403, "forbidden", "Threat actor profiles are maintained centrally by NovrSOC operators")


def _actor_params(body: ThreatActorCreate) -> dict:
    return {"sh": body.shared, "n": body.name, "al": body.aliases, "at": body.attribution, "c": body.confidence, "d": body.description, "m": body.motivations,
            "ts": body.target_sectors, "tr": body.target_regions, "te": body.techniques, "fs": body.first_seen, "ls": body.last_seen,
            "src": _json.dumps([s.model_dump(mode="json") for s in body.sources])}


@router.post("/actors", response_model=ThreatActorView, status_code=201, summary="Record a threat actor profile")
def create_actor(body: ThreatActorCreate, request: Request, p: Principal = Depends(require("intel:manage")),
                 conn: Connection = Depends(request_connection)) -> ThreatActorView:
    _central_only(conn, p)
    if conn.execute(text("SELECT 1 FROM novrsoc.ti_threat_actors WHERE name = :n AND org_id = novrsoc.app_org()"), {"n": body.name}).first():
        raise ApiError(409, "conflict", "An actor with this name already exists")
    r = conn.execute(text("""INSERT INTO novrsoc.ti_threat_actors (org_id, name, aliases, attribution, confidence, description, motivations,
                                target_sectors, target_regions, techniques, first_seen, last_seen, sources, created_by, created_label, shared)
                             VALUES (:o, :n, :al, :at, :c, :d, :m, :ts, :tr, :te, :fs, :ls, CAST(:src AS jsonb), :u, :l, :sh) RETURNING *"""),
                     {**_actor_params(body), "o": p.org_id, "u": p.user_id, "l": p.email}).one()
    cti.revision(conn, p.org_id, "actor", r.id, "created", _actor_params(body), user_id=p.user_id, label=p.email)
    audit.record("TI_ACTOR_CREATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_actor",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"attribution": body.attribution, "sources": len(body.sources)})
    return _actor(conn, r)


@router.put("/actors/{actor_id}", response_model=ThreatActorView, summary="Update a threat actor profile")
def update_actor(actor_id: uuid.UUID, body: ThreatActorCreate, request: Request, p: Principal = Depends(require("intel:manage")),
                 conn: Connection = Depends(request_connection)) -> ThreatActorView:
    _central_only(conn, p)
    r = conn.execute(text("""UPDATE novrsoc.ti_threat_actors SET shared = :sh, name = :n, aliases = :al, attribution = :at, confidence = :c, description = :d,
                               motivations = :m, target_sectors = :ts, target_regions = :tr, techniques = :te, first_seen = :fs, last_seen = :ls,
                               sources = CAST(:src AS jsonb), updated_at = now() WHERE id = :id AND org_id = novrsoc.app_org() RETURNING *"""),
                     {**_actor_params(body), "id": actor_id}).first()
    if r is None:
        raise not_found("Actor not found")
    cti.revision(conn, p.org_id, "actor", actor_id, "updated", _actor_params(body), user_id=p.user_id, label=p.email)
    audit.record("TI_ACTOR_UPDATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_actor",
                 resource_id=str(actor_id), request_id=request.state.request_id, ip=client_ip(request), details={"attribution": body.attribution})
    return _actor(conn, r)


@router.post("/actors/{actor_id}/links", response_model=ThreatActorView, status_code=201,
             summary="Associate an actor with an indicator, CVE, case, alert or asset (verified or suspected, with a rationale)")
def link_actor(actor_id: uuid.UUID, body: ActorLinkCreate, request: Request, p: Principal = Depends(require("intel:manage")),
               conn: Connection = Depends(request_connection)) -> ThreatActorView:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_threat_actors WHERE id = :i"), {"i": actor_id}).first()
    if r is None:
        raise not_found("Actor not found")
    if r.org_id != p.org_id:
        raise ApiError(403, "forbidden", "This profile is maintained centrally by NovrSOC operators (read-only here)")
    _central_only(conn, p)
    if body.association == "verified" and r.attribution != "verified":
        raise ApiError(422, "validation_error", "A verified association needs a verified actor profile (with cited sources)")
    ref = body.ref_id.strip().upper() if body.link_type == "cve" else body.ref_id.strip().lower()
    if not _link_exists(conn, body.link_type, ref):
        raise not_found(f"The {body.link_type} does not exist in this organization")
    conn.execute(text("""INSERT INTO novrsoc.ti_actor_links (org_id, actor_id, link_type, ref_id, association, rationale, created_by, created_label)
                         VALUES (:o, :a, :t, :r, :asn, :ra, :u, :l)
                         ON CONFLICT (actor_id, link_type, ref_id) DO UPDATE SET association = EXCLUDED.association, rationale = EXCLUDED.rationale"""),
                 {"o": p.org_id, "a": actor_id, "t": body.link_type, "r": ref, "asn": body.association, "ra": body.rationale, "u": p.user_id,
                  "l": p.email})
    cti.revision(conn, p.org_id, "actor", actor_id, "linked", {"link_type": body.link_type, "ref": ref, "association": body.association,
                 "rationale": body.rationale}, user_id=p.user_id, label=p.email)
    audit.record("TI_ACTOR_LINKED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_actor",
                 resource_id=str(actor_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"link_type": body.link_type, "ref": ref, "association": body.association})
    return _actor(conn, r)


@router.delete("/actors/{actor_id}/links/{link_id}", response_model=ThreatActorView, summary="Remove an actor association")
def unlink_actor(actor_id: uuid.UUID, link_id: uuid.UUID, request: Request, p: Principal = Depends(require("intel:manage")),
                 conn: Connection = Depends(request_connection)) -> ThreatActorView:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_threat_actors WHERE id = :i"), {"i": actor_id}).first()
    if r is None or conn.execute(text("DELETE FROM novrsoc.ti_actor_links WHERE id = :l AND actor_id = :a RETURNING id"),
                                 {"l": link_id, "a": actor_id}).first() is None:
        raise not_found("Association not found")
    cti.revision(conn, p.org_id, "actor", actor_id, "unlinked", {"link": str(link_id)}, user_id=p.user_id, label=p.email)
    audit.record("TI_ACTOR_UNLINKED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_actor",
                 resource_id=str(actor_id), request_id=request.state.request_id, ip=client_ip(request), details={"link": str(link_id)})
    return _actor(conn, r)


# ---------------------------------------------------------------- consolidation: CVE intelligence and snapshots
def _cve_merged() -> str:
    from app.insights.cve import merged
    return merged()


def _insert_cve(conn: Connection, org_id, rec, source: str, label: str) -> None:
    conn.execute(text("""INSERT INTO novrsoc.ti_cve_records (org_id, cve_id, cvss_v3, cvss_vector, epss, kev, kev_added, published_at,
                                                             description, source, imported_label)
                         VALUES (:o, :c, :s, :v, :e, :k, :ka, :p, :d, :src, :l)"""),
                 {"o": org_id, "c": rec["cve_id"], "s": rec.get("cvss_v3"), "v": rec.get("cvss_vector"), "e": rec.get("epss"),
                  "k": bool(rec.get("kev")), "ka": rec.get("kev_added"), "p": rec.get("published"), "d": (rec.get("description") or "")[:4000],
                  "src": source, "l": label})


@router.post("/cves/import", response_model=CveImportResult, summary="Import CVE intelligence (records, or a CISA KEV catalog file)")
def import_cves(body: CveImport, request: Request, p: Principal = Depends(require("intel:manage")),
                conn: Connection = Depends(request_connection)) -> CveImportResult:
    records = [r.model_dump(mode="json") for r in body.records]
    skipped = []
    if body.kev_catalog is not None:
        vulns = body.kev_catalog.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ApiError(422, "validation_error", "A KEV catalog has a `vulnerabilities` list")
        for v in vulns[:20000]:
            cve = str((v or {}).get("cveID", "")).strip().upper()
            if not _CVE.match(cve):
                skipped.append(f"not a CVE id: {cve[:40]}")
                continue
            added = str(v.get("dateAdded") or "")[:10] or None
            records.append({"cve_id": cve, "kev": True, "kev_added": added if added and _re.match(r"^\d{4}-\d{2}-\d{2}$", added) else None,
                            "description": " - ".join(x for x in (v.get("vulnerabilityName"), v.get("shortDescription")) if x)[:4000]})
    if not records:
        raise ApiError(422, "validation_error", "Nothing to import")
    for rec in records:
        _insert_cve(conn, p.org_id, rec, body.source, p.email)
    audit.record("TI_CVES_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_cves",
                 resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request),
                 details={"imported": len(records), "skipped": len(skipped)})
    return CveImportResult(imported=len(records), skipped=skipped[:200])


@router.post("/cves/import-stix", response_model=CveImportResult, summary="Derive CVE records from STIX 2.1 vulnerability objects already stored")
def import_cves_from_stix(request: Request, p: Principal = Depends(require("intel:manage")),
                          conn: Connection = Depends(request_connection)) -> CveImportResult:
    n, skipped = 0, []
    for r in conn.execute(text("""SELECT DISTINCT ON (stix_id) stix_id, object, source FROM novrsoc.ti_stix_objects
                                  WHERE type = 'vulnerability' ORDER BY stix_id, modified DESC""")):
        obj = r.object or {}
        cve = next((x.get("external_id", "").upper() for x in obj.get("external_references", []) if x.get("source_name") == "cve"), "") \
            or str(obj.get("name", "")).upper()
        if not _CVE.match(cve):
            skipped.append(f"{r.stix_id}: no CVE reference")
            continue
        _insert_cve(conn, p.org_id, {"cve_id": cve, "description": obj.get("description", "")}, f"stix:{r.source}"[:80], p.email)
        n += 1
    audit.record("TI_CVES_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_cves",
                 resource_id="stix", request_id=request.state.request_id, ip=client_ip(request), details={"imported": n})
    return CveImportResult(imported=n, skipped=skipped[:200])


_CVE_LIST_TAIL = """
        SELECT l.*,
               (SELECT count(*) FROM novrsoc.vms_findings f WHERE l.cve_id = ANY(f.cves) AND f.status NOT IN ('verified', 'risk_accepted')) AS findings,
               (SELECT count(DISTINCT f.asset_id) FROM novrsoc.vms_findings f WHERE l.cve_id = ANY(f.cves)
                  AND f.status NOT IN ('verified', 'risk_accepted') AND f.asset_id IS NOT NULL) AS assets,
               (SELECT array_agg(a.name || ' (' || k.association || ')') FROM novrsoc.ti_actor_links k
                  JOIN novrsoc.ti_threat_actors a ON a.id = k.actor_id WHERE k.link_type = 'cve' AND k.ref_id = l.cve_id) AS actors
        FROM latest l WHERE (NOT :kev OR l.kev) AND (CAST(:q AS text) IS NULL OR l.cve_id ILIKE :ql)
        ORDER BY (SELECT count(*) FROM novrsoc.vms_findings f WHERE l.cve_id = ANY(f.cves)) DESC, l.kev DESC, l.cvss_v3 DESC NULLS LAST
        LIMIT 500"""


@router.get("/cves", response_model=CveIntelList, summary="CVE intelligence, correlated with the organization's open findings")
def list_cves(kev_only: bool = False, q: str | None = Query(None, max_length=40), p: Principal = Depends(require("intel:read")),
              conn: Connection = Depends(request_connection)) -> CveIntelList:
    rows = conn.execute(text("WITH latest AS (" + _cve_merged() + ")" + _CVE_LIST_TAIL),
                        {"kev": kev_only, "q": q, "ql": f"%{q}%" if q else None}).all()
    missing = [r[0] for r in conn.execute(text("""SELECT DISTINCT c FROM novrsoc.vms_findings f, unnest(f.cves) c
                                                  WHERE f.status NOT IN ('verified', 'risk_accepted')
                                                  AND NOT EXISTS (SELECT 1 FROM novrsoc.ti_cve_records r WHERE r.cve_id = c) ORDER BY c LIMIT 200"""))]
    return CveIntelList(finding_cves_without_intel=missing, items=[CveIntelView(
        cve_id=r.cve_id, cvss_v3=float(r.cvss_v3) if r.cvss_v3 is not None else None, cvss_vector=r.cvss_vector,
        epss=float(r.epss) if r.epss is not None else None, kev=r.kev, kev_added=r.kev_added, published=r.published_at,
        epss_percentile=float(r.epss_percentile) if r.epss_percentile is not None else None, epss_date=r.epss_date, kev_due_date=r.kev_due_date, kev_required_action=r.kev_required_action, description=r.description, source=r.source, captured_at=r.captured_at, snapshots=r.snaps, open_findings=r.findings,
        affected_assets=r.assets, actors=list(r.actors or [])) for r in rows])


def _snapshot_view(r) -> SnapshotView:
    return SnapshotView(id=r.id, kind=r.kind, subject=r.subject, content=r.content, sha256=r.sha256, reason=r.reason,
                        captured_label=r.captured_label, captured_at=r.captured_at)


@router.post("/snapshots", response_model=SnapshotView, status_code=201,
             summary="Freeze the current CVSS (per CVE) or IOC (per indicator) state as evidence, with a checksum")
def create_snapshot(body: SnapshotCreate, request: Request, p: Principal = Depends(require("intel:manage")),
                    conn: Connection = Depends(request_connection)) -> SnapshotView:
    now = datetime.now(timezone.utc).isoformat()
    if body.kind == "cvss":
        cve = body.subject.strip().upper()
        recs = conn.execute(text("SELECT * FROM novrsoc.ti_cve_records WHERE cve_id = :c ORDER BY captured_at"), {"c": cve}).all()
        if not recs:
            raise not_found("No intelligence is recorded for this CVE")
        findings = conn.execute(text("""SELECT id, host, status, severity FROM novrsoc.vms_findings WHERE :c = ANY(cves) ORDER BY id"""), {"c": cve}).all()
        content = {"captured_at": now, "cve": cve, "records": [{"cvss_v3": float(r.cvss_v3) if r.cvss_v3 is not None else None,
                   "cvss_vector": r.cvss_vector, "epss": float(r.epss) if r.epss is not None else None, "kev": r.kev, "source": r.source,
                   "captured_at": r.captured_at.isoformat()} for r in recs],
                   "findings": [{"id": str(f.id), "host": f.host, "status": f.status, "severity": f.severity} for f in findings]}
        subject = cve
    else:
        if not _UUID.match(body.subject.strip().lower()):
            raise ApiError(422, "validation_error", "An IOC snapshot names an indicator id")
        ind = conn.execute(text(f"SELECT {_IND_COLS} FROM novrsoc.ti_indicators WHERE id = CAST(:i AS uuid)"), {"i": body.subject.strip()}).first()  # nosec B608  # interpolates the module constant(s) _IND_COLS only; values bound
        if ind is None:
            raise not_found("Indicator not found")
        matches = conn.execute(text("""SELECT verdict, count(*) AS n, max(matched_at) AS last FROM novrsoc.ti_matches WHERE indicator_id = :i
                                       GROUP BY verdict"""), {"i": ind.id}).all()
        content = {"captured_at": now, "indicator": _record(ind).model_dump(mode="json"),
                   "matches": {m.verdict: {"count": m.n, "last": m.last.isoformat()} for m in matches}}
        subject = str(ind.id)
    canonical = _json.dumps(content, sort_keys=True, default=str)
    r = conn.execute(text("""INSERT INTO novrsoc.ti_snapshots (org_id, kind, subject, content, sha256, reason, captured_by, captured_label)
                             VALUES (:o, :k, :s, CAST(:c AS jsonb), :h, :r, :u, :l) RETURNING *"""),
                     {"o": p.org_id, "k": body.kind, "s": subject, "c": canonical, "h": _hashlib.sha256(canonical.encode()).hexdigest(),
                      "r": body.reason, "u": p.user_id, "l": p.email}).one()
    audit.record("TI_SNAPSHOT_CAPTURED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_snapshot",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request), details={"kind": body.kind, "subject": subject})
    return _snapshot_view(r)


@router.get("/snapshots", response_model=SnapshotList, summary="Evidence snapshots (newest first)")
def list_snapshots(subject: str | None = Query(None, max_length=300), p: Principal = Depends(require("intel:read")),
                   conn: Connection = Depends(request_connection)) -> SnapshotList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.ti_snapshots WHERE (CAST(:s AS text) IS NULL OR subject = :s)
                                ORDER BY captured_at DESC LIMIT 200"""), {"s": subject}).all()
    return SnapshotList(items=[_snapshot_view(r) for r in rows])


# ---------------------------------------------------------------- MSSP: Threat Insights overview (deterministic, every alert)
from datetime import datetime as _odt, timedelta as _otd, timezone as _otz  # noqa: E402

from novrsoc_contracts.v1.mssp import CorrelatedSource, CountPoint, DayPoint, RecurringBehavior, ThreatOverview  # noqa: E402


@router.get("/overview", response_model=ThreatOverview,
            summary="Threat Insights overview: aggregation of EVERY attributed alert of the organization (no model involved)")
def threat_overview(days: int = Query(7, ge=1, le=90), p: Principal = Depends(require("alerts:read")),
                    conn: Connection = Depends(request_connection)) -> ThreatOverview:
    w = {"d": days}
    tot = conn.execute(text("""SELECT count(*) FILTER (WHERE observed_at > now() - make_interval(days => :d)) AS cur,
                                      count(*) FILTER (WHERE observed_at <= now() - make_interval(days => :d)) AS prev
                               FROM novrsoc.alerts WHERE observed_at > now() - make_interval(days => :d * 2)"""), w).one()
    by_day = [DayPoint(day=r.day.isoformat(), total=r.total, critical=r.critical, high=r.high, medium=r.medium, low=r.low)
              for r in conn.execute(text("""SELECT date_trunc('day', observed_at)::date AS day, count(*) AS total,
                                                   count(*) FILTER (WHERE severity = 'critical') AS critical,
                                                   count(*) FILTER (WHERE severity = 'high') AS high,
                                                   count(*) FILTER (WHERE severity = 'medium') AS medium,
                                                   count(*) FILTER (WHERE severity = 'low') AS low
                                            FROM novrsoc.alerts WHERE observed_at > now() - make_interval(days => :d)
                                            GROUP BY 1 ORDER BY 1"""), w)]
    sev = [CountPoint(key=r[0], count=r[1], previous=r[2]) for r in conn.execute(text("""
        SELECT severity, count(*) FILTER (WHERE observed_at > now() - make_interval(days => :d)),
               count(*) FILTER (WHERE observed_at <= now() - make_interval(days => :d))
        FROM novrsoc.alerts WHERE observed_at > now() - make_interval(days => :d * 2) GROUP BY 1
        ORDER BY array_position(ARRAY['critical','high','medium','low'], severity)"""), w)]
    rules = [CountPoint(key=r.rule_id, label=r.label, count=r.cur, previous=r.prev) for r in conn.execute(text("""
        SELECT rule_id, max(rule_description) AS label,
               count(*) FILTER (WHERE observed_at > now() - make_interval(days => :d)) AS cur,
               count(*) FILTER (WHERE observed_at <= now() - make_interval(days => :d)) AS prev
        FROM novrsoc.alerts WHERE observed_at > now() - make_interval(days => :d * 2) GROUP BY 1
        HAVING count(*) FILTER (WHERE observed_at > now() - make_interval(days => :d)) > 0 ORDER BY 3 DESC LIMIT 15"""), w)]
    endpoints = [CountPoint(key=r.k, label=r.label or r.k, count=r.n) for r in conn.execute(text("""
        SELECT CASE WHEN agent_id IN ('000', '') THEN 'source:' || coalesce(log_source_id::text, 'manager') ELSE 'agent:' || agent_id END AS k,
               max(CASE WHEN agent_id IN ('000', '') THEN coalesce(host(src_ip), 'Wazuh manager') ELSE agent_name END) AS label,
               count(*) AS n
        FROM novrsoc.alerts WHERE observed_at > now() - make_interval(days => :d) GROUP BY 1 ORDER BY 3 DESC LIMIT 10"""), w)]
    mitre = [CountPoint(key=r[0], count=r[1]) for r in conn.execute(text("""
        SELECT t, count(*) FROM novrsoc.alerts, unnest(mitre_techniques) t WHERE observed_at > now() - make_interval(days => :d)
        GROUP BY 1 ORDER BY 2 DESC LIMIT 12"""), w)]
    recurring = [RecurringBehavior(rule_id=r.rule_id, description=r.d or "", agent_name=r.agent or "", days_seen=r.days, count=r.n)
                 for r in conn.execute(text("""
        SELECT rule_id, max(rule_description) AS d, max(coalesce(nullif(agent_name, ''), agent_id)) AS agent,
               count(DISTINCT date_trunc('day', observed_at)) AS days, count(*) AS n
        FROM novrsoc.alerts WHERE observed_at > now() - make_interval(days => :d) AND rule_level >= 5
        GROUP BY rule_id, agent_id HAVING count(DISTINCT date_trunc('day', observed_at)) >= LEAST(3, :d)
        ORDER BY 4 DESC, 5 DESC LIMIT 10"""), w)]
    corr = [CorrelatedSource(src_ip=r.ip, endpoints=r.endpoints, rules=r.rules, count=r.n, matched_indicator=r.matched)
            for r in conn.execute(text("""
        SELECT host(a.src_ip) AS ip, count(DISTINCT a.agent_id) AS endpoints, count(DISTINCT a.rule_id) AS rules, count(*) AS n,
               EXISTS (SELECT 1 FROM novrsoc.ti_indicators i WHERE i.value = host(a.src_ip)) AS matched
        FROM novrsoc.alerts a WHERE a.observed_at > now() - make_interval(days => :d) AND a.src_ip IS NOT NULL
        GROUP BY a.src_ip HAVING count(DISTINCT a.agent_id) >= 2 OR count(DISTINCT a.rule_id) >= 3 ORDER BY 2 DESC, 4 DESC LIMIT 10"""), w)]
    ti = conn.execute(text("""SELECT count(*) AS n, count(*) FILTER (WHERE m.verdict = 'true_positive') AS confirmed
                              FROM novrsoc.ti_matches m JOIN novrsoc.alerts a ON a.id = m.alert_id AND a.org_id = m.org_id
                              WHERE a.observed_at > now() - make_interval(days => :d)"""), w).one()
    indicators = [CountPoint(key=r[0], label=r[1], count=r[2]) for r in conn.execute(text("""
        SELECT m.observable_value, m.observable_type, count(*) FROM novrsoc.ti_matches m
        JOIN novrsoc.alerts a ON a.id = m.alert_id AND a.org_id = m.org_id
        WHERE a.observed_at > now() - make_interval(days => :d) AND m.verdict <> 'false_positive'
        GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10"""), w)]
    cases = conn.execute(text("SELECT count(*) FROM novrsoc.cases WHERE created_at > now() - make_interval(days => :d)"), w).scalar()
    in_cases = conn.execute(text("""SELECT count(DISTINCT ca.alert_id) FROM novrsoc.case_alerts ca JOIN novrsoc.alerts a ON a.id = ca.alert_id
                                    WHERE a.observed_at > now() - make_interval(days => :d)"""), w).scalar()
    limitations = []
    if not conn.execute(text("SELECT 1 FROM novrsoc.ti_indicators LIMIT 1")).first():
        limitations.append("No Threat Insights indicators are loaded for this organization: no alert could match an indicator.")
    last = conn.execute(text("SELECT max(received_at) FROM novrsoc.alerts")).scalar()
    if last is None or last < _odt.now(_otz.utc) - _otd(hours=24):
        limitations.append("No alert was received in the last 24 hours: collection may be interrupted.")
    limitations.append("An address or domain without an indicator match is not evidence that it is safe.")
    limitations.append("Counts cover attributed alerts only; quarantined events (unattributed sources) are not included.")
    prev = tot.prev
    trend = ("no_data" if not tot.cur and not prev else
             "rising" if tot.cur > prev * 1.2 else "falling" if tot.cur < prev * 0.8 else "stable")
    return ThreatOverview(period_days=days, generated_at=_odt.now(_otz.utc), total=tot.cur, previous_total=prev, trend=trend,
                          by_day=by_day, by_severity=sev, top_rules=rules, top_endpoints=endpoints, top_mitre=mitre, recurring=recurring,
                          correlated_sources=corr, ti_matches=ti.n, ti_matches_confirmed=ti.confirmed, suspicious_indicators=indicators,
                          cases_opened=cases, alerts_in_cases=in_cases, quarantined=0, limitations=limitations)


# ---------------------------------------------------------------- CTI platform: intelligence source catalogue
from novrsoc_contracts.v1.insights import (ActorDetail, AdvisoryCveContext, AdvisoryLinkCreate, AdvisoryLinkView,  # noqa: E402
                                           AdvisoryList, AdvisoryUpsert, AdvisoryView, FeederRunReport, FeederSourceList,
                                           FeederSourceState, RevisionList, RevisionView, SourceList, SourceRunsView, SourceUpsert,
                                           SourceView, StixDerivedImport, StixDerivedResult)


def _operators_only(conn: Connection, p: Principal, what: str) -> None:
    if conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": p.home.org_id}).scalar() != "platform":
        raise ApiError(403, "forbidden", f"{what} are managed by NovrSOC operators")


def _source_view(conn: Connection, r) -> SourceView:
    state, reason = cti.source_state(r)
    ind = conn.execute(text("""SELECT count(*) AS n, count(*) FILTER (WHERE valid_until IS NULL OR valid_until > now()) AS a
                               FROM novrsoc.ti_indicators WHERE source = :s"""), {"s": r.name}).one()
    adv = conn.execute(text("SELECT count(*) FROM novrsoc.ti_advisories WHERE source = :s AND org_id = novrsoc.app_org()"), {"s": r.name}).scalar()
    return SourceView(id=r.id, name=r.name, title=r.title, provider=r.provider, kind=r.kind, runner=r.runner, enabled=r.enabled,
                      auth_mode=r.auth_mode, auth_ref=r.auth_ref, licence_note=r.licence_note, poll_interval_minutes=r.poll_interval_minutes,
                      config=r.config or {}, state=state, state_reason=reason, cursor=r.cursor or {}, retry_requested_at=r.retry_requested_at,
                      last_attempt_at=r.last_attempt_at, last_success_at=r.last_success_at, last_error_code=r.last_error_code,
                      last_error=r.last_error, consecutive_failures=r.consecutive_failures, indicators_total=ind.n, indicators_active=ind.a,
                      advisories_total=adv, registered_by=r.registered_by, created_at=r.created_at, updated_at=r.updated_at)


@router.get("/sources", response_model=SourceList, summary="Intelligence source catalogue of the organization (no credential values)")
def list_sources(p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> SourceList:
    rows = conn.execute(text("SELECT * FROM novrsoc.ti_sources ORDER BY enabled DESC, name")).all()
    return SourceList(generated_at=datetime.now(timezone.utc), items=[_source_view(conn, r) for r in rows])


def _source_params(body: SourceUpsert) -> dict:
    return {"n": body.name, "t": body.title, "pr": body.provider, "k": body.kind, "ru": body.runner, "en": body.enabled, "am": body.auth_mode,
            "ar": body.auth_ref, "ln": body.licence_note, "pi": body.poll_interval_minutes, "cf": _json.dumps(body.config)}


@router.post("/sources", response_model=SourceView, status_code=201, summary="Register an intelligence source (disabled unless enabled here)")
def create_source(body: SourceUpsert, request: Request, p: Principal = Depends(require("intel:manage")),
                  conn: Connection = Depends(request_connection)) -> SourceView:
    _operators_only(conn, p, "Intelligence sources")
    cti.check_auth_ref(body.auth_ref)
    cti.check_config(body.config)
    if conn.execute(text("SELECT 1 FROM novrsoc.ti_sources WHERE name = :n"), {"n": body.name}).first():
        raise ApiError(409, "conflict", "A source with this name is already catalogued")
    r = conn.execute(text("""INSERT INTO novrsoc.ti_sources (org_id, name, title, provider, kind, runner, enabled, auth_mode, auth_ref, licence_note,
                                                            poll_interval_minutes, config, registered_by)
                             VALUES (:o, :n, :t, :pr, :k, :ru, :en, :am, :ar, :ln, :pi, CAST(:cf AS jsonb), :by) RETURNING *"""),
                     {**_source_params(body), "o": p.org_id, "by": p.email}).one()
    audit.record("TI_SOURCE_REGISTERED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_source",
                 resource_id=body.name, request_id=request.state.request_id, ip=client_ip(request),
                 details={"provider": body.provider, "enabled": body.enabled, "auth_mode": body.auth_mode})
    return _source_view(conn, r)


@router.put("/sources/{source_id}", response_model=SourceView, summary="Update a source: enable/disable, credential reference, polling, configuration")
def update_source(source_id: uuid.UUID, body: SourceUpsert, request: Request, p: Principal = Depends(require("intel:manage")),
                  conn: Connection = Depends(request_connection)) -> SourceView:
    _operators_only(conn, p, "Intelligence sources")
    cti.check_auth_ref(body.auth_ref)
    cti.check_config(body.config)
    r = conn.execute(text("""UPDATE novrsoc.ti_sources SET name = :n, title = :t, provider = :pr, kind = :k, runner = :ru, enabled = :en,
                               auth_mode = :am, auth_ref = :ar, licence_note = :ln, poll_interval_minutes = :pi, config = CAST(:cf AS jsonb),
                               updated_at = now() WHERE id = :id RETURNING *"""), {**_source_params(body), "id": source_id}).first()
    if r is None:
        raise not_found("Source not found")
    audit.record("TI_SOURCE_UPDATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_source",
                 resource_id=body.name, request_id=request.state.request_id, ip=client_ip(request),
                 details={"enabled": body.enabled, "auth_mode": body.auth_mode, "poll_interval_minutes": body.poll_interval_minutes})
    return _source_view(conn, r)


@router.post("/sources/{source_id}/retry", response_model=SourceView, summary="Ask the source's runner to try again at its next cycle")
def retry_source(source_id: uuid.UUID, request: Request, p: Principal = Depends(require("intel:manage")),
                 conn: Connection = Depends(request_connection)) -> SourceView:
    _operators_only(conn, p, "Intelligence sources")
    r = conn.execute(text("SELECT * FROM novrsoc.ti_sources WHERE id = :i"), {"i": source_id}).first()
    if r is None:
        raise not_found("Source not found")
    if not r.enabled or r.runner == "manual":
        raise ApiError(409, "conflict", "Only an enabled source with a runner (edge feeder or jobs worker) can be retried")
    r = conn.execute(text("UPDATE novrsoc.ti_sources SET retry_requested_at = now(), updated_at = now() WHERE id = :i RETURNING *"),
                     {"i": source_id}).one()
    audit.record("TI_SOURCE_RETRY_REQUESTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_source",
                 resource_id=r.name, request_id=request.state.request_id, ip=client_ip(request))
    return _source_view(conn, r)


@router.get("/sources/{source_id}/runs", response_model=SourceRunsView, summary="A source and its ingestion history (successes and failures)")
def source_runs(source_id: uuid.UUID, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> SourceRunsView:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_sources WHERE id = :i"), {"i": source_id}).first()
    if r is None:
        raise not_found("Source not found")
    runs = conn.execute(text("SELECT * FROM novrsoc.ti_feed_runs WHERE source = :s ORDER BY received_at DESC LIMIT 100"), {"s": r.name}).all()
    return SourceRunsView(source=_source_view(conn, r), runs=[_run(x) for x in runs])


def _feeder(request: Request, s: ServicePrincipal, conn: Connection) -> None:
    if s.kind != "ti_feeder" or "intel:ingest" not in s.scopes:
        audit.record("TI_FEED_REFUSED", "denied", org_id=s.org_id, actor_type="service", actor_id=s.identity_id,
                     resource_type="service_identity", resource_id=str(s.identity_id), request_id=request.state.request_id, ip=client_ip(request))
        raise ApiError(403, "forbidden", "Only a ti_feeder identity with the intel:ingest scope may use the feeder interface")
    conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(s.org_id)})


@router.get("/ingest/sources", response_model=FeederSourceList, summary="TAXII feeder (machine identity): catalogue state of edge-feeder sources")
def feeder_sources(request: Request, s: ServicePrincipal = Depends(current_service),
                   conn: Connection = Depends(request_connection)) -> FeederSourceList:
    _feeder(request, s, conn)
    rows = conn.execute(text("SELECT * FROM novrsoc.ti_sources WHERE runner = 'edge_feeder' ORDER BY name")).all()
    return FeederSourceList(items=[FeederSourceState(name=r.name, enabled=r.enabled, poll_interval_minutes=r.poll_interval_minutes,
                                                     retry_requested=r.retry_requested_at is not None) for r in rows])


@router.post("/ingest/run-report", response_model=FeedRun, summary="TAXII feeder (machine identity): report an attempt that failed")
def feeder_run_report(body: FeederRunReport, request: Request, s: ServicePrincipal = Depends(current_service),
                      conn: Connection = Depends(request_connection)) -> FeedRun:
    _feeder(request, s, conn)
    if cti.CATALOGUE_NAME.match(body.source):
        cti.ensure_source(conn, s.org_id, body.source, provider=cti.guess_provider(body.source, body.collection), kind="stix",
                          runner="edge_feeder", registered_by=f"feeder:{s.identity_id}")
    cti.record_failure(conn, s.org_id, body.source, collection=body.collection, error_code=body.error_code, error=body.error)
    audit.record("TI_FEED_FAILED", "failure", org_id=s.org_id, actor_type="service", actor_id=s.identity_id, resource_type="ti_source",
                 resource_id=body.source, request_id=request.state.request_id, ip=client_ip(request), details={"error_code": body.error_code})
    r = conn.execute(text("SELECT * FROM novrsoc.ti_feed_runs WHERE source = :s ORDER BY received_at DESC LIMIT 1"), {"s": body.source}).one()
    return _run(r)


# ---------------------------------------------------------------- CTI platform: threat advisories
def _advisory(conn: Connection, r, *, full: bool = True) -> AdvisoryView:
    me = conn.execute(text("SELECT novrsoc.app_org()")).scalar()
    links: list[AdvisoryLinkView] = []
    ctx: list[AdvisoryCveContext] = []
    if full:
        for l in conn.execute(text("SELECT * FROM novrsoc.ti_advisory_links WHERE advisory_id = :a ORDER BY created_at"), {"a": r.id}).all():
            q = ("SELECT value FROM novrsoc.ti_indicators WHERE id = :i" if l.link_type == "indicator"
                 else "SELECT name FROM novrsoc.ti_threat_actors WHERE id = :i")
            label = conn.execute(text(q), {"i": l.ref_id}).scalar()
            links.append(AdvisoryLinkView(id=l.id, link_type=l.link_type, ref_id=l.ref_id, rationale=l.rationale, label=label or "",
                                          exists=label is not None, created_label=l.created_label, created_at=l.created_at))
        if r.cves:
            for c in conn.execute(text("""
                    SELECT x.cve, bool_or(coalesce(t.kev, false)) AS kev, max(t.epss) AS epss, max(t.cvss_v3) AS cvss,
                           (SELECT count(*) FROM novrsoc.vms_findings f WHERE x.cve = ANY(f.cves) AND f.status NOT IN ('verified', 'risk_accepted')) AS open
                    FROM unnest(CAST(:c AS text[])) x(cve) LEFT JOIN novrsoc.ti_cve_records t ON t.cve_id = x.cve
                    GROUP BY x.cve ORDER BY x.cve"""), {"c": list(r.cves)}):
                ctx.append(AdvisoryCveContext(cve_id=c.cve, kev=bool(c.kev), epss=float(c.epss) if c.epss is not None else None,
                                              cvss_v3=float(c.cvss) if c.cvss is not None else None, open_findings=c.open))
    return AdvisoryView(id=r.id, reference=r.reference, title=r.title, publisher=r.publisher, source=r.source, published_at=r.published_at,
                        modified_at=r.modified_at, severity=r.severity, confidence=r.confidence, cves=list(r.cves),
                        affected_products=list(r.affected_products), description=r.description, analyst_notes=r.analyst_notes,
                        external_references=r.external_references or [], tlp=r.tlp, status=r.status, shared=r.shared, stix_id=r.stix_id,
                        source_ref=r.source_ref, revision=r.revision, central=r.org_id != me, created_label=r.created_label,
                        created_at=r.created_at, updated_at=r.updated_at, links=links, cve_context=ctx)


@router.get("/advisories", response_model=AdvisoryList, summary="Threat advisories: the organization's own and NovrSOC's shared ones")
def list_advisories(q: str | None = Query(None, max_length=120), severity: Literal["low", "medium", "high", "critical"] | None = None,
                    cve: str | None = Query(None, pattern=r"^CVE-\d{4}-\d{4,7}$"), status: Literal["active", "withdrawn"] | None = None,
                    p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> AdvisoryList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.ti_advisories
                                WHERE (CAST(:q AS text) IS NULL OR title ILIKE :ql OR reference ILIKE :ql OR publisher ILIKE :ql)
                                  AND (CAST(:s AS text) IS NULL OR severity = :s) AND (CAST(:c AS text) IS NULL OR :c = ANY(cves))
                                  AND (CAST(:st AS text) IS NULL OR status = :st)
                                ORDER BY coalesce(modified_at, published_at, created_at) DESC LIMIT 500"""),
                        {"q": q, "ql": f"%{q}%" if q else None, "s": severity, "c": cve, "st": status}).all()
    return AdvisoryList(items=[_advisory(conn, r, full=False) for r in rows])


@router.get("/advisories/{advisory_id}", response_model=AdvisoryView, summary="One advisory with its links and CVE context")
def get_advisory(advisory_id: uuid.UUID, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> AdvisoryView:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_advisories WHERE id = :i"), {"i": advisory_id}).first()
    if r is None:
        raise not_found("Advisory not found")
    return _advisory(conn, r)


def _advisory_params(body: AdvisoryUpsert) -> dict:
    return {"ref": body.reference, "t": body.title, "pub": body.publisher, "src": body.source, "pa": body.published_at, "ma": body.modified_at,
            "sev": body.severity, "c": body.confidence, "cv": sorted(set(body.cves)), "ap": body.affected_products, "d": body.description,
            "n": body.analyst_notes, "er": _json.dumps([x.model_dump(mode="json") for x in body.external_references]), "tlp": body.tlp.value,
            "st": body.status, "sh": body.shared}


def _shared_check(conn: Connection, body: AdvisoryUpsert) -> None:
    if body.shared and conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = novrsoc.app_org()")).scalar() != "platform":
        raise ApiError(422, "validation_error", "Only the NovrSOC platform organization can share an advisory with every organization")


@router.post("/advisories", response_model=AdvisoryView, status_code=201, summary="Record a threat advisory (from a cited publication)")
def create_advisory(body: AdvisoryUpsert, request: Request, p: Principal = Depends(require("intel:manage")),
                    conn: Connection = Depends(request_connection)) -> AdvisoryView:
    _shared_check(conn, body)
    if conn.execute(text("SELECT 1 FROM novrsoc.ti_advisories WHERE org_id = novrsoc.app_org() AND publisher = :p AND reference = :r"),
                    {"p": body.publisher, "r": body.reference}).first():
        raise ApiError(409, "conflict", "This publisher's advisory reference is already recorded")
    r = conn.execute(text("""INSERT INTO novrsoc.ti_advisories (org_id, reference, title, publisher, source, published_at, modified_at, severity,
                               confidence, cves, affected_products, description, analyst_notes, external_references, tlp, status, shared,
                               created_by, created_label)
                             VALUES (:o, :ref, :t, :pub, :src, :pa, :ma, :sev, :c, :cv, :ap, :d, :n, CAST(:er AS jsonb), :tlp, :st, :sh, :u, :l)
                             RETURNING *"""), {**_advisory_params(body), "o": p.org_id, "u": p.user_id, "l": p.email}).one()
    cti.revision(conn, p.org_id, "advisory", r.id, "created", body.model_dump(mode="json"), user_id=p.user_id, label=p.email)
    audit.record("TI_ADVISORY_CREATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_advisory",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"reference": body.reference, "tlp": body.tlp.value, "shared": body.shared})
    return _advisory(conn, r)


@router.put("/advisories/{advisory_id}", response_model=AdvisoryView, summary="Update an advisory (a new revision is recorded)")
def update_advisory(advisory_id: uuid.UUID, body: AdvisoryUpsert, request: Request, p: Principal = Depends(require("intel:manage")),
                    conn: Connection = Depends(request_connection)) -> AdvisoryView:
    _shared_check(conn, body)
    r = conn.execute(text("""UPDATE novrsoc.ti_advisories SET reference = :ref, title = :t, publisher = :pub, source = :src, published_at = :pa,
                               modified_at = :ma, severity = :sev, confidence = :c, cves = :cv, affected_products = :ap, description = :d,
                               analyst_notes = :n, external_references = CAST(:er AS jsonb), tlp = :tlp, status = :st, shared = :sh,
                               revision = revision + 1, updated_at = now()
                             WHERE id = :id AND org_id = novrsoc.app_org() RETURNING *"""), {**_advisory_params(body), "id": advisory_id}).first()
    if r is None:
        raise not_found("Advisory not found (a NovrSOC shared advisory is read-only here)")
    cti.revision(conn, p.org_id, "advisory", r.id, "updated", body.model_dump(mode="json"), user_id=p.user_id, label=p.email)
    audit.record("TI_ADVISORY_UPDATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_advisory",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request), details={"revision": r.revision})
    return _advisory(conn, r)


@router.post("/advisories/{advisory_id}/links", response_model=AdvisoryView, status_code=201,
             summary="Associate an advisory with an indicator or a threat actor visible here, with a rationale")
def link_advisory(advisory_id: uuid.UUID, body: AdvisoryLinkCreate, request: Request, p: Principal = Depends(require("intel:manage")),
                  conn: Connection = Depends(request_connection)) -> AdvisoryView:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_advisories WHERE id = :i AND org_id = novrsoc.app_org()"), {"i": advisory_id}).first()
    if r is None:
        raise not_found("Advisory not found (a NovrSOC shared advisory is read-only here)")
    q = ("SELECT 1 FROM novrsoc.ti_indicators WHERE id = :i" if body.link_type == "indicator"
         else "SELECT 1 FROM novrsoc.ti_threat_actors WHERE id = :i")
    if conn.execute(text(q), {"i": body.ref_id}).first() is None:
        raise not_found(f"The {body.link_type} does not exist in this organization")
    conn.execute(text("""INSERT INTO novrsoc.ti_advisory_links (org_id, advisory_id, link_type, ref_id, rationale, created_by, created_label)
                         VALUES (:o, :a, :t, :r, :ra, :u, :l)
                         ON CONFLICT (advisory_id, link_type, ref_id) DO UPDATE SET rationale = EXCLUDED.rationale"""),
                 {"o": p.org_id, "a": advisory_id, "t": body.link_type, "r": body.ref_id, "ra": body.rationale, "u": p.user_id, "l": p.email})
    cti.revision(conn, p.org_id, "advisory", advisory_id, "linked", body.model_dump(mode="json"), user_id=p.user_id, label=p.email)
    audit.record("TI_ADVISORY_LINKED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_advisory",
                 resource_id=str(advisory_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"link_type": body.link_type, "ref": str(body.ref_id)})
    return _advisory(conn, r)


@router.delete("/advisories/{advisory_id}/links/{link_id}", response_model=AdvisoryView, summary="Remove an advisory association")
def unlink_advisory(advisory_id: uuid.UUID, link_id: uuid.UUID, request: Request, p: Principal = Depends(require("intel:manage")),
                    conn: Connection = Depends(request_connection)) -> AdvisoryView:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_advisories WHERE id = :i AND org_id = novrsoc.app_org()"), {"i": advisory_id}).first()
    if r is None or conn.execute(text("DELETE FROM novrsoc.ti_advisory_links WHERE id = :l AND advisory_id = :a RETURNING id"),
                                 {"l": link_id, "a": advisory_id}).first() is None:
        raise not_found("Association not found")
    cti.revision(conn, p.org_id, "advisory", advisory_id, "unlinked", {"link": str(link_id)}, user_id=p.user_id, label=p.email)
    audit.record("TI_ADVISORY_UNLINKED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_advisory",
                 resource_id=str(advisory_id), request_id=request.state.request_id, ip=client_ip(request), details={"link": str(link_id)})
    return _advisory(conn, r)


def _revisions(conn: Connection, kind: str, object_id) -> list[RevisionView]:
    return [RevisionView(id=x.id, action=x.action, sha256=x.sha256, changed_label=x.changed_label, changed_at=x.changed_at, content=x.content)
            for x in cti.revisions(conn, kind, object_id)]


@router.get("/advisories/{advisory_id}/revisions", response_model=RevisionList, summary="Ingestion and update history of an advisory")
def advisory_revisions(advisory_id: uuid.UUID, p: Principal = Depends(require("intel:read")),
                       conn: Connection = Depends(request_connection)) -> RevisionList:
    if conn.execute(text("SELECT 1 FROM novrsoc.ti_advisories WHERE id = :i"), {"i": advisory_id}).first() is None:
        raise not_found("Advisory not found")
    return RevisionList(items=_revisions(conn, "advisory", advisory_id))


@router.post("/advisories/import-stix", response_model=StixDerivedResult,
             summary="Derive advisories from stored STIX 2.1 reports (preview by default; idempotent)")
def import_advisories_stix(body: StixDerivedImport, request: Request, p: Principal = Depends(require("intel:manage")),
                           conn: Connection = Depends(request_connection)) -> StixDerivedResult:
    out = cti.derive_advisories(conn, p.org_id, preview=body.preview, source=body.source, user_id=p.user_id, label=p.email)
    if not body.preview:
        audit.record("TI_ADVISORIES_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_advisory",
                     resource_id="stix", request_id=request.state.request_id, ip=client_ip(request),
                     details={"created": out["created"], "updated": out["updated"], "skipped": out["skipped"]})
    return StixDerivedResult(**out)


# ---------------------------------------------------------------- CTI platform: actor detail and STIX import
@router.get("/actors/{actor_id}", response_model=ActorDetail, summary="A threat actor with its indicators, advisories and history")
def actor_detail(actor_id: uuid.UUID, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> ActorDetail:
    r = conn.execute(text("SELECT * FROM novrsoc.ti_threat_actors WHERE id = :i"), {"i": actor_id}).first()
    if r is None:
        raise not_found("Actor not found")
    ind_ids = [l.ref_id for l in conn.execute(text("SELECT ref_id FROM novrsoc.ti_actor_links WHERE actor_id = :a AND link_type = 'indicator'"),
                                              {"a": actor_id}) if _UUID.match(l.ref_id)]
    inds = conn.execute(text(f"SELECT {_IND_COLS} FROM novrsoc.ti_indicators WHERE id = ANY(CAST(:i AS uuid[])) ORDER BY imported_at DESC LIMIT 500"),  # nosec B608  # module constant only
                        {"i": ind_ids}).all() if ind_ids else []
    advs = conn.execute(text("""SELECT a.* FROM novrsoc.ti_advisories a JOIN novrsoc.ti_advisory_links l ON l.advisory_id = a.id
                                WHERE l.link_type = 'actor' AND l.ref_id = :i ORDER BY coalesce(a.modified_at, a.published_at, a.created_at) DESC
                                LIMIT 200"""), {"i": actor_id}).all()
    own = r.org_id == conn.execute(text("SELECT novrsoc.app_org()")).scalar()
    return ActorDetail(actor=_actor(conn, r), indicators=[_record(x) for x in inds], advisories=[_advisory(conn, a, full=False) for a in advs],
                       revisions=_revisions(conn, "actor", actor_id) if own else [])


@router.post("/actors/import-stix", response_model=StixDerivedResult,
             summary="Derive actor profiles from stored STIX intrusion-set / threat-actor objects (preview by default; never overwrites)")
def import_actors_stix(body: StixDerivedImport, request: Request, p: Principal = Depends(require("intel:manage")),
                       conn: Connection = Depends(request_connection)) -> StixDerivedResult:
    _central_only(conn, p)
    out = cti.derive_actors(conn, p.org_id, preview=body.preview, source=body.source, user_id=p.user_id, label=p.email)
    if not body.preview:
        audit.record("TI_ACTORS_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="ti_actor",
                     resource_id="stix", request_id=request.state.request_id, ip=client_ip(request),
                     details={"created": out["created"], "skipped": out["skipped"]})
    return StixDerivedResult(**out)
