"""CTI milestone 3: Threat Actors, Threat Library, Phishing Intelligence, IOC Intelligence, MITRE ATT&CK and threat matches.

Everything public here is GLOBAL and shown only for sources that are permitted AND display_allowed (a denied source contributes nothing). Tenant data is
limited to phishing submissions (a private review queue; the URL is never visited and query values are redacted) and threat matches.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import Depends, Path, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.cti import intel
from app.db.session import request_connection
from app.modules.cti import SHOWN, _meta, _now, router
from app.modules.cti.exposure_api import _lim, _next, _off
from novrsoc_contracts.v1.cti import (EntityDetail, EntityItem, EntityList, EventImportRequest, ImportResult, IndicatorItem, CtiIndicatorList, LookupRequest, LookupResponse,
                                      LookupResult, MatrixTactic, MatrixTechnique, MatrixView, PhishSubmission, PhishSubmissionList, PhishSubmit, RelationItem, RelationList,
                                      ThreatMatchList, ThreatMatchUpdate, ThreatMatchView)

QS = Query(None, max_length=100)


def _like(q: str | None) -> str | None:
    return "%" + q.replace("%", "").replace("_", "")[:100] + "%" if q else None


# ---------------------------------------------------------------- entities
def _item(r, with_counts: bool) -> EntityItem:
    return EntityItem(id=str(r.id), kind=r.kind, name=r.name, code=r.code, aliases=list(r.aliases), summary=(r.description or "")[:400], domain=r.domain, source=r.source_key,
                      first_seen=r.first_seen, last_seen=r.last_seen, status="revoked" if r.revoked else "deprecated" if r.deprecated else "active", modified_at=r.modified_at,
                      technique_count=r.techs if with_counts else None, related_count=r.rels if with_counts else None)


def _entities(conn: Connection, kinds: list[str], q: str | None, domain: str | None, cursor: str | None, limit: int, counts: bool = False) -> EntityList:
    n, off = _lim(limit), _off(cursor)
    where, args = f"{SHOWN} AND e.kind = ANY(:k)", {"k": kinds}
    if q:
        where += " AND (e.name ILIKE :q OR e.code ILIKE :q OR EXISTS (SELECT 1 FROM unnest(e.aliases) a WHERE a ILIKE :q))"
        args["q"] = _like(q)
    if domain:
        where += " AND e.domain = :d"
        args["d"] = domain
    base = f"FROM novrsoc.cti_entities e JOIN novrsoc.cti_sources s ON s.key = e.source_key WHERE {where}"
    total = conn.execute(text(f"SELECT count(*) {base}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"""SELECT e.*, (SELECT count(*) FROM novrsoc.cti_edges x JOIN novrsoc.cti_entities t ON t.id = x.dst WHERE x.src = e.id AND t.kind = 'technique') AS techs,
                                        (SELECT count(*) FROM novrsoc.cti_edges x WHERE x.src = e.id OR x.dst = e.id) AS rels
                                 {base} ORDER BY e.modified_at DESC, e.id LIMIT :n OFFSET :o"""), {**args, "n": n, "o": off}).all()  # nosec B608
    return EntityList(items=[_item(r, counts) for r in rows], **_meta(conn, total, _next(off, n, total)))


@router.get("/threat-actors/directory", response_model=EntityList, summary="Published threat actors (intel:read)")
def actors_directory(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["actor"], q, None, cursor, limit)


@router.get("/threat-actors/profiles", response_model=EntityList, summary="Actor profiles: summary, aliases, technique and relationship counts (intel:read)")
def actors_profiles(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["actor"], q, None, cursor, limit, counts=True)


def _relations(conn: Connection, where: str, args: dict, cursor: str | None, limit: int) -> RelationList:
    n, off = _lim(limit), _off(cursor)
    base = f"""FROM novrsoc.cti_edges x JOIN novrsoc.cti_entities a ON a.id = x.src JOIN novrsoc.cti_entities b ON b.id = x.dst
               JOIN novrsoc.cti_sources s ON s.key = x.source_key WHERE {SHOWN} AND {where}"""
    total = conn.execute(text(f"SELECT count(*) {base}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"""SELECT x.id, x.rel, x.source_key, a.id AS aid, a.name AS an, a.kind AS ak, b.id AS bid, b.name AS bn, b.kind AS bk {base}
                                 ORDER BY a.name, x.rel, b.name, x.id LIMIT :n OFFSET :o"""), {**args, "n": n, "o": off}).all()  # nosec B608
    return RelationList(items=[RelationItem(id=str(r.id), rel=r.rel, source=r.source_key, from_id=str(r.aid), from_name=r.an, from_kind=r.ak, to_id=str(r.bid), to_name=r.bn, to_kind=r.bk) for r in rows],
                        **_meta(conn, total, _next(off, n, total)))


@router.get("/threat-actors/relationships", response_model=RelationList, summary="Relationships of actors: tools, malware, campaigns, techniques (intel:read)")
def actors_relationships(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
                         conn: Connection = Depends(request_connection)) -> RelationList:
    where, args = "(a.kind = 'actor' OR b.kind = 'actor') AND x.rel <> 'subtechnique-of'", {}
    if q:
        where += " AND (a.name ILIKE :q OR b.name ILIKE :q)"
        args["q"] = _like(q)
    return _relations(conn, where, args, cursor, limit)


@router.get("/threat-library/known-threats", response_model=EntityList, summary="Malware, tools and campaigns (a dual-use tool stays a tool) (intel:read)")
def known_threats(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["malware", "tool", "campaign"], q, None, cursor, limit, counts=True)


@router.get("/threat-library/campaigns", response_model=EntityList, summary="Campaigns; a missing date reads Unknown (intel:read)")
def campaigns(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["campaign"], q, None, cursor, limit, counts=True)


@router.get("/threat-library/malware", response_model=EntityList, summary="Malware families (intel:read)")
def malware(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["malware"], q, None, cursor, limit, counts=True)


@router.get("/intel/entities/{entity_id}", response_model=EntityDetail, summary="One actor, malware, campaign, technique or mitigation with its relationships (intel:read)")
def entity_detail(entity_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityDetail:
    r = conn.execute(text(f"""SELECT e.*, 0 AS techs, 0 AS rels, s.attribution FROM novrsoc.cti_entities e JOIN novrsoc.cti_sources s ON s.key = e.source_key
                              WHERE e.id = :i AND {SHOWN}"""), {"i": entity_id}).first()  # nosec B608
    if r is None:
        raise not_found("Entity not found")
    rel = _relations(conn, "(a.id = :i OR b.id = :i)", {"i": entity_id}, None, 100)
    inds = conn.execute(text("SELECT count(DISTINCT indicator_id) FROM novrsoc.cti_indicator_obs WHERE entity_id = :i"), {"i": entity_id}).scalar_one()
    shared = [x.alias for x in conn.execute(text("SELECT alias FROM novrsoc.cti_alias_review WHERE status = 'pending' AND :i = ANY(entity_ids)"), {"i": entity_id})]
    return EntityDetail(entity=_item(r, False), description=r.description, attrs=r.attrs, relationships=rel.items, indicators=inds, pending_alias_review=shared,
                        attribution=[r.attribution] if r.attribution else [], as_of=_now())


# ---------------------------------------------------------------- MITRE ATT&CK
@router.get("/attack/matrix", response_model=MatrixView, summary="Tactics and their techniques for one ATT&CK domain's active release (intel:read)")
def attack_matrix(domain: str = Query("enterprise", pattern="^(enterprise|mobile|ics)$"), p: Principal = Depends(require("intel:read")),
                  conn: Connection = Depends(request_connection)) -> MatrixView:
    rows = conn.execute(text(f"""SELECT e.* FROM novrsoc.cti_entities e JOIN novrsoc.cti_sources s ON s.key = e.source_key
                                 WHERE {SHOWN} AND e.domain = :d AND e.kind IN ('tactic', 'technique') AND NOT e.revoked"""), {"d": domain}).all()  # nosec B608
    tactics = sorted((r for r in rows if r.kind == "tactic"), key=lambda r: r.code)
    out = []
    for t in tactics:
        short = (t.attrs or {}).get("shortname", "")
        techs = [r for r in rows if r.kind == "technique" and short in (r.attrs or {}).get("tactics", [])]
        top = sorted((r for r in techs if not (r.attrs or {}).get("subtechnique")), key=lambda r: r.code)
        out.append(MatrixTactic(id=str(t.id), shortname=short, name=t.name, techniques=[
            MatrixTechnique(id=str(r.id), code=r.code, name=r.name, status="deprecated" if r.deprecated else "active",
                            subtechniques=sum(1 for x in techs if (x.attrs or {}).get("subtechnique") and x.code.startswith(r.code + "."))) for r in top]))
    rel = conn.execute(text("SELECT version FROM novrsoc.cti_attack_releases WHERE domain = :d AND active"), {"d": domain}).scalar()
    m = _meta(conn, 0, None)
    return MatrixView(domain=domain, release=rel, tactics=out, as_of=m["as_of"], attribution=[x for x in m["notices"] if "ATT&CK" in x or "MITRE" in x])


@router.get("/attack/techniques", response_model=EntityList, summary="Techniques and sub-techniques (intel:read)")
def attack_techniques(q: str | None = QS, domain: str | None = Query(None, pattern="^(enterprise|mobile|ics)$"), cursor: str | None = None, limit: int = 25,
                      p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["technique"], q, domain, cursor, limit, counts=True)


@router.get("/attack/mitigations", response_model=EntityList, summary="Mitigations (intel:read)")
def attack_mitigations(q: str | None = QS, domain: str | None = Query(None, pattern="^(enterprise|mobile|ics)$"), cursor: str | None = None, limit: int = 25,
                       p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["mitigation"], q, domain, cursor, limit, counts=True)


# ---------------------------------------------------------------- indicators
def _indicators(conn: Connection, itype: str, category: str | None, q: str | None, cursor: str | None, limit: int) -> CtiIndicatorList:
    n, off = _lim(limit), _off(cursor)
    where, args = f"{SHOWN} AND i.itype = :t AND NOT (o.snapshot_member AND NOT o.active)", {"t": itype}
    if category:
        where += " AND o.category = :c"
        args["c"] = category
    if q:
        where += " AND i.value ILIKE :q"
        args["q"] = _like(q)
    base = f"""FROM novrsoc.cti_indicators i JOIN novrsoc.cti_indicator_obs o ON o.indicator_id = i.id JOIN novrsoc.cti_sources s ON s.key = o.source_key
               LEFT JOIN novrsoc.cti_entities e ON e.id = o.entity_id WHERE {where}"""
    total = conn.execute(text(f"SELECT count(DISTINCT i.id) {base}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"""SELECT i.id, i.itype, i.value, array_agg(DISTINCT o.category) AS cats, array_agg(DISTINCT o.source_key) AS srcs, bool_or({intel.CURRENT_SQL}) AS cur,
                                        min(o.observed_at) AS first_at, max(o.observed_at) AS last_at, bool_and(o.observed_at IS NULL AND NOT o.snapshot_member) AS undated,
                                        COALESCE(array_agg(DISTINCT e.name) FILTER (WHERE e.name IS NOT NULL), '{{}}') AS actors,
                                        COALESCE(array_agg(DISTINCT o.context->>'path') FILTER (WHERE o.context->>'path' IS NOT NULL), '{{}}') AS paths, max(o.last_seen_at) AS seen
                                 {base} GROUP BY i.id ORDER BY max(o.last_seen_at) DESC, i.id LIMIT :n OFFSET :o"""), {**args, "n": n, "o": off}).all()  # nosec B608
    return CtiIndicatorList(items=[IndicatorItem(id=str(r.id), type=r.itype, value=r.value, categories=list(r.cats), sources=list(r.srcs), freshness="current" if r.cur else "context_only",
                                              first_observed=r.first_at, last_observed=r.last_at, undated=bool(r.undated), actors=list(r.actors), context=list(r.paths)) for r in rows],
                         **_meta(conn, total, _next(off, n, total)))


def _ioc(kind: str):
    def handler(q: str | None = QS, category: str | None = Query(None, pattern="^(malicious_ip|phishing|c2|malware|blocklist|ioc)$"), cursor: str | None = None, limit: int = 25,
                p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiIndicatorList:
        return _indicators(conn, kind, category, q, cursor, limit)
    return handler


for _path, _kind, _name in (("ips", "ip", "IP addresses"), ("domains", "domain", "domains"), ("hashes", "hash", "file hashes"), ("urls", "url", "URLs")):
    router.add_api_route(f"/ioc/{_path}", _ioc(_kind), methods=["GET"], response_model=CtiIndicatorList, name=f"ioc_{_path}",
                         summary=f"Indicators: {_name}. Context-only after 30 days from the dated observation (intel:read)")


@router.get("/phishing/domains", response_model=CtiIndicatorList, summary="Phishing domains (intel:read)")
def phishing_domains(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiIndicatorList:
    return _indicators(conn, "domain", "phishing", q, cursor, limit)


@router.get("/phishing/urls", response_model=CtiIndicatorList, summary="Phishing URLs, shown as data and never fetched (intel:read)")
def phishing_urls(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiIndicatorList:
    return _indicators(conn, "url", "phishing", q, cursor, limit)


@router.get("/phishing/campaigns", response_model=EntityList, summary="Campaigns (intel:read)")
def phishing_campaigns(q: str | None = QS, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityList:
    return _entities(conn, ["campaign"], q, None, cursor, limit, counts=True)


@router.post("/indicators/lookup", response_model=LookupResponse, summary="Look up up to 500 values; one result per input; never a safe verdict (intel:read)")
def lookup(body: LookupRequest, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> LookupResponse:
    out: list[LookupResult] = []
    for raw in body.values:                                          # values travel in the body: never in a URL or an access log
        try:
            t, v = intel.normalize("auto", raw)
        except intel.Invalid as e:
            out.append(LookupResult(input=raw[:200], verdict="invalid", explanation=f"Not a recognised indicator ({e})."))
            continue
        r = conn.execute(text(f"""SELECT array_agg(DISTINCT o.source_key) AS srcs, array_agg(DISTINCT o.category) AS cats, bool_or({intel.CURRENT_SQL}) AS cur, max(o.observed_at) AS last_at
                                  FROM novrsoc.cti_indicators i JOIN novrsoc.cti_indicator_obs o ON o.indicator_id = i.id JOIN novrsoc.cti_sources s ON s.key = o.source_key
                                  WHERE i.itype = :t AND i.value = :v AND {SHOWN} AND NOT (o.snapshot_member AND NOT o.active)"""), {"t": t, "v": v}).first()  # nosec B608
        if r is None or not r.srcs:
            out.append(LookupResult(input=raw[:200], type=t, normalized=v, verdict="unknown",
                                    explanation="Not listed by any source shown here. That is not evidence the value is safe."))
        elif r.cur:
            out.append(LookupResult(input=raw[:200], type=t, normalized=v, verdict="listed_current", explanation="Listed by a source with a current observation.",
                                    sources=list(r.srcs), categories=list(r.cats), last_observed=r.last_at))
        else:
            out.append(LookupResult(input=raw[:200], type=t, normalized=v, verdict="listed_context_only",
                                    explanation="Listed historically; the observation is older than 30 days or undated, so it is context only and never raises a match.",
                                    sources=list(r.srcs), categories=list(r.cats), last_observed=r.last_at))
    return LookupResponse(items=out, as_of=_now())


# ---------------------------------------------------------------- phishing submissions (tenant, private)
def _sub(r) -> PhishSubmission:
    return PhishSubmission(id=str(r.id), url=r.url, host=r.host, note=r.note, state=r.state, submitted_by=r.submitted_by, created_at=r.created_at)


@router.post("/phishing/submissions", response_model=PhishSubmission, status_code=201, summary="Submit a suspicious URL to your private review queue; it is never visited (intel:manage)")
def phishing_submit(body: PhishSubmit, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> PhishSubmission:
    try:
        url, host = intel.redact_url(body.url)
    except intel.Invalid as e:
        raise ApiError(422, "invalid_url", f"Only http and https URLs can be submitted ({e}).") from None
    r = conn.execute(text("""INSERT INTO novrsoc.cti_phish_submissions (org_id, url, host, note, submitted_by) VALUES (novrsoc.app_org(), :u, :h, :n, :b)
                             ON CONFLICT (org_id, url) DO UPDATE SET note = EXCLUDED.note RETURNING *"""), {"u": url, "h": host, "n": body.note, "b": p.email[:200]}).one()
    audit.record("CTI_PHISHING_SUBMITTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="cti_phish_submission", resource_id=str(r.id),
                 request_id=request.state.request_id, ip=client_ip(request), details={"host": host})
    return _sub(r)


@router.get("/phishing/submissions", response_model=PhishSubmissionList, summary="Your organization's private submission queue (intel:read)")
def phishing_submissions(cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> PhishSubmissionList:
    n, off = _lim(limit), _off(cursor)
    total = conn.execute(text("SELECT count(*) FROM novrsoc.cti_phish_submissions")).scalar_one()
    rows = conn.execute(text("SELECT * FROM novrsoc.cti_phish_submissions ORDER BY created_at DESC, id LIMIT :n OFFSET :o"), {"n": n, "o": off}).all()
    return PhishSubmissionList(items=[_sub(r) for r in rows], **_meta(conn, total, _next(off, n, total)))


# ---------------------------------------------------------------- threat matches (tenant)
MATCH_RULE = "P2: a current exact indicator match against an event from your own telemetry."


def _match_view(r) -> ThreatMatchView:
    fresh = "current" if r.cur else "stale"
    return ThreatMatchView(id=str(r.id), indicator_type=r.indicator_type, indicator_value=r.indicator_value, event_ref=r.event_ref, asset_ref=r.asset_ref, observed_at=r.observed_at,
                           freshness=fresh, state=r.state, reason=r.reason, priority="P2" if r.cur else "review",
                           priority_rule=MATCH_RULE if r.cur else "Review: the indicator observation is no longer current (older than 30 days, expired or no longer shown).")


_MATCH_SQL = f"""SELECT m.*, EXISTS (SELECT 1 FROM novrsoc.cti_indicators i JOIN novrsoc.cti_indicator_obs o ON o.indicator_id = i.id JOIN novrsoc.cti_sources s ON s.key = o.source_key
                       WHERE i.itype = m.indicator_type AND i.value = m.indicator_value AND {SHOWN} AND {intel.CURRENT_SQL}) AS cur FROM novrsoc.cti_threat_matches m"""  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter


@router.get("/exposure/threat-matches", response_model=ThreatMatchList, summary="Your events that exactly match a current indicator (intel:read)")
def threat_matches(state: str | None = Query(None, pattern="^(open|investigating|dismissed)$"), cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
                   conn: Connection = Depends(request_connection)) -> ThreatMatchList:
    n, off = _lim(limit), _off(cursor)
    where, args = ("WHERE m.state = :s" if state else ""), ({"s": state} if state else {})
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.cti_threat_matches m {where}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"SELECT * FROM ({_MATCH_SQL}) m {where} ORDER BY m.observed_at DESC, m.id LIMIT :n OFFSET :o"), {**args, "n": n, "o": off}).all()  # nosec B608
    connected = bool(conn.execute(text("SELECT count(*) FROM novrsoc.cti_import_batches WHERE connector = 'events'")).scalar_one())
    return ThreatMatchList(items=[_match_view(r) for r in rows], sources_connected=connected, **_meta(conn, total, _next(off, n, total)))


@router.patch("/exposure/threat-matches/{match_id}", response_model=ThreatMatchView, summary="Investigate or dismiss a match (intel:manage)")
def threat_match_update(body: ThreatMatchUpdate, request: Request, match_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:manage")),
                        conn: Connection = Depends(request_connection)) -> ThreatMatchView:
    if body.state == "dismissed" and not body.reason.strip():
        raise ApiError(422, "reason_required", "Dismissing a match needs a reason.")
    if not conn.execute(text("UPDATE novrsoc.cti_threat_matches SET state = :s, reason = :r WHERE id = :i"), {"s": body.state, "r": body.reason[:1000], "i": match_id}).rowcount:
        raise not_found("Match not found")
    audit.record("CTI_THREAT_MATCH_UPDATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="cti_threat_match", resource_id=match_id,
                 request_id=request.state.request_id, ip=client_ip(request), details={"state": body.state})
    return _match_view(conn.execute(text(f"SELECT * FROM ({_MATCH_SQL}) m WHERE m.id = :i"), {"i": match_id}).one())  # nosec B608


@router.post("/exposure/events", response_model=ImportResult, status_code=202, summary="Match your own events (allowlisted fields) against current indicators; idempotent per batch (intel:manage)")
def import_events(body: EventImportRequest, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> ImportResult:
    prior = conn.execute(text("SELECT id, accepted, rejected, status FROM novrsoc.cti_import_batches WHERE connector = 'events' AND external_batch_id = :b"), {"b": body.external_batch_id}).first()
    if prior:
        return ImportResult(job_id=str(prior.id), status=prior.status, accepted=prior.accepted, rejected=prior.rejected, replayed=True)
    bad, matched, seen = [], 0, 0
    for n, ev in enumerate(body.events, start=1):
        try:
            ref, asset, ind = str(ev["event_id"])[:200], str(ev.get("asset_ref", ""))[:200], str(ev["indicator"])
            at = datetime.fromisoformat(str(ev["timestamp"]).replace("Z", "+00:00"))
            at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
            t, v = intel.normalize("auto", ind)
        except (KeyError, ValueError, intel.Invalid) as e:
            bad.append({"line": n, "reason": f"invalid event ({type(e).__name__})"})
            continue
        seen += 1
        hit = conn.execute(text(f"""SELECT 1 FROM novrsoc.cti_indicators i JOIN novrsoc.cti_indicator_obs o ON o.indicator_id = i.id JOIN novrsoc.cti_sources s ON s.key = o.source_key
                                    WHERE i.itype = :t AND i.value = :v AND {SHOWN} AND {intel.CURRENT_SQL} LIMIT 1"""), {"t": t, "v": v}).first()  # nosec B608
        if hit:                                                         # context-only and unknown values never create a match
            matched += conn.execute(text("""INSERT INTO novrsoc.cti_threat_matches (org_id, indicator_type, indicator_value, event_ref, asset_ref, observed_at)
                                            VALUES (novrsoc.app_org(), :t, :v, :e, :a, :o) ON CONFLICT DO NOTHING"""), {"t": t, "v": v, "e": ref, "a": asset, "o": at}).rowcount
    job = conn.execute(text("""INSERT INTO novrsoc.cti_import_batches (org_id, connector, external_batch_id, accepted, rejected, errors, created_by)
                               VALUES (novrsoc.app_org(), 'events', :b, :a, :r, CAST(:e AS jsonb), :u) RETURNING id"""),
                       {"b": body.external_batch_id, "a": seen, "r": len(bad), "e": json.dumps(bad[:100]), "u": p.email[:200]}).scalar_one()
    audit.record("CTI_EVENTS_IMPORTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="cti_import", resource_id=str(job),
                 request_id=request.state.request_id, ip=client_ip(request), details={"events": seen, "matches": matched})
    return ImportResult(job_id=str(job), status="complete", accepted=seen, rejected=len(bad))
