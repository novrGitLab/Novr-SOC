"""CTI milestone 2: Overview, Threat Exposure, Security Advisories and Watchlists (tenant-scoped records under row level security; advisories are global).

Public intelligence never creates a customer finding: findings come only from a completed assessment (Greenbone, through the VMS findings) or the private
CSV fallback. Every priority carries the rule that fired. Drafts never appear in a customer query.
"""
from __future__ import annotations

import base64
import json
from datetime import date, datetime, timedelta, timezone

from fastapi import Depends, Header, Path, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.cti import exposure as ex, workflow as wf
from app.db.session import request_connection
from app.modules.cti import _meta, _now, router  # the module router: routes are registered on it directly
from novrsoc_contracts.v1.cti import (AdvisoryAck, AdvisoryCreate, AdvisoryEdit, CtiAdvisoryList, AdvisoryRetract, CtiAdvisoryView, ChangeItem, ChangeList, DashboardCard,
                                      DashboardView, FindingList, FindingUpdate, FindingView, ImportRequest, ImportResult, CtiNotificationList, CtiNotificationUpdate,
                                      CtiNotificationView, OrgAdvisoryList, OrgAdvisoryView, RejectedRow, ThreatMatchList, ThreatMatchUpdate, ThreatMatchView, CtiTrendPoint,
                                      TrendsView, WatchCreate, WatchList, WatchUpdate, WatchView)



def _rule_error(e: ex.RuleError) -> ApiError:
    return ApiError(e.status, e.code, str(e))


def _off(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        return max(0, int(base64.urlsafe_b64decode(cursor.encode()).decode()))
    except Exception:  # noqa: BLE001
        raise ApiError(422, "invalid_cursor", "The cursor is not valid.") from None


def _next(offset: int, n: int, total: int) -> str | None:
    return base64.urlsafe_b64encode(str(offset + n).encode()).decode() if offset + n < total else None


def _lim(limit: int) -> int:
    return max(1, min(limit, 100))


def _audit(request: Request, p: Principal, action: str, resource: str, rid: str, details: dict | None = None) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type=resource, resource_id=rid,
                 request_id=request.state.request_id, ip=client_ip(request), details=details or {})


# ---------------------------------------------------------------- Overview
def _window(days: int) -> tuple[datetime, int]:
    d = days if days in (1, 7, 30) else 7
    return _now() - timedelta(days=d), d


@router.get("/overview/dashboard", response_model=DashboardView, summary="New CVEs, new KEV entries, open exposures and watchlist hits (intel:read)")
def dashboard(days: int = 7, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> DashboardView:
    since, d = _window(days)
    ex.refresh_priorities(conn)
    q = lambda sql, **a: conn.execute(text(sql), a).scalar_one()  # noqa: E731
    new_cves = q("SELECT count(*) FROM novrsoc.cti_cves WHERE state = 'published' AND published_at >= :s", s=since)
    new_kev = q("SELECT count(*) FROM novrsoc.cti_cves WHERE state = 'published' AND kev AND kev_added >= CAST(:s AS date)", s=since)
    connected = bool(q("SELECT count(*) FROM novrsoc.cti_finding_evidence"))
    open_x = q("SELECT count(*) FROM novrsoc.cti_findings WHERE status NOT IN ('resolved', 'false_positive')")
    hits = q("SELECT count(*) FROM novrsoc.cti_notifications WHERE user_id = :u AND NOT muted AND deliver_after <= now() AND created_at >= :s", u=p.user_id, s=since)
    iso = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    cards = [DashboardCard(key="new_cves", label="New CVEs", value=new_cves, link=f"/app/cti/vulnerabilities/all-cves?from={iso}"),
             DashboardCard(key="new_kev", label="New known-exploited entries", value=new_kev, link=f"/app/cti/vulnerabilities/known-exploited?from={iso}"),
             DashboardCard(key="open_exposures", label="Open exposures", value=open_x if connected else None, state="ok" if connected else "connect_source",
                           link="/app/cti/exposure/asset-matches"),
             DashboardCard(key="watchlist_hits", label="Watchlist hits", value=hits, link=f"/app/cti/watchlists/notifications?from={iso}")]
    m = _meta(conn, 0, None)
    return DashboardView(window_days=d, since=since, cards=cards, as_of=m["as_of"], source_health=m["source_health"], notices=m["notices"])


def _series(conn: Connection, start: datetime, days: int) -> list[CtiTrendPoint]:
    rows = conn.execute(text("""
        SELECT g.day::date AS day,
               (SELECT count(*) FROM novrsoc.cti_cves c WHERE c.state = 'published' AND c.published_at >= g.day AND c.published_at < g.day + interval '1 day') AS adds,
               EXISTS (SELECT 1 FROM novrsoc.cti_runs r WHERE r.status IN ('succeeded', 'unchanged') AND r.finished_at >= g.day AND r.finished_at < g.day + interval '1 day') AS covered,
               (SELECT count(DISTINCT e.finding_id) FROM novrsoc.cti_finding_evidence e WHERE e.kind = 'detected' AND e.observed_at >= g.day AND e.observed_at < g.day + interval '1 day') AS matches,
               EXISTS (SELECT 1 FROM novrsoc.cti_finding_evidence) AS tenant_has
          FROM generate_series(CAST(:s AS timestamptz), CAST(:s AS timestamptz) + make_interval(days => :n - 1), interval '1 day') g(day) ORDER BY g.day"""),
                        {"s": start, "n": days}).all()
    return [CtiTrendPoint(day=r.day, additions=r.adds if (r.covered or r.adds) else None, matches=r.matches if r.tenant_has else None) for r in rows]


@router.get("/overview/trends", response_model=TrendsView, summary="Additions by publication day and matches by observation day, against the preceding equal period (intel:read)")
def trends(days: int = 7, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> TrendsView:
    _, d = _window(days)
    today = _now().replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=d - 1)
    cur, prev = _series(conn, start, d), _series(conn, start - timedelta(days=d), d)
    tot = lambda pts: sum(x.additions or 0 for x in pts)  # noqa: E731
    return TrendsView(window_days=d, points=cur, previous=prev, additions_total=tot(cur), previous_additions_total=tot(prev), as_of=_now())


@router.get("/overview/latest-intelligence", response_model=ChangeList, summary="The published change log, filterable by source, entity type and time (intel:read)")
def latest(source: str | None = Query(None, pattern="^[a-z0-9_]{2,40}$"), entity_type: str | None = Query(None, pattern="^cve$"), frm: datetime | None = Query(None, alias="from"),
           to: datetime | None = None, cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> ChangeList:
    n, off = _lim(limit), _off(cursor)
    where = "s.rights = 'permitted' AND s.display_allowed"
    args: dict = {}
    for col, val, op in (("ch.source_key", source, "="), ("ch.entity_type", entity_type, "="), ("ch.at", frm, ">="), ("ch.at", to, "<")):
        if val:
            where += f" AND {col} {op} :v{len(args)}"
            args[f"v{len(args)}"] = val
    base = f"FROM novrsoc.cti_changes ch JOIN novrsoc.cti_sources s ON s.key = ch.source_key WHERE {where}"
    total = conn.execute(text(f"SELECT count(*) {base}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"SELECT ch.* {base} ORDER BY ch.at DESC, ch.id DESC LIMIT :n OFFSET :o"), {**args, "n": n, "o": off}).all()  # nosec B608
    return ChangeList(items=[ChangeItem(id=r.id, source=r.source_key, entity_type=r.entity_type, entity_id=r.entity_id, kind=r.kind, changed_fields=list(r.changed_fields), at=r.at) for r in rows],
                      **_meta(conn, total, _next(off, n, total)))


# ---------------------------------------------------------------- Threat Exposure
_F = """SELECT f.*, COALESCE(c.kev, false) AS kev,
               COALESCE((SELECT array_agg(DISTINCT e.source ORDER BY e.source) FROM novrsoc.cti_finding_evidence e WHERE e.finding_id = f.id), '{}') AS srcs
          FROM novrsoc.cti_findings f LEFT JOIN novrsoc.cti_cves c ON c.cve_id = f.cve_id"""


def _finding(conn: Connection, r, sev: dict) -> FindingView:
    s = sev.setdefault(r.cve_id, ex.severity_of(conn, r.cve_id))
    return FindingView(id=str(r.id), asset_id=str(r.asset_id) if r.asset_id else None, asset_ref=r.asset_ref, cve_id=r.cve_id, confidence=r.confidence, status=r.status,
                       priority=r.priority, priority_rule=r.priority_rule, severity=s, kev=r.kev, owner_label=r.owner_label, due_at=r.due_at, accepted_until=r.accepted_until,
                       reason=r.reason, verification_ref=r.verification_ref, revision=r.revision, first_observed_at=r.first_observed_at, last_observed_at=r.last_observed_at,
                       evidence_sources=list(r.srcs))


def _findings(conn: Connection, where: str, args: dict, cursor: str | None, limit: int) -> FindingList:
    ex.refresh_priorities(conn)
    n, off = _lim(limit), _off(cursor)
    total = conn.execute(text(f"SELECT count(*) FROM ({_F} WHERE {where}) x"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"{_F} WHERE {where} ORDER BY CASE f.priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 ELSE 4 END, f.last_observed_at DESC, f.id LIMIT :n OFFSET :o"),  # nosec B608
                        {**args, "n": n, "o": off}).all()
    sev: dict = {}
    connected = bool(conn.execute(text("SELECT count(*) FROM novrsoc.cti_finding_evidence")).scalar_one())
    return FindingList(items=[_finding(conn, r, sev) for r in rows], sources_connected=connected, **_meta(conn, total, _next(off, n, total)))


@router.get("/exposure/asset-matches", response_model=FindingList, summary="Findings grouped by asset and CVE, with scanner evidence and the rule behind each priority (intel:read)")
def asset_matches(q: str | None = Query(None, max_length=100), status: str | None = Query(None, pattern="^(open|triage|in_progress|pending_verification|resolved|false_positive|accepted_risk)$"),
                  priority: str | None = Query(None, pattern="^(P1|P2|P3|review)$"), cursor: str | None = None, limit: int = 25,
                  p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> FindingList:
    where, args = "true", {}
    if q:
        where += " AND (f.cve_id ILIKE :q OR f.asset_ref ILIKE :q)"
        args["q"] = "%" + q.replace("%", "").replace("_", "")[:100] + "%"
    if status:
        where += " AND f.status = :st"
        args["st"] = status
    if priority:
        where += " AND f.priority = :pr"
        args["pr"] = priority
    return _findings(conn, where, args, cursor, limit)


@router.get("/exposure/remediation", response_model=FindingList, summary="Work items: findings with an owner, due date or active status (intel:read)")
def remediation(cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> FindingList:
    return _findings(conn, "f.status IN ('triage', 'in_progress', 'pending_verification', 'accepted_risk') OR f.owner_label <> '' OR f.due_at IS NOT NULL", {}, cursor, limit)


@router.patch("/exposure/{finding_id}", response_model=FindingView, summary="Assign, move or verify a finding; requires If-Match with the loaded revision (intel:manage)")
def update_finding(body: FindingUpdate, request: Request, finding_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), if_match: str | None = Header(None),
                   p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> FindingView:
    if if_match is None:
        raise ApiError(428, "if_match_required", "Send the finding's revision in the If-Match header.")
    try:
        rev = int(if_match.strip('"'))
    except ValueError:
        raise ApiError(422, "invalid_if_match", "If-Match must be the revision number.") from None
    try:
        ex.transition(conn, finding_id, rev, p.email, status=body.status, owner_label=body.owner_label, due_at=body.due_at, reason=body.reason,
                      verification_ref=body.verification_ref, accepted_until=body.accepted_until)
    except ex.RuleError as e:
        raise _rule_error(e) from None
    _audit(request, p, "CTI_EXPOSURE_UPDATED", "cti_finding", finding_id, {"status": body.status})
    ex.refresh_priorities(conn)
    return _finding(conn, conn.execute(text(f"{_F} WHERE f.id = :i"), {"i": finding_id}).one(), {})  # nosec B608


@router.post("/imports", response_model=ImportResult, status_code=202, summary="Private CSV of customer-owned findings: validate, preview, then import (intel:manage)")
def import_findings(body: ImportRequest, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> ImportResult:
    try:
        if body.preview:
            ok, bad = ex.parse_csv(body.content)
            return ImportResult(status="preview", accepted=len(ok), rejected=len(bad), rejected_rows=[RejectedRow(**b) for b in bad[:100]])
        r = ex.import_csv(conn, external_batch_id=body.external_batch_id, content=body.content, actor=p.email, skip_invalid=body.skip_invalid)
    except ex.RuleError as e:
        raise _rule_error(e) from None
    _audit(request, p, "CTI_IMPORT", "cti_import", r["job_id"], {"accepted": r["accepted"], "rejected": r["rejected"]})
    return ImportResult(job_id=r["job_id"], status=r["status"], accepted=r["accepted"], rejected=r["rejected"], replayed=r["replayed"])


@router.get("/jobs/{job_id}", response_model=ImportResult, summary="Status and safe errors of an import (intel:manage)")
def job(job_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> ImportResult:
    r = conn.execute(text("SELECT * FROM novrsoc.cti_import_batches WHERE id = :i"), {"i": job_id}).first()
    if r is None:
        raise not_found("Job not found")
    return ImportResult(job_id=str(r.id), status=r.status, accepted=r.accepted, rejected=r.rejected, rejected_rows=[RejectedRow(**e) for e in r.errors])


@router.post("/exposure/sync", response_model=ImportResult, status_code=202, summary="Import findings of completed assessments (intel:manage)")
def sync_assessments(request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> ImportResult:
    n = ex.sync_assessments(conn)
    _audit(request, p, "CTI_ASSESSMENT_SYNC", "cti_import", "assessments", {"observations": n})
    return ImportResult(status="complete", accepted=n, rejected=0)


# ---------------------------------------------------------------- Advisories
def _advisory(conn: Connection, r) -> CtiAdvisoryView:
    refs = [x["url"] for x in conn.execute(text("""SELECT jsonb_array_elements(cs.refs) AS j FROM novrsoc.cti_cve_sources cs JOIN novrsoc.cti_sources s ON s.key = cs.source_key
                                                   AND s.rights = 'permitted' AND s.display_allowed WHERE cs.cve_id = :c"""), {"c": r.subject_id}).scalars() if isinstance(x, dict) and "url" in x][:20] \
        if False else [j.get("url", "") for (j,) in conn.execute(text("""SELECT jsonb_array_elements(cs.refs) FROM novrsoc.cti_cve_sources cs JOIN novrsoc.cti_sources s ON s.key = cs.source_key
                                   AND s.rights = 'permitted' AND s.display_allowed WHERE cs.cve_id = :c LIMIT 20"""), {"c": r.subject_id})]
    return CtiAdvisoryView(id=str(r.id), subject_id=r.subject_id, revision=r.revision, status=r.status, title=r.title, impact=r.impact, action=r.action, mitigation=r.mitigation,
                        recommended_owner=r.recommended_owner, urgency=r.urgency, urgency_reason=r.urgency_reason, evidence_strength=r.evidence_strength, external_references=refs,
                        published_at=r.published_at, retracted_at=r.retracted_at, retraction_reason=r.retraction_reason, created_by=r.created_label, reviewed_by=r.reviewed_label)


def _adv_list(conn: Connection, where: str, args: dict, cursor: str | None, limit: int) -> CtiAdvisoryList:
    n, off = _lim(limit), _off(cursor)
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.cti_advisories a WHERE {where}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"SELECT a.* FROM novrsoc.cti_advisories a WHERE {where} ORDER BY COALESCE(a.published_at, a.created_at) DESC, a.id LIMIT :n OFFSET :o"), {**args, "n": n, "o": off}).all()  # nosec B608
    return CtiAdvisoryList(items=[_advisory(conn, r) for r in rows], **_meta(conn, total, _next(off, n, total)))


@router.get("/advisories/latest", response_model=CtiAdvisoryList, summary="Published advisories (drafts are never shown) (intel:read)")
def advisories_latest(cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CtiAdvisoryList:
    return _adv_list(conn, "a.status = 'published'", {}, cursor, limit)


@router.get("/advisories/critical", response_model=CtiAdvisoryList, summary="Published advisories with reviewed urgency critical or high (intel:read)")
def advisories_critical(urgency: str = Query("critical", pattern="^(critical|high)$"), cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
                        conn: Connection = Depends(request_connection)) -> CtiAdvisoryList:
    return _adv_list(conn, "a.status = 'published' AND a.urgency = :u", {"u": urgency}, cursor, limit)


@router.get("/advisories/drafts", response_model=CtiAdvisoryList, summary="Drafts awaiting review (intel:manage)")
def advisories_drafts(cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> CtiAdvisoryList:
    return _adv_list(conn, "a.status = 'draft'", {}, cursor, limit)


@router.get("/advisories/my-organisation", response_model=OrgAdvisoryList, summary="Published advisories that affect this organization's assets (intel:read)")
def advisories_mine(cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> OrgAdvisoryList:
    n, off = _lim(limit), _off(cursor)
    base = """FROM novrsoc.cti_advisories a WHERE a.status IN ('published', 'retracted') AND (
                EXISTS (SELECT 1 FROM novrsoc.cti_findings f WHERE f.cve_id = a.subject_id)
             OR EXISTS (SELECT 1 FROM novrsoc.cti_advisory_acks k WHERE k.advisory_id = a.id))"""
    total = conn.execute(text(f"SELECT count(*) {base}")).scalar_one()  # nosec B608
    out = []
    for a in conn.execute(text(f"SELECT a.* {base} ORDER BY COALESCE(a.published_at, a.created_at) DESC, a.id LIMIT :n OFFSET :o"), {"n": n, "o": off}).all():  # nosec B608
        f = conn.execute(text("""SELECT count(DISTINCT asset_ref) AS assets, count(*) FILTER (WHERE status NOT IN ('resolved', 'false_positive')) AS open,
                                        count(*) FILTER (WHERE status = 'pending_verification') AS pend, count(*) AS total, count(*) FILTER (WHERE status = 'resolved') AS res
                                   FROM novrsoc.cti_findings WHERE cve_id = :c"""), {"c": a.subject_id}).one()
        k = conn.execute(text("SELECT * FROM novrsoc.cti_advisory_acks WHERE advisory_id = :a"), {"a": a.id}).first()
        out.append(OrgAdvisoryView(advisory=_advisory(conn, a), affected_assets=f.assets, open_findings=f.open,
                                   verification_status="verified" if f.total and f.res == f.total else "pending_verification" if f.pend else "none",
                                   acknowledged_by=k.acknowledged_by if k else "", acknowledged_at=k.acknowledged_at if k else None, assignee=k.assignee_label if k else "",
                                   due_at=k.due_at if k else None, retracted_after_receipt=bool(k and k.flagged_retracted)))
    return OrgAdvisoryList(items=out, **_meta(conn, total, _next(off, n, total)))


@router.post("/advisories", response_model=CtiAdvisoryView, status_code=201, summary="Draft an advisory for a CVE (intel:manage)")
def advisory_create(body: AdvisoryCreate, request: Request, p: Principal = Depends(require("intel:manage")), conn: Connection = Depends(request_connection)) -> CtiAdvisoryView:
    try:
        aid = wf.create_draft(conn, user_id=p.user_id, label=p.email, subject_id=body.subject_id, evidence_ids=body.evidence_ids, impact=body.impact, action=body.action, title=body.title,
                              urgency=body.urgency, urgency_reason=body.urgency_reason, mitigation=body.mitigation, recommended_owner=body.recommended_owner)
    except ex.RuleError as e:
        raise _rule_error(e) from None
    _audit(request, p, "CTI_ADVISORY_DRAFTED", "cti_advisory", aid)
    return _advisory(conn, conn.execute(text("SELECT * FROM novrsoc.cti_advisories WHERE id = :a"), {"a": aid}).one())


def _mutate(request: Request, p: Principal, conn: Connection, advisory_id: str, action: str, fn) -> CtiAdvisoryView:
    try:
        fn()
    except ex.RuleError as e:
        raise _rule_error(e) from None
    _audit(request, p, action, "cti_advisory", advisory_id)
    return _advisory(conn, conn.execute(text("SELECT * FROM novrsoc.cti_advisories WHERE id = :a"), {"a": advisory_id}).one())


@router.patch("/advisories/{advisory_id}", response_model=CtiAdvisoryView, summary="Edit a draft (intel:manage)")
def advisory_edit(body: AdvisoryEdit, request: Request, advisory_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:manage")),
                  conn: Connection = Depends(request_connection)) -> CtiAdvisoryView:
    return _mutate(request, p, conn, advisory_id, "CTI_ADVISORY_EDITED", lambda: wf.edit_draft(conn, advisory_id, p.email, body.model_dump()))


@router.post("/advisories/{advisory_id}/publish", response_model=CtiAdvisoryView, summary="Publish a draft; the reviewer must not be its author (intel:manage)")
def advisory_publish(request: Request, advisory_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:manage")),
                     conn: Connection = Depends(request_connection)) -> CtiAdvisoryView:
    return _mutate(request, p, conn, advisory_id, "CTI_ADVISORY_PUBLISHED", lambda: wf.publish(conn, advisory_id, p.user_id, p.email))


@router.post("/advisories/{advisory_id}/retract", response_model=CtiAdvisoryView, summary="Retract a published advisory; recipients are flagged (intel:manage)")
def advisory_retract(body: AdvisoryRetract, request: Request, advisory_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:manage")),
                     conn: Connection = Depends(request_connection)) -> CtiAdvisoryView:
    return _mutate(request, p, conn, advisory_id, "CTI_ADVISORY_RETRACTED", lambda: wf.retract(conn, advisory_id, p.user_id, p.email, body.reason))


@router.post("/advisories/{advisory_id}/acknowledge", response_model=OrgAdvisoryList, summary="Acknowledge a published advisory for this organization; optionally assign and set a due date (intel:manage)")
def advisory_ack(body: AdvisoryAck, request: Request, advisory_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:manage")),
                 conn: Connection = Depends(request_connection)) -> OrgAdvisoryList:
    a = conn.execute(text("SELECT status FROM novrsoc.cti_advisories WHERE id = :a"), {"a": advisory_id}).first()
    if a is None or a.status == "draft":
        raise not_found("Advisory not found")                    # a draft is invisible to customers
    conn.execute(text("""INSERT INTO novrsoc.cti_advisory_acks (org_id, advisory_id, acknowledged_by, acknowledged_at, assignee_label, due_at)
                         VALUES (novrsoc.app_org(), :a, :u, now(), :l, :d)
                         ON CONFLICT (org_id, advisory_id) DO UPDATE SET acknowledged_by = EXCLUDED.acknowledged_by, acknowledged_at = now(), assignee_label = EXCLUDED.assignee_label, due_at = EXCLUDED.due_at"""),
                 {"a": advisory_id, "u": p.email, "l": body.assignee, "d": body.due_at})
    _audit(request, p, "CTI_ADVISORY_ACKNOWLEDGED", "cti_advisory", advisory_id)
    return advisories_mine(None, 25, p, conn)


# ---------------------------------------------------------------- Watchlists
def _watch(r) -> WatchView:
    return WatchView(id=str(r.id), entity_type=r.entity_type, entity_id=r.entity_id, events=list(r.events), min_priority=r.min_priority, frequency=r.frequency, paused=r.paused)


@router.get("/watchlists/monitored-entities", response_model=WatchList, summary="Your watches (intel:read)")
def watches(p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> WatchList:
    rows = conn.execute(text("SELECT * FROM novrsoc.cti_watches WHERE user_id = :u ORDER BY created_at DESC"), {"u": p.user_id}).all()
    return WatchList(items=[_watch(r) for r in rows], **_meta(conn, len(rows), None))


@router.post("/watchlists", response_model=WatchView, status_code=201, summary="Follow a CVE, vendor or product (intel:read; personal)")
def watch_create(body: WatchCreate, request: Request, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> WatchView:
    eid = body.entity_id.strip()
    if body.entity_type == "cve":
        eid = eid.upper()
        if not conn.execute(text("SELECT 1 FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": eid}).first():
            raise not_found("CVE not found")
    elif not conn.execute(text("SELECT 1 FROM novrsoc.cti_cve_affected WHERE lower(vendor) = lower(:v) OR lower(vendor || '/' || product) = lower(:v) LIMIT 1"), {"v": eid}).first():
        raise not_found("Nothing is known by that name")
    r = conn.execute(text("""INSERT INTO novrsoc.cti_watches (org_id, user_id, entity_type, entity_id, events, min_priority, frequency)
                             VALUES (novrsoc.app_org(), :u, :t, :e, :ev, :m, :f)
                             ON CONFLICT (org_id, user_id, entity_type, entity_id) DO UPDATE SET events = EXCLUDED.events, min_priority = EXCLUDED.min_priority,
                               frequency = EXCLUDED.frequency, updated_at = now() RETURNING *"""),
                     {"u": p.user_id, "t": body.entity_type, "e": eid, "ev": body.events, "m": body.min_priority, "f": body.frequency}).one()
    _audit(request, p, "CTI_WATCH_SET", "cti_watch", str(r.id), {"entity": f"{body.entity_type}:{eid}"})
    return _watch(r)


@router.patch("/watchlists/{watch_id}", response_model=WatchView, summary="Edit or pause one of your watches (intel:read; personal)")
def watch_update(body: WatchUpdate, request: Request, watch_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:read")),
                 conn: Connection = Depends(request_connection)) -> WatchView:
    ch = {k: v for k, v in body.model_dump().items() if v is not None}
    if ch:
        sets = ", ".join(f"{k} = :{k}" for k in ch)
        n = conn.execute(text(f"UPDATE novrsoc.cti_watches SET {sets}, updated_at = now() WHERE id = :i AND user_id = :u"), {**ch, "i": watch_id, "u": p.user_id}).rowcount  # nosec B608
        if not n:
            raise not_found("Watch not found")
    r = conn.execute(text("SELECT * FROM novrsoc.cti_watches WHERE id = :i AND user_id = :u"), {"i": watch_id, "u": p.user_id}).first()
    if r is None:
        raise not_found("Watch not found")
    _audit(request, p, "CTI_WATCH_UPDATED", "cti_watch", watch_id, ch)
    return _watch(r)


@router.delete("/watchlists/{watch_id}", status_code=204, summary="Stop following (intel:read; personal)")
def watch_delete(watch_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> None:
    conn.execute(text("DELETE FROM novrsoc.cti_watches WHERE id = :i AND user_id = :u"), {"i": watch_id, "u": p.user_id})


@router.get("/watchlists/notifications", response_model=CtiNotificationList, summary="Your inbox of watch notifications (intel:read)")
def notifications(frm: datetime | None = Query(None, alias="from"), cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
                  conn: Connection = Depends(request_connection)) -> CtiNotificationList:
    wf.dispatch(conn)                                              # queue after commit happened: committed changes only, access rechecked inside
    n, off = _lim(limit), _off(cursor)
    where = "n.user_id = :u AND n.deliver_after <= now() AND NOT n.muted" + (" AND n.created_at >= :f" if frm else "")
    args: dict = {"u": p.user_id, **({"f": frm} if frm else {})}
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.cti_notifications n WHERE {where}"), args).scalar_one()  # nosec B608
    rows = conn.execute(text(f"""SELECT n.*, w.entity_type, w.entity_id FROM novrsoc.cti_notifications n JOIN novrsoc.cti_watches w ON w.id = n.watch_id
                                 WHERE {where} ORDER BY n.created_at DESC, n.id LIMIT :n OFFSET :o"""), {**args, "n": n, "o": off}).all()  # nosec B608
    fails = conn.execute(text("SELECT count(*) FROM novrsoc.cti_notifications WHERE user_id = :u AND delivery = 'failed' AND created_at > now() - interval '7 days'"), {"u": p.user_id}).scalar_one()
    return CtiNotificationList(items=[CtiNotificationView(id=str(r.id), watch_id=str(r.watch_id), entity_type=r.entity_type, entity_id=r.entity_id, summary=r.summary, created_at=r.created_at,
                                                    delivery=r.delivery, acknowledged=r.acknowledged_at is not None, muted=r.muted,
                                                    open_link=f"/app/cti/vulnerabilities/all-cves/{r.entity_id}" if r.entity_type == "cve" else "/app/cti/vulnerabilities/all-cves")
                              for r in rows], recent_failures=fails, **_meta(conn, total, _next(off, n, total)))


@router.patch("/watchlists/notifications/{notification_id}", response_model=CtiNotificationView, summary="Acknowledge or mute a notification (intel:read; personal)")
def notification_update(body: CtiNotificationUpdate, notification_id: str = Path(..., pattern=r"^[0-9a-fA-F-]{36}$"), p: Principal = Depends(require("intel:read")),
                        conn: Connection = Depends(request_connection)) -> CtiNotificationView:
    if body.acknowledged:
        conn.execute(text("UPDATE novrsoc.cti_notifications SET acknowledged_at = COALESCE(acknowledged_at, now()) WHERE id = :i AND user_id = :u"), {"i": notification_id, "u": p.user_id})
    if body.muted is not None:
        conn.execute(text("UPDATE novrsoc.cti_notifications SET muted = :m WHERE id = :i AND user_id = :u"), {"m": body.muted, "i": notification_id, "u": p.user_id})
    r = conn.execute(text("""SELECT n.*, w.entity_type, w.entity_id FROM novrsoc.cti_notifications n JOIN novrsoc.cti_watches w ON w.id = n.watch_id
                             WHERE n.id = :i AND n.user_id = :u"""), {"i": notification_id, "u": p.user_id}).first()
    if r is None:
        raise not_found("Notification not found")
    return CtiNotificationView(id=str(r.id), watch_id=str(r.watch_id), entity_type=r.entity_type, entity_id=r.entity_id, summary=r.summary, created_at=r.created_at, delivery=r.delivery,
                            acknowledged=r.acknowledged_at is not None, muted=r.muted, open_link=f"/app/cti/vulnerabilities/all-cves/{r.entity_id}")
