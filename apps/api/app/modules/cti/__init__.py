"""Cyber Threat Intelligence API (prefix /api/v1/cti): public intelligence is global; nothing here reads or writes tenant data.

Milestone 1 (this module): Vulnerability Intelligence (all CVEs, known exploited, vendors, products, entity detail) and the source administration
tabs (feed health, connections, licences). List queries follow the plan: q, source, severity, from, to, cursor, limit (default 25, maximum 100), sorted by
modified_at descending then id, and return items, total, next_cursor, as_of and source_health. Rights default to denied: a source whose rights are not
`permitted` or whose display right is off contributes nothing to a response.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Path, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.cti import (ConnectionItem, ConnectionList, ConnectionUpdate, CveAffected, CveDetail, CveItem, CveList, CveStatement, CvssScore,
                                      EntityView, EvidenceView, FeedHealthItem, FeedHealthList, KevItem, KevList, LicenceItem, LicenceList, ProductItem,
                                      ProductList, SourceHealthBrief, VendorItem, VendorList)

MODULE = ModuleInfo(name="cti", workstream="G", prefix="/api/v1/cti", summary="Cyber Threat Intelligence: public vulnerability intelligence, source health and licences")
router = APIRouter(prefix="/api/v1/cti", tags=["cti"], responses=ERRORS)

# One policy: every public read shows only sources that are permitted AND allowed to be displayed.
SHOWN = "(s.rights = 'permitted' AND s.display_allowed)"
STALE_AFTER_MISSED = 2

# Best score: CVSS 3.x/4.0 when any source has one, else 2.0; severity is derived from it, `unscored` when absent.
_SCORE = f"""(SELECT COALESCE(max(CASE WHEN left(e->>'version', 1) IN ('3', '4') THEN (e->>'score')::numeric END), max((e->>'score')::numeric))
               FROM novrsoc.cti_cve_sources cs JOIN novrsoc.cti_sources s ON s.key = cs.source_key AND {SHOWN}, jsonb_array_elements(cs.cvss) e
              WHERE cs.cve_id = c.cve_id)"""  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter
_SEVERITY = "CASE WHEN sc IS NULL THEN 'unscored' WHEN sc >= 9 THEN 'critical' WHEN sc >= 7 THEN 'high' WHEN sc >= 4 THEN 'medium' WHEN sc > 0 THEN 'low' ELSE 'none' END"
_SOURCES = f"""(SELECT COALESCE(array_agg(DISTINCT cs.source_key ORDER BY cs.source_key), '{{}}') FROM novrsoc.cti_cve_sources cs
                JOIN novrsoc.cti_sources s ON s.key = cs.source_key AND {SHOWN} WHERE cs.cve_id = c.cve_id)"""  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _enc(*parts) -> str:
    return base64.urlsafe_b64encode("|".join(str(p) for p in parts).encode()).decode()


def _dec(cursor: str | None, n: int) -> list[str] | None:
    if not cursor:
        return None
    try:
        parts = base64.urlsafe_b64decode(cursor.encode()).decode().split("|")
    except Exception:  # noqa: BLE001
        raise ApiError(422, "invalid_cursor", "The cursor is not valid.") from None
    if len(parts) != n:
        raise ApiError(422, "invalid_cursor", "The cursor is not valid.")
    return parts


def source_state(row, now: datetime | None = None) -> str:
    """healthy | stale (two missed checks) | failed (last attempt failed) | disabled | gated (rights not permitted)."""
    now = now or _now()
    if row.rights != "permitted":
        return "gated"
    if not row.enabled:
        return "disabled"
    if row.consecutive_failures:
        return "failed"
    due = timedelta(minutes=row.poll_interval_minutes * (STALE_AFTER_MISSED + 1))
    if row.last_success_at is None or now - row.last_success_at > due:
        return "stale"
    return "healthy"


def _meta(conn: Connection, total: int, next_cursor: str | None) -> dict:
    rows = conn.execute(text("SELECT * FROM novrsoc.cti_sources ORDER BY key")).all()
    now = _now()
    return {"total": total, "next_cursor": next_cursor, "as_of": now,
            "source_health": [SourceHealthBrief(key=r.key, title=r.title, state=source_state(r, now), last_success_at=r.last_success_at) for r in rows],
            "notices": [r.attribution for r in rows if r.attribution and r.rights == "permitted" and r.display_allowed]}


def _page_args(limit: int) -> int:
    return max(1, min(limit, 100))


def _cve_filters(q, source, severity, vendor, frm, to, kev) -> tuple[str, dict]:
    where, args = ["c.state = 'published'"], {}
    if q:
        where.append("(c.cve_id ILIKE :q OR c.title ILIKE :q OR c.description ILIKE :q)")
        args["q"] = "%" + q.replace("%", "").replace("_", "")[:100] + "%"
    if source:
        where.append("EXISTS (SELECT 1 FROM novrsoc.cti_cve_sources cs WHERE cs.cve_id = c.cve_id AND cs.source_key = :src)")
        args["src"] = source
    if vendor:
        where.append("EXISTS (SELECT 1 FROM novrsoc.cti_cve_affected a WHERE a.cve_id = c.cve_id AND lower(a.vendor) = lower(:vendor))")
        args["vendor"] = vendor
    if frm:
        where.append("c.published_at >= :frm")
        args["frm"] = frm
    if to:
        where.append("c.published_at < :to")                     # UTC half-open window
        args["to"] = to
    if kev is not None:
        where.append("c.kev = :kev")
        args["kev"] = kev
    return " AND ".join(where), args


def _cve_rows(conn: Connection, where: str, args: dict, severity: str | None, cursor: str | None, limit: int, order_kev: bool = False):
    after = _dec(cursor, 2)
    keyset = ""
    if after:
        key = "c.kev_added" if order_kev else "c.modified_at"
        keyset = f" AND (({key}, c.cve_id) < (CAST(:k1 AS {'date' if order_kev else 'timestamptz'}), :k2))" if after[0] != "" else ""
        args = {**args, "k1": after[0], "k2": after[1]}
    sev = " AND sev = :sev" if severity else ""
    if severity:
        args = {**args, "sev": severity}
    order = "kev_added DESC NULLS LAST, cve_id DESC" if order_kev else "modified_at DESC NULLS LAST, cve_id DESC"
    base = f"""SELECT * FROM (SELECT c.*, {_SCORE} AS sc, {_SOURCES} AS srcs FROM novrsoc.cti_cves c WHERE {where}{keyset}) x,
                 LATERAL (SELECT {_SEVERITY} AS sev) y"""  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter
    rows = conn.execute(text(f"SELECT * FROM ({base}) z WHERE true{sev} ORDER BY {order} LIMIT :lim"), {**args, "lim": limit + 1}).mappings().all()  # nosec B608
    total = conn.execute(text(f"SELECT count(*) FROM (SELECT c.*, {_SCORE} AS sc FROM novrsoc.cti_cves c WHERE {where}) x, LATERAL (SELECT {_SEVERITY} AS sev) y WHERE true{sev}"),  # nosec B608
                         {k: v for k, v in args.items() if k not in ("k1", "k2")}).scalar_one()
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1]
        nxt = _enc((last["kev_added"] if order_kev else last["modified_at"]) or "", last["cve_id"])
    return rows, total, nxt


def _item(r) -> dict:
    return dict(cve_id=r["cve_id"], title=r["title"], state=r["state"], severity=r["sev"], score=float(r["sc"]) if r["sc"] is not None else None, kev=r["kev"],
                published_at=r["published_at"], modified_at=r["modified_at"], sources=list(r["srcs"]))


# ---------------------------------------------------------------- Vulnerability Intelligence
@router.get("/vulnerabilities/all-cves", response_model=CveList, summary="All CVEs from the CVE Program and NVD (intel:read)")
def all_cves(q: str | None = Query(None, max_length=100), source: str | None = Query(None, pattern="^[a-z0-9_]{2,40}$"),
             severity: str | None = Query(None, pattern="^(unscored|none|low|medium|high|critical)$"), vendor: str | None = Query(None, max_length=200),
             frm: datetime | None = Query(None, alias="from"), to: datetime | None = Query(None), cursor: str | None = None, limit: int = 25,
             p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CveList:
    where, args = _cve_filters(q, source, severity, vendor, frm, to, None)
    rows, total, nxt = _cve_rows(conn, where, args, severity, cursor, _page_args(limit))
    return CveList(items=[CveItem(**_item(r)) for r in rows], **_meta(conn, total, nxt))


@router.get("/vulnerabilities/known-exploited", response_model=KevList, summary="Known exploited vulnerabilities from the KEV fields (intel:read)")
def known_exploited(q: str | None = Query(None, max_length=100), severity: str | None = Query(None, pattern="^(unscored|none|low|medium|high|critical)$"),
                    vendor: str | None = Query(None, max_length=200), frm: datetime | None = Query(None, alias="from"), to: datetime | None = Query(None),
                    cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
                    conn: Connection = Depends(request_connection)) -> KevList:
    where, args = _cve_filters(q, None, severity, vendor, frm, to, True)
    rows, total, nxt = _cve_rows(conn, where, args, severity, cursor, _page_args(limit), order_kev=True)
    return KevList(items=[KevItem(**_item(r), kev_added=r["kev_added"], kev_due=r["kev_due"], kev_action=r["kev_action"]) for r in rows], **_meta(conn, total, nxt))


@router.get("/vulnerabilities/vendors", response_model=VendorList, summary="Vendors with their distinct CVE counts (intel:read)")
def vendors(q: str | None = Query(None, max_length=100), cursor: str | None = None, limit: int = 25, p: Principal = Depends(require("intel:read")),
            conn: Connection = Depends(request_connection)) -> VendorList:
    n = _page_args(limit)
    after = _dec(cursor, 1)
    flt = "AND lower(a.vendor) LIKE lower(:q)" if q else ""
    args = {"q": "%" + (q or "").replace("%", "").replace("_", "") + "%", "lim": n + 1, "after": after[0] if after else ""}
    base = f"""SELECT lower(a.vendor) AS vkey, min(a.vendor) AS vendor, count(DISTINCT lower(a.product)) AS products, count(DISTINCT a.cve_id) AS cves
                 FROM novrsoc.cti_cve_affected a JOIN novrsoc.cti_cves c ON c.cve_id = a.cve_id AND c.state = 'published'
                 JOIN novrsoc.cti_sources s ON s.key = a.source_key AND {SHOWN}
                WHERE a.status = 'affected' {flt} GROUP BY lower(a.vendor)"""  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter
    rows = conn.execute(text(f"SELECT * FROM ({base}) v WHERE vkey > :after ORDER BY vkey LIMIT :lim"), args).all()  # nosec B608
    total = conn.execute(text(f"SELECT count(*) FROM ({base}) v"), args).scalar_one()  # nosec B608
    nxt = _enc(rows[n - 1].vkey) if len(rows) > n else None
    return VendorList(items=[VendorItem(vendor=r.vendor, products=r.products, cves=r.cves) for r in rows[:n]], **_meta(conn, total, nxt))


@router.get("/vulnerabilities/products", response_model=ProductList, summary="Products with affected and excluded versions (intel:read)")
def products(q: str | None = Query(None, max_length=100), vendor: str | None = Query(None, max_length=200), cursor: str | None = None, limit: int = 25,
             p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> ProductList:
    n = _page_args(limit)
    after = _dec(cursor, 1)
    flt = ""
    args: dict = {"lim": n + 1, "after": after[0] if after else ""}
    if q:
        flt += " AND lower(a.product) LIKE lower(:q)"
        args["q"] = "%" + q.replace("%", "").replace("_", "") + "%"
    if vendor:
        flt += " AND lower(a.vendor) = lower(:vendor)"
        args["vendor"] = vendor
    ver = "COALESCE(NULLIF(a.version_exact, ''), NULLIF(concat_ws(' to ', NULLIF(a.version_start, ''), NULLIF(a.version_end, '')), ''))"
    base = f"""SELECT lower(a.vendor) || '/' || lower(a.product) AS pkey, min(a.vendor) AS vendor, min(a.product) AS product, count(DISTINCT a.cve_id) AS cves,
                      COALESCE(array_agg(DISTINCT {ver}) FILTER (WHERE a.status = 'affected' AND {ver} IS NOT NULL), '{{}}') AS affected,
                      COALESCE(array_agg(DISTINCT {ver}) FILTER (WHERE a.status = 'unaffected' AND {ver} IS NOT NULL), '{{}}') AS excluded,
                      count(*) FILTER (WHERE NOT a.complete) AS incomplete
                 FROM novrsoc.cti_cve_affected a JOIN novrsoc.cti_cves c ON c.cve_id = a.cve_id AND c.state = 'published'
                 JOIN novrsoc.cti_sources s ON s.key = a.source_key AND {SHOWN} WHERE true {flt} GROUP BY lower(a.vendor), lower(a.product)"""  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter
    rows = conn.execute(text(f"SELECT * FROM ({base}) v WHERE pkey > :after ORDER BY pkey LIMIT :lim"), args).all()  # nosec B608
    total = conn.execute(text(f"SELECT count(*) FROM ({base}) v"), args).scalar_one()  # nosec B608
    nxt = _enc(rows[n - 1].pkey) if len(rows) > n else None
    return ProductList(items=[ProductItem(vendor=r.vendor, product=r.product, cves=r.cves, affected_versions=sorted(r.affected)[:20], excluded_versions=sorted(r.excluded)[:20],
                                          incomplete_matches=r.incomplete) for r in rows[:n]], **_meta(conn, total, nxt))


def _cve_detail(conn: Connection, cve_id: str) -> CveDetail:
    row = conn.execute(text(f"SELECT * FROM (SELECT c.*, {_SCORE} AS sc, {_SOURCES} AS srcs FROM novrsoc.cti_cves c WHERE c.cve_id = :c) x, LATERAL (SELECT {_SEVERITY} AS sev) y"),  # nosec B608
                       {"c": cve_id}).mappings().first()
    if row is None:
        raise not_found("CVE not found")
    stm = conn.execute(text(f"""SELECT cs.*, s.url AS surl, r.observed_at AS rev_at FROM novrsoc.cti_cve_sources cs JOIN novrsoc.cti_sources s ON s.key = cs.source_key AND {SHOWN}
                                LEFT JOIN novrsoc.cti_revisions r ON r.id = cs.revision_id WHERE cs.cve_id = :c ORDER BY cs.source_key"""), {"c": cve_id}).mappings().all()  # nosec B608
    aff = conn.execute(text(f"""SELECT a.* FROM novrsoc.cti_cve_affected a JOIN novrsoc.cti_sources s ON s.key = a.source_key AND {SHOWN}
                                WHERE a.cve_id = :c ORDER BY a.source_key, a.vendor, a.product, a.version_start"""), {"c": cve_id}).mappings().all()  # nosec B608
    notes = [r.attribution for r in conn.execute(text(f"SELECT s.attribution FROM novrsoc.cti_sources s WHERE {SHOWN} AND s.key = ANY(:k) AND s.attribution <> ''"), {"k": list(row["srcs"])})]  # nosec B608
    return CveDetail(**_item(row), description=row["description"], kev_added=row["kev_added"], kev_due=row["kev_due"], kev_action=row["kev_action"],
                     kev_due_label="External deadline published by CISA; separate from any internal target." if row["kev"] and row["kev_due"] else "",
                     statements=[CveStatement(source=s["source_key"], cvss=[CvssScore(source=s["source_key"], **{k: v for k, v in c.items() if k in ("version", "score", "vector", "severity", "scorer")}) for c in s["cvss"]],
                                              weaknesses=list(s["weaknesses"]), references=[r.get("url", "") for r in s["refs"]], published_at=s["source_published_at"],
                                              modified_at=s["source_modified_at"], revision_observed_at=s["rev_at"]) for s in stm],
                     affected=[CveAffected(source=a["source_key"], vendor=a["vendor"], product=a["product"], cpe=a["cpe"], version_start=a["version_start"], version_end=a["version_end"],
                                           version_exact=a["version_exact"], status=a["status"], review=not a["complete"]) for a in aff],
                     attribution=notes)


@router.get("/vulnerabilities/all-cves/{cve_id}", response_model=CveDetail, summary="One CVE with source-specific CVSS, weaknesses, affected ranges and references (intel:read)")
def cve_detail(cve_id: str = Path(..., pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$"), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> CveDetail:
    return _cve_detail(conn, cve_id)


@router.get("/entities/{entity_id}", response_model=EntityView, summary="One intelligence entity with attributes, relationships and evidence (intel:read)")
def entity(entity_id: str = Path(..., pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$"), p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> EntityView:
    d = _cve_detail(conn, entity_id)
    ev = [EvidenceView(publisher=s.source, original_url=u, revision=None, observed_at=s.revision_observed_at)
          for s in d.statements for u in [conn.execute(text("SELECT url FROM novrsoc.cti_sources WHERE key = :k"), {"k": s.source}).scalar_one()]]
    age = _now() - d.modified_at if d.modified_at else None
    return EntityView(id=d.cve_id, type="cve", label=d.cve_id,
                      attributes={"title": d.title, "description": d.description, "severity": d.severity, "score": d.score, "state": d.state, "kev": d.kev,
                                  "kev_due": d.kev_due.isoformat() if d.kev_due else None},
                      relationships=[{"predicate": "affects", "object": f"{a.vendor}/{a.product}", "source": a.source, "review": a.review} for a in d.affected],
                      evidence=ev, as_of=_now(), freshness="unknown" if age is None else ("fresh" if age < timedelta(days=30) else "stale"), allowed_actions=[])


# ---------------------------------------------------------------- Intelligence sources (administration)
def _last_run(conn: Connection) -> dict:
    rows = conn.execute(text("""SELECT DISTINCT ON (source_key) source_key, accepted, rejected, updated FROM novrsoc.cti_runs ORDER BY source_key, started_at DESC""")).all()
    return {r.source_key: r for r in rows}


@router.get("/sources/feed-health", response_model=FeedHealthList, summary="Last attempt, last success, next run and the last run's counts per source (platform:monitor)")
def feed_health(p: Principal = Depends(require("platform:monitor")), conn: Connection = Depends(request_connection)) -> FeedHealthList:
    last, now = _last_run(conn), _now()
    items = []
    for r in conn.execute(text("SELECT * FROM novrsoc.cti_sources ORDER BY key")).all():
        lr = last.get(r.key)
        items.append(FeedHealthItem(key=r.key, title=r.title, state=source_state(r, now), enabled=r.enabled, last_attempt_at=r.last_attempt_at, last_success_at=r.last_success_at,
                                    last_upstream_change_at=r.last_upstream_change_at, next_run_at=r.next_run_at, accepted=lr.accepted if lr else 0, rejected=lr.rejected if lr else 0,
                                    updated=lr.updated if lr else 0, consecutive_failures=r.consecutive_failures, last_error_code=r.last_error_code, last_error=r.last_error))
    return FeedHealthList(items=items, as_of=now)


@router.get("/sources/licences", response_model=LicenceList, summary="Permitted fields, display and export rights, attribution and review dates per source (platform:monitor)")
def licences(p: Principal = Depends(require("platform:monitor")), conn: Connection = Depends(request_connection)) -> LicenceList:
    rows = conn.execute(text("SELECT * FROM novrsoc.cti_sources ORDER BY key")).all()
    return LicenceList(items=[LicenceItem(key=r.key, title=r.title, url=r.url, rights=r.rights, permitted_fields=list(r.permitted_fields), display_allowed=r.display_allowed,
                                          export_allowed=r.export_allowed, attribution=r.attribution, agreement_version=r.agreement_version, next_review_at=r.next_review_at) for r in rows],
                       as_of=_now())


def _connection(r, now) -> ConnectionItem:
    reason = "Rights are denied until reviewed." if r.rights != "permitted" else ""
    return ConnectionItem(key=r.key, title=r.title, scope="global", enabled=r.enabled, state=source_state(r, now), can_enable=r.rights == "permitted", reason=reason)


@router.get("/sources/connections", response_model=ConnectionList, summary="Global source connections and whether each may be enabled (platform:monitor)")
def connections(p: Principal = Depends(require("platform:monitor")), conn: Connection = Depends(request_connection)) -> ConnectionList:
    now = _now()
    return ConnectionList(items=[_connection(r, now) for r in conn.execute(text("SELECT * FROM novrsoc.cti_sources ORDER BY key")).all()], as_of=now)


@router.put("/sources/connections/{key}", response_model=ConnectionItem, summary="Enable or pause a global source (platform:monitor)")
def set_connection(body: ConnectionUpdate, request: Request, key: str = Path(..., pattern="^[a-z0-9_]{2,40}$"), p: Principal = Depends(require("platform:monitor")),
                   conn: Connection = Depends(request_connection)) -> ConnectionItem:
    r = conn.execute(text("SELECT * FROM novrsoc.cti_sources WHERE key = :k FOR UPDATE"), {"k": key}).first()
    if r is None:
        raise not_found("Source not found")
    if body.enabled and r.rights != "permitted":
        raise ApiError(409, "rights_denied", "This source cannot be enabled: its rights are denied until reviewed.")
    conn.execute(text("""UPDATE novrsoc.cti_sources SET enabled = :e, next_run_at = CASE WHEN :e THEN now() ELSE next_run_at END, updated_at = now() WHERE key = :k"""),
                 {"e": body.enabled, "k": key})
    audit.record("CTI_SOURCE_ENABLED" if body.enabled else "CTI_SOURCE_PAUSED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="cti_source", resource_id=key, request_id=request.state.request_id, ip=client_ip(request), details={"reason": body.reason[:300]})
    return _connection(conn.execute(text("SELECT * FROM novrsoc.cti_sources WHERE key = :k"), {"k": key}).one(), _now())


from app.modules.cti import exposure_api as _exposure_api  # noqa: E402,E501,F401  (registers its routes on `router`; imports helpers defined above)
from app.modules.cti import investigation_api as _investigation_api  # noqa: E402,F401  (registers milestone 3 routes on `router`)
from app.modules.cti import reporting_api as _reporting_api  # noqa: E402,F401  (registers milestone 4 routes on `router`)
