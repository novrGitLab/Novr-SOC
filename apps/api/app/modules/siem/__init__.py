"""SIEM API: search and filter stored alerts, rule activity against detection policies, correlation, source health and retention visibility.
Read-only and tenant-scoped by row-level security. It reuses the existing ingestion (alerts, log sources, rule policies) and adds no
second path in. Raw log search over the Wazuh indexer is a separate system and is not exposed here."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.auth.deps import Principal, require
from app.core.errors import ApiError
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.siem import (AgentSilence, SiemCorrelationGroup, RetentionRow, SiemCorrelation, SiemEvent, SiemEventDetail,
                                       SiemEventPage, SiemRetention, SiemRule, SiemRuleList, SiemSourceHealth, SourceHealthRow,
                                       UnmanagedRule)

MODULE = ModuleInfo(name="siem", workstream="G", prefix="/api/v1/siem", summary="Search, rule activity, correlation, source health and retention over stored alerts")
router = APIRouter(prefix="/api/v1/siem", tags=["siem"], responses=ERRORS)

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
SEVERITIES = ("critical", "high", "medium", "low")
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _event(r) -> SiemEvent:
    return SiemEvent(id=r.id, observed_at=r.observed_at, rule_id=r.rule_id, rule_level=r.rule_level, rule_description=r.rule_description,
                     severity=r.severity, status=r.status, agent_name=r.agent_name, src_ip=r.src_ip, mitre_techniques=list(r.mitre_techniques or []),
                     log_source_id=r.log_source_id)


_COLS = "id, observed_at, rule_id, rule_level, rule_description, severity, status, agent_name, host(src_ip) AS src_ip, mitre_techniques, log_source_id"


@router.get("/events", response_model=SiemEventPage, summary="Search stored alerts with filters and keyset pagination")
def events(q: str = Query("", max_length=200, description="Text in the rule description, or an exact rule id, agent name or source address"),
           severity: list[str] = Query([], description="Any of critical, high, medium, low"),
           status: list[str] = Query([]), rule_id: str = Query("", max_length=10), agent: str = Query("", max_length=200),
           src_ip: str = Query("", max_length=45), mitre: str = Query("", max_length=20), log_source_id: uuid.UUID | None = None,
           start: datetime | None = None, end: datetime | None = None, limit: int = Query(50, ge=1, le=100), cursor: str = Query("", max_length=100),
           p: Principal = Depends(require("alerts:read")), conn: Connection = Depends(request_connection)) -> SiemEventPage:
    now = datetime.now(timezone.utc)
    start = start or now - timedelta(days=7)
    end = end or now
    if start >= end or end - start > timedelta(days=90):
        raise ApiError(422, "validation_error", "The range must be positive and at most 90 days")
    if any(s not in SEVERITIES for s in severity) or any(s not in ("new", "acknowledged", "in_progress", "closed") for s in status):
        raise ApiError(422, "validation_error", "Unknown severity or status")
    where, args = ["observed_at >= :start", "observed_at < :end"], {"start": start, "end": end, "lim": limit + 1}
    if q:
        where.append("(rule_description ILIKE :like OR rule_id = :q OR agent_name = :q OR host(src_ip) = :q)")
        args.update(like="%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%", q=q)
    if severity:
        where.append("severity = ANY(:sev)"); args["sev"] = list(severity)
    if status:
        where.append("status = ANY(:st)"); args["st"] = list(status)
    if rule_id:
        where.append("rule_id = :rid"); args["rid"] = rule_id
    if agent:
        where.append("agent_name = :agent"); args["agent"] = agent
    if src_ip:
        try:
            import ipaddress
            args["ip"] = str(ipaddress.ip_address(src_ip))
        except ValueError:
            raise ApiError(422, "validation_error", "src_ip is not an address") from None
        where.append("src_ip = CAST(:ip AS inet)")
    if mitre:
        where.append(":mitre = ANY(mitre_techniques)"); args["mitre"] = mitre
    if log_source_id:
        where.append("log_source_id = :ls"); args["ls"] = log_source_id
    if cursor:
        try:
            ts, cid = cursor.split("_", 1)
            args["c_ts"], args["c_id"] = _EPOCH + timedelta(microseconds=int(ts)), uuid.UUID(cid)
        except (ValueError, TypeError):
            raise ApiError(422, "validation_error", "Invalid cursor") from None
        where.append("(observed_at, id) < (:c_ts, :c_id)")
    sql = f"SELECT {_COLS} FROM novrsoc.alerts WHERE {' AND '.join(where)} ORDER BY observed_at DESC, id DESC LIMIT :lim"  # nosec B608 - constants only
    rows = conn.execute(text(sql), args).all()
    more = len(rows) > limit
    rows = rows[:limit]
    nxt = f"{(rows[-1].observed_at - _EPOCH) // timedelta(microseconds=1)}_{rows[-1].id}" if more and rows else None   # URL-safe: no "+" or ":"
    return SiemEventPage(items=[_event(r) for r in rows], next_cursor=nxt)


@router.get("/events/{event_id}", response_model=SiemEventDetail, summary="One stored alert with its raw record")
def event(event_id: uuid.UUID, p: Principal = Depends(require("alerts:read")), conn: Connection = Depends(request_connection)) -> SiemEventDetail:
    r = conn.execute(text(f"SELECT {_COLS}, agent_id, agent_groups, received_at, raw FROM novrsoc.alerts WHERE id = :i"), {"i": event_id}).first()  # nosec B608
    if r is None:
        raise ApiError(404, "not_found", "Alert not found")
    return SiemEventDetail(**_event(r).model_dump(), agent_id=r.agent_id, agent_groups=list(r.agent_groups or []), received_at=r.received_at,
                           raw=dict(r.raw or {}))


@router.get("/rules", response_model=SiemRuleList, summary="Detection policies with their alert activity, and rules that fire without a policy")
def rules(days: int = Query(30, ge=1, le=90), p: Principal = Depends(require("alerts:read")), conn: Connection = Depends(request_connection)) -> SiemRuleList:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    counts = {r.rule_id: r for r in conn.execute(text("""
        SELECT rule_id, count(*) AS n, max(observed_at) AS last_seen, max(rule_description) AS d FROM novrsoc.alerts
         WHERE observed_at >= :s GROUP BY rule_id"""), {"s": since}).all()}
    pols = conn.execute(text("""SELECT rule_id, title, classification, incident_group, enabled, verified, threshold_count, threshold_window_minutes
                                  FROM novrsoc.alert_rule_policies ORDER BY rule_id LIMIT 500""")).all()
    known = {r.rule_id for r in pols}
    items = [SiemRule(rule_id=r.rule_id, title=r.title, classification=r.classification, incident_group=r.incident_group, enabled=r.enabled,
                      verified=r.verified, threshold_count=r.threshold_count, threshold_window_minutes=r.threshold_window_minutes,
                      alerts=int(counts[r.rule_id].n) if r.rule_id in counts else 0,
                      last_seen=counts[r.rule_id].last_seen if r.rule_id in counts else None) for r in pols]
    items.sort(key=lambda i: -i.alerts)
    un = sorted((c for k, c in counts.items() if k not in known), key=lambda c: -c.n)[:25]
    return SiemRuleList(days=days, items=items, unmanaged=[UnmanagedRule(rule_id=c.rule_id, description=(c.d or "")[:300], alerts=int(c.n)) for c in un])


def _groups(conn: Connection, since: datetime, key_sql: str, label_sql: str, distinct_sql: str, having: int, extra: str = "") -> list[SiemCorrelationGroup]:
    rows = conn.execute(text(f"""
        SELECT {key_sql} AS k, max({label_sql}) AS label, count(*) AS n, count(DISTINCT {distinct_sql}) AS d, min(observed_at) AS first_seen,
               max(observed_at) AS last_seen, max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS sev
          FROM novrsoc.alerts WHERE observed_at >= :s {extra} GROUP BY 1 HAVING count(DISTINCT {distinct_sql}) >= :h
         ORDER BY d DESC, n DESC LIMIT 20"""), {"s": since, "h": having}).all()  # nosec B608 - constants only
    inv = {v: k for k, v in _RANK.items()}
    return [SiemCorrelationGroup(key=str(r.k), label=(r.label or "")[:300], alerts=int(r.n), distinct=int(r.d), first_seen=r.first_seen,
                             last_seen=r.last_seen, max_severity=inv.get(int(r.sev), "low")) for r in rows]


@router.get("/correlation", response_model=SiemCorrelation, summary="Patterns across stored alerts: one rule on many hosts, one host on many rules, one address on many hosts")
def correlation(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("alerts:read")),
                conn: Connection = Depends(request_connection)) -> SiemCorrelation:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    return SiemCorrelation(
        hours=hours,
        same_rule_many_hosts=_groups(conn, since, "rule_id", "rule_description", "agent_name", 2, "AND rule_id <> '' AND agent_name <> ''"),
        one_host_many_rules=_groups(conn, since, "agent_name", "agent_name", "rule_id", 3, "AND agent_name <> ''"),
        one_address_many_hosts=_groups(conn, since, "host(src_ip)", "host(src_ip)", "agent_name", 2, "AND src_ip IS NOT NULL AND agent_name <> ''"),
        notes=["Groups are counted from stored alerts in the window. Existing incident correlation (cases and rule policies) is unchanged."])


@router.get("/sources/health", response_model=SiemSourceHealth, summary="Log source health from the last recorded event, and the quietest hosts")
def source_health(p: Principal = Depends(require("endpoints:read")), conn: Connection = Depends(request_connection)) -> SiemSourceHealth:
    now = datetime.now(timezone.utc)
    rows = conn.execute(text("""SELECT id, name, kind, device_type, enabled, retired_at, event_count, last_event_at FROM novrsoc.log_sources
                                 ORDER BY lower(name) LIMIT 500""")).all()

    def health(r) -> str:
        if r.retired_at is not None:
            return "retired"
        if not r.enabled:
            return "disabled"
        if r.last_event_at is None:
            return "never_seen"
        age = now - r.last_event_at
        return "healthy" if age <= timedelta(hours=24) else "stale" if age <= timedelta(days=7) else "silent"

    out = [SourceHealthRow(id=r.id, name=r.name, kind=r.kind, device_type=r.device_type, health=health(r), enabled=r.enabled,
                           event_count=int(r.event_count), last_event_at=r.last_event_at) for r in rows]
    counts: dict[str, int] = {}
    for o in out:
        counts[o.health] = counts.get(o.health, 0) + 1
    quiet = conn.execute(text("""
        SELECT agent_name, max(observed_at) AS last_alert_at, count(*) AS n FROM novrsoc.alerts
         WHERE observed_at >= :s AND agent_name <> '' GROUP BY agent_name ORDER BY max(observed_at) ASC LIMIT 10"""),
                         {"s": now - timedelta(days=30)}).all()
    return SiemSourceHealth(sources=out, counts=counts, quietest_agents=[AgentSilence(agent_name=r.agent_name, last_alert_at=r.last_alert_at, alerts_30d=int(r.n)) for r in quiet])


@router.get("/retention", response_model=SiemRetention, summary="What is stored, how far back it goes, and which retention policy applies")
def retention(p: Principal = Depends(require("org:read")), conn: Connection = Depends(request_connection)) -> SiemRetention:
    spec = [("alerts", "novrsoc.alerts", "observed_at", "No automatic deletion is configured for alerts."),
            ("cases", "novrsoc.cases", "created_at", "Kept: cases are the record of an investigation."),
            ("audit_events", "novrsoc.audit_events", "occurred_at", "Append-only: the database refuses updates and deletes."),
            ("threat_intel_matches", "novrsoc.ti_matches", "matched_at", "No automatic deletion is configured."),
            ("soar_runs", "novrsoc.soar_runs", "created_at", "Kept: runs are the record of what automation did.")]
    rows: list[RetentionRow] = []
    for name, table, col, policy in spec:
        r = conn.execute(text(f"SELECT count(*) AS n, min({col}) AS lo, max({col}) AS hi FROM {table}")).one()  # nosec B608 - constants only
        rows.append(RetentionRow(dataset=name, rows=int(r.n), oldest=r.lo, newest=r.hi, policy=policy))
    sizes = None
    if p.role == "super_admin":
        sizes = {t: int(conn.execute(text("SELECT pg_total_relation_size(CAST(:t AS regclass))"), {"t": tbl}).scalar() or 0)
                 for t, tbl, _, _ in spec}
    return SiemRetention(datasets=rows, storage_bytes=sizes,
                         notes=["Counts cover the organizations you may see (one, or all for platform administrators). Storage size is whole-table and shown to platform administrators only.",
                                "Destructive retention is off (retention_apply_enabled). Nothing is deleted by these settings."])
