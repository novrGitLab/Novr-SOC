"""VLM overview, attack surface (asset detail) and reports and audit. Read-only views over stored facts; nothing here is estimated."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.auth.deps import Principal, require
from app.core.config import Settings, get_settings
from app.core.errors import not_found
from app.db.session import request_connection
from app.modules import vms
from app.routers._responses import ERRORS
from app.vlm import engines as vengines
from novrsoc_contracts.v1.vlm import (AssetServiceRow, AssetVlmDetail, LifecycleStage, VlmAuditList, VlmAuditRow, VlmOverview, VlmReport,
                                      VlmReportSection)

router = APIRouter(responses=ERRORS)
_OPEN = "status NOT IN ('verified', 'risk_accepted', 'false_positive')"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _n(conn: Connection, sql: str, **params) -> int:
    return conn.execute(text(sql), params).scalar() or 0


@router.get("/overview", response_model=VlmOverview, summary="The lifecycle at a glance: Discover to Close, with what needs attention")
def overview(p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection),
             settings: Settings = Depends(get_settings)) -> VlmOverview:
    by = {r[0]: r[1] for r in conn.execute(text(f"SELECT priority, count(*) FROM novrsoc.vms_findings WHERE {_OPEN} GROUP BY priority"))}  # nosec B608  # constant clause
    assets = _n(conn, "SELECT count(*) FROM novrsoc.assets WHERE status = 'active' AND merged_into IS NULL")
    pending_disc = _n(conn, "SELECT count(*) FROM novrsoc.vlm_discovered_hosts WHERE decision = 'pending_authorization'")
    scans30 = _n(conn, "SELECT count(*) FROM novrsoc.vms_scan_jobs WHERE state = 'completed' AND finished_at > now() - interval '30 days'")
    confirmed = _n(conn, f"SELECT count(*) FROM novrsoc.vms_findings f WHERE {_OPEN} AND (authenticated_confirmation OR EXISTS ("  # nosec B608  # constant clause
                        "SELECT 1 FROM novrsoc.vms_findings o WHERE o.group_key = f.group_key AND o.source <> f.source AND o.status NOT IN ('verified', 'risk_accepted', 'false_positive')))")
    in_rem = _n(conn, "SELECT count(*) FROM novrsoc.vms_remediation_tasks t JOIN novrsoc.vms_findings f ON f.id = t.finding_id "
                      "WHERE t.status IN ('open', 'in_progress') AND f.status NOT IN ('verified', 'risk_accepted', 'false_positive', 'fixed_pending_verification')")
    verifying = _n(conn, "SELECT count(*) FROM novrsoc.vms_findings WHERE status = 'fixed_pending_verification'")
    closed30 = _n(conn, "SELECT count(*) FROM novrsoc.vms_findings WHERE status = 'verified' AND resolved_at > now() - interval '30 days'")
    kev_open = _n(conn, f"SELECT count(*) FROM novrsoc.vms_findings f WHERE {_OPEN} AND EXISTS (SELECT 1 FROM novrsoc.ti_cve_records c WHERE c.cve_id = ANY(f.cves) AND c.kev)")  # nosec B608  # constant clause
    overdue = _n(conn, "SELECT count(*) FROM novrsoc.vms_remediation_tasks WHERE status IN ('open', 'in_progress') AND due_at < now()")
    acc = _n(conn, "SELECT count(*) FROM novrsoc.vlm_risk_acceptances WHERE state = 'pending'")
    appr = _n(conn, "SELECT count(*) FROM novrsoc.vms_remediation_tasks WHERE approval_state = 'requested'")
    last = conn.execute(text("SELECT max(finished_at) FROM novrsoc.vms_scan_jobs WHERE state = 'completed'")).scalar()
    ready, total = vengines.ready_count(vengines.build(conn, settings))
    caveats = []
    if not vms._enabled(settings):
        caveats.append("Scanning is disabled in this installation: nothing new is assessed until it is enabled.")
    if not settings.vlm_discovery:
        caveats.append("Discovery engines (Nmap, Subfinder, dnsx, httpx) are not enabled: assets come from Wazuh and from Greenbone scans.")
    if pending_disc:
        caveats.append(f"{pending_disc} discovered host(s) are outside every approved scope and are not assets.")
    if last is None:
        caveats.append("No scan has completed yet.")
    stages = [LifecycleStage(key="discover", label="Discover", count=assets, detail="active assets in the inventory"),
              LifecycleStage(key="assess", label="Assess", count=scans30, detail="scans completed in 30 days"),
              LifecycleStage(key="validate", label="Validate", count=confirmed, detail="open findings confirmed by a second source or a credentialed check"),
              LifecycleStage(key="prioritize", label="Prioritize", count=by.get("P1", 0) + by.get("P2", 0), detail="open P1 and P2 findings"),
              LifecycleStage(key="remediate", label="Remediate", count=in_rem, detail="findings with an open remediation task"),
              LifecycleStage(key="verify", label="Verify", count=verifying, detail="fixes waiting for scan or agent evidence"),
              LifecycleStage(key="close", label="Close", count=closed30, detail="verified closed in 30 days")]
    return VlmOverview(generated_at=_now(), scanning="enabled" if vms._enabled(settings) else "disabled", stages=stages,
                       open_by_priority={k: by.get(k, 0) for k in ("P1", "P2", "P3", "P4")}, exploited=kev_open, kev_open=kev_open, overdue=overdue,
                       pending_acceptances=acc, pending_approvals=appr, discovered_pending_authorization=pending_disc, engines_ready=ready, engines_total=total,
                       last_scan_at=last, caveats=caveats)


@router.get("/assets/{asset_id}", response_model=AssetVlmDetail, summary="One asset as the lifecycle sees it: identity, services, findings, scan coverage")
def asset_detail(asset_id: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> AssetVlmDetail:
    a = conn.execute(text("SELECT * FROM novrsoc.assets WHERE id = :i"), {"i": asset_id}).first()
    if a is None:
        raise not_found("Asset not found")
    ids = conn.execute(text("SELECT kind, value, sources FROM novrsoc.asset_identifiers WHERE asset_id = :i"), {"i": asset_id}).all()
    svc = conn.execute(text("SELECT port, protocol, name, product, version, source, last_seen_at FROM novrsoc.asset_services WHERE asset_id = :i ORDER BY port LIMIT 200"),
                       {"i": asset_id}).all()
    by = {r[0]: r[1] for r in conn.execute(text(f"SELECT priority, count(*) FROM novrsoc.vms_findings WHERE asset_id = :i AND {_OPEN} GROUP BY priority"), {"i": asset_id})}  # nosec B608  # constant clause
    top = conn.execute(text(f"SELECT title, priority FROM novrsoc.vms_findings WHERE asset_id = :i AND {_OPEN} ORDER BY risk_score DESC LIMIT 10"), {"i": asset_id}).all()  # nosec B608  # constant clause
    last = conn.execute(text("SELECT max(last_assessed_at) FROM novrsoc.vms_findings WHERE asset_id = :i AND source = 'vuln_openvas'"), {"i": asset_id}).scalar()
    enr = conn.execute(text("SELECT status, reason FROM novrsoc.vms_enrollments WHERE asset_id = :i"), {"i": asset_id}).first()
    cred = bool(conn.execute(text("SELECT 1 FROM novrsoc.vms_findings WHERE asset_id = :i AND authenticated_confirmation LIMIT 1"), {"i": asset_id}).first())
    addrs = sorted({v for k, v, _ in ids if k == "ip"} | ({str(a.primary_ip).split("/")[0]} if a.primary_ip else set()))
    return AssetVlmDetail(id=a.id, display_name=a.display_name, kind=a.kind, criticality=a.criticality, exposure=a.exposure, addresses=addrs[:20],
                          sources=sorted({s for _, _, srcs in ids for s in srcs})[:20],
                          services=[AssetServiceRow(port=s.port, protocol=s.protocol, name=s.name, product=s.product, version=s.version, source=s.source,
                                                    last_seen_at=s.last_seen_at) for s in svc],
                          open_findings=sum(by.values()), by_priority={k: by.get(k, 0) for k in ("P1", "P2", "P3", "P4")}, last_scanned_at=last,
                          credentialed=cred, enrollment=(f"{enr.status}: {enr.reason}"[:200] if enr else ""),
                          findings=[f"{t.priority} {t.title}"[:200] for t in top])


@router.get("/report", response_model=VlmReport, summary="Lifecycle report: exposure, ageing, coverage, throughput, governance")
def report(window_days: int = Query(30, ge=7, le=365), p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection),
           settings: Settings = Depends(get_settings)) -> VlmReport:
    w = {"w": window_days}
    exposure = [{"priority": r.priority, "open": r.n, "overdue": r.od} for r in conn.execute(text(f"""
        SELECT f.priority, count(*) AS n, count(*) FILTER (WHERE t.due_at < now() AND t.status IN ('open', 'in_progress')) AS od
        FROM novrsoc.vms_findings f LEFT JOIN novrsoc.vms_remediation_tasks t ON t.finding_id = f.id AND t.org_id = f.org_id
        WHERE f.{_OPEN} GROUP BY f.priority ORDER BY f.priority"""))]  # nosec B608  # constant clause
    age = [{"band": r.band, "open": r.n} for r in conn.execute(text(f"""
        SELECT CASE WHEN now() - first_seen_at < interval '7 days' THEN '0-7 days' WHEN now() - first_seen_at < interval '30 days' THEN '8-30 days'
                    WHEN now() - first_seen_at < interval '90 days' THEN '31-90 days' ELSE 'over 90 days' END AS band, count(*) AS n
        FROM novrsoc.vms_findings WHERE {_OPEN} GROUP BY 1 ORDER BY min(first_seen_at) DESC"""))]  # nosec B608  # constant clause
    sources = [{"source": r.source, "open": r.n} for r in conn.execute(text(f"SELECT source, count(*) AS n FROM novrsoc.vms_findings WHERE {_OPEN} GROUP BY source ORDER BY n DESC"))]  # nosec B608  # constant clause
    total = _n(conn, "SELECT count(*) FROM novrsoc.assets WHERE status = 'active' AND merged_into IS NULL")
    scanned = _n(conn, "SELECT count(DISTINCT asset_id) FROM novrsoc.vms_findings WHERE asset_id IS NOT NULL AND last_assessed_at > now() - make_interval(days => :w)", **w)
    coverage = [{"measure": "Active assets", "value": total}, {"measure": f"Assessed in the last {window_days} days", "value": scanned},
                {"measure": "Not assessed in the window", "value": max(0, total - scanned)}]
    flow = [{"measure": "New findings", "value": _n(conn, "SELECT count(*) FROM novrsoc.vms_findings WHERE first_seen_at > now() - make_interval(days => :w)", **w)},
            {"measure": "Verified closed", "value": _n(conn, "SELECT count(*) FROM novrsoc.vms_findings WHERE status = 'verified' AND resolved_at > now() - make_interval(days => :w)", **w)},
            {"measure": "Reopened", "value": _n(conn, "SELECT count(*) FROM novrsoc.vlm_remediation_events WHERE kind = 'reopened' AND at > now() - make_interval(days => :w)", **w)}]
    gov = [{"measure": "Risk acceptances approved", "value": _n(conn, "SELECT count(*) FROM novrsoc.vlm_risk_acceptances WHERE state = 'approved'")},
           {"measure": "Pending decision", "value": _n(conn, "SELECT count(*) FROM novrsoc.vlm_risk_acceptances WHERE state = 'pending'")},
           {"measure": "Expired in the window", "value": _n(conn, "SELECT count(*) FROM novrsoc.vlm_risk_acceptances WHERE state = 'expired' AND decided_at > now() - make_interval(days => :w)", **w)},
           {"measure": "Remediation approvals waiting", "value": _n(conn, "SELECT count(*) FROM novrsoc.vms_remediation_tasks WHERE approval_state = 'requested'")}]
    sections = [VlmReportSection(key="exposure", title="Open exposure by priority", rows=exposure),
                VlmReportSection(key="age", title="Age of open findings", rows=age),
                VlmReportSection(key="sources", title="Open findings by source", rows=sources),
                VlmReportSection(key="coverage", title="Assessment coverage", rows=coverage),
                VlmReportSection(key="flow", title=f"Flow in {window_days} days", rows=flow),
                VlmReportSection(key="governance", title="Governance", rows=gov)]
    caveats = ["Coverage counts assets with a finding assessed in the window; an asset with no findings is not counted as assessed."]
    if not vms._enabled(settings):
        caveats.append("Scanning is disabled: coverage will not grow until it is enabled.")
    return VlmReport(generated_at=_now(), window_days=window_days, sections=sections, caveats=caveats)


@router.get("/audit", response_model=VlmAuditList, summary="Lifecycle audit trail: scans, scopes, credentials (never secrets), remediation, acceptances")
def audit_trail(limit: int = Query(200, ge=1, le=500), p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> VlmAuditList:
    rows = conn.execute(text("""SELECT occurred_at, action, actor_label, resource_type, resource_id, outcome FROM novrsoc.audit_events
                                WHERE action LIKE 'VMS\\_%' OR action LIKE 'VLM\\_%' OR action LIKE 'VAULT\\_%' ORDER BY id DESC LIMIT :n"""), {"n": limit}).all()
    total = conn.execute(text("SELECT count(*) FROM novrsoc.audit_events WHERE action LIKE 'VMS\\_%' OR action LIKE 'VLM\\_%' OR action LIKE 'VAULT\\_%'")).scalar() or 0
    return VlmAuditList(items=[VlmAuditRow(at=r.occurred_at, action=r.action, actor=(r.actor_label or "")[:200], resource_type=r.resource_type,
                                           resource_id=r.resource_id, outcome=str(r.outcome)) for r in rows], total=total)
