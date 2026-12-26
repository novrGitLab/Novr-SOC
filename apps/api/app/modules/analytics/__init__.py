"""Analytics API: permission-aware aggregations for the reporting centre and the module pages. Read-only, tenant-scoped by row-level
security, windows bounded to 366 days. Each endpoint needs the permission of the data it aggregates; the overview returns only the
sections the caller may see and says `not_permitted` for the rest."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.engine import Connection

from app import analytics as svc
from app.auth.deps import Principal, require
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.analytics import (AlertAnalytics, AnalyticsOverview, AssetAnalytics, BrandAnalytics, CaseAnalytics, CniiAnalytics, EmailAnalytics, IntelAnalytics, OverviewSection,
                                           PostureHistory, ReportAnalytics, SoarAnalytics, VulnerabilityAnalytics)

MODULE = ModuleInfo(name="analytics", workstream="G", prefix="/api/v1/analytics", summary="Permission-aware analytics aggregations for reports and module pages")
router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"], responses=ERRORS)

Days = Query(30, ge=1, le=366, description="Window in days")
Bkt = Query("day", pattern="^(day|week)$")


@router.get("/alerts", response_model=AlertAnalytics, summary="Alert volume, severity, status and the most frequent rules")
def alerts(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("alerts:read")), conn: Connection = Depends(request_connection)) -> AlertAnalytics:
    return svc.alerts(conn, days, bucket)


@router.get("/cases", response_model=CaseAnalytics, summary="Cases opened and closed, outcomes, open-case ageing and median resolution time")
def cases(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("cases:read")), conn: Connection = Depends(request_connection)) -> CaseAnalytics:
    return svc.cases(conn, days, bucket)


@router.get("/vulnerabilities", response_model=VulnerabilityAnalytics, summary="Findings trend, ageing, severity by priority and remediation")
def vulnerabilities(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> VulnerabilityAnalytics:
    return svc.vulnerabilities(conn, days, bucket)


@router.get("/assets", response_model=AssetAnalytics, summary="Inventory by kind, exposure and criticality, freshness and discovery trend")
def assets(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("assets:read")), conn: Connection = Depends(request_connection)) -> AssetAnalytics:
    return svc.assets(conn, days, bucket)


@router.get("/soar", response_model=SoarAnalytics, summary="SOAR runs by outcome, elapsed time and playbook")
def soar(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("cases:read")), conn: Connection = Depends(request_connection)) -> SoarAnalytics:
    return svc.soar(conn, days, bucket)


@router.get("/intel", response_model=IntelAnalytics, summary="Threat intelligence matches by confidence, verdict and observable")
def intel(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("intel:read")), conn: Connection = Depends(request_connection)) -> IntelAnalytics:
    return svc.intel(conn, days, bucket)


@router.get("/reports", response_model=ReportAnalytics, summary="Reporting activity: reports, schedules and deliveries")
def reports(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("reports:read")), conn: Connection = Depends(request_connection)) -> ReportAnalytics:
    return svc.reports(conn, days, bucket)


@router.get("/posture-history", response_model=PostureHistory, summary="Daily posture snapshots: score, coverage and gaps over time")
def posture_history(days: int = Query(90, ge=1, le=366), p: Principal = Depends(require("org:read")), conn: Connection = Depends(request_connection)) -> PostureHistory:
    return svc.posture_history(conn, days)


_SECTIONS = [("alerts", "alerts:read", svc.alerts), ("cases", "cases:read", svc.cases), ("vulnerabilities", "vms:read", svc.vulnerabilities),
             ("assets", "assets:read", svc.assets), ("soar", "cases:read", svc.soar)]


@router.get("/overview", response_model=AnalyticsOverview, summary="Role-adaptive overview: every section the caller may see, in one response")
def overview(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("org:read")), conn: Connection = Depends(request_connection)) -> AnalyticsOverview:
    out: dict = {}
    sections: list[OverviewSection] = []
    for key, perm, fn in _SECTIONS:
        if not p.has(perm):
            sections.append(OverviewSection(key=key, state="not_permitted", detail=f"Needs {perm}"))
            continue
        out[key] = fn(conn, days, bucket)
        sections.append(OverviewSection(key=key, state="ok"))
    out["posture"] = svc.posture_history(conn, min(days, 90))
    sections.append(OverviewSection(key="posture", state="ok"))
    return AnalyticsOverview(days=days, bucket=bucket, generated_at=svc._now(), sections=sections, **out)


@router.get("/email", response_model=EmailAnalytics, summary="Email security: provider actions, authentication failures, investigations and DMARC")
def email(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> EmailAnalytics:
    return svc.email(conn, days, bucket)


@router.get("/brand", response_model=BrandAnalytics, summary="Brand protection: findings by severity, status and source, and monitoring runs")
def brand(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("protection:read")), conn: Connection = Depends(request_connection)) -> BrandAnalytics:
    return svc.brand(conn, days, bucket)


@router.get("/cnii", response_model=CniiAnalytics, summary="CNII: monitored assets and availability from checks that ran")
def cnii(days: int = Days, bucket: Literal["day", "week"] = Bkt, p: Principal = Depends(require("cnii:read")), conn: Connection = Depends(request_connection)) -> CniiAnalytics:
    return svc.cnii(conn, days, bucket)
