"""MSSP operations: the verified alert rule catalogue, suppressions, and the organization portal's reporting overview.

  * Rule catalogue (platform-wide, alert_rule_policies): read by staff of any organization they operate; written only
    by a platform administrator signed in to the platform organization. A rule acts (opens or updates cases) only when
    verified AND enabled, and verifying needs a reference to where the real Wazuh definition was read.
    The catalogue reports whether its verified, active size matches the owner's expected count (16 by default);
    any other number is a DISCREPANCY to resolve before relying on case automation.
  * Suppressions (tenant): soar:manage holders (operators) only; time-bounded, audited, revocable.
  * Client overview: what an organization's own members may see (org:read): alerts trend, incidents and their status
    (no analyst notes), endpoints, vulnerability posture, reports, integration health, unread notifications.
"""
from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Path, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, current_principal, require
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, forbidden, not_found
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.mssp import (ClientIncident, ClientOverview, RuleCatalogue, RulePolicyUpsert, RulePolicyView,
                                       SuppressionCreate, SuppressionList, SuppressionView)

MODULE = ModuleInfo(name="mssp", workstream="A", prefix="/api/v1/mssp",
                    summary="MSSP operations: verified rule catalogue, suppressions, client reporting overview")
router = APIRouter(prefix="/api/v1/mssp", tags=["mssp"], responses=ERRORS)

STAFF = ("super_admin", "soc_manager", "analyst")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def org_kind(conn: Connection, org_id: uuid.UUID) -> str:
    return conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": org_id}).scalar() or ""


def _platform_admin(conn: Connection, p: Principal) -> None:
    if p.role != "super_admin" or org_kind(conn, p.home.org_id) != "platform" or org_kind(conn, p.org_id) != "platform":
        raise forbidden("Only a NovrSOC platform administrator, in the platform organization, maintains the rule catalogue")


def _staff(p: Principal) -> None:
    if p.role not in STAFF:
        raise forbidden("The rule catalogue is for NovrSOC operators")


# ---------------------------------------------------------------- verified rule catalogue
def _rule(r, counts: dict) -> RulePolicyView:
    return RulePolicyView(rule_id=r.rule_id, title=r.title, classification=r.classification, incident_group=r.incident_group,
                          entity=r.entity, threshold_count=r.threshold_count, threshold_window_minutes=r.threshold_window_minutes,
                          correlation_window_minutes=r.correlation_window_minutes, reopen_window_minutes=r.reopen_window_minutes,
                          case_severity=r.case_severity, enabled=r.enabled, verified=r.verified,
                          verification_reference=r.verification_reference, notes=r.notes, updated_label=r.updated_label,
                          updated_at=r.updated_at, alerts_30d=counts.get(r.rule_id, 0))


def catalogue(conn: Connection, settings: Settings) -> RuleCatalogue:
    rows = conn.execute(text("SELECT * FROM novrsoc.alert_rule_policies ORDER BY rule_id")).all()
    counts = {r[0]: r[1] for r in conn.execute(text("""SELECT rule_id, count(*) FROM novrsoc.alerts
                                                       WHERE observed_at > now() - interval '30 days' AND rule_id = ANY(:r)
                                                       GROUP BY 1"""), {"r": [r.rule_id for r in rows]})} if rows else {}
    active = sum(1 for r in rows if r.verified and r.enabled)
    expected = settings.expected_rule_count
    if not rows:
        state, msg = "empty", (f"No verified NovrSOC rules are loaded: no alert opens a case automatically. The owner expects "
                               f"{expected}; load them from the real Wazuh definitions (python -m app.cli rule-catalogue).")
    elif active == expected:
        state, msg = "matches", f"{active} verified, enabled rules: the expected {expected}."
    elif active < expected and any(not r.verified for r in rows):
        state, msg = "incomplete", f"{active} of the expected {expected} rules are verified and enabled."
    else:
        state, msg = "discrepancy", f"{active} verified, enabled rules, but the owner expects {expected}: resolve before relying on it."
    return RuleCatalogue(items=[_rule(r, counts) for r in rows], expected_count=expected, verified_active=active, state=state, message=msg)


@router.get("/rules", response_model=RuleCatalogue, summary="The verified NovrSOC alert rule catalogue (operators)")
def get_rules(p: Principal = Depends(require("alerts:read")), conn: Connection = Depends(request_connection),
              settings: Settings = Depends(get_settings)) -> RuleCatalogue:
    _staff(p)
    return catalogue(conn, settings)


def upsert_rule(conn: Connection, rule_id: str, body: RulePolicyUpsert, *, user_id, label: str) -> None:
    if body.verified and len(body.verification_reference.strip()) < 5:
        raise ApiError(422, "validation_error", "A verified rule needs the reference of the Wazuh definition it was checked against")
    if body.classification == "B" and not (body.threshold_count and body.threshold_window_minutes):
        raise ApiError(422, "validation_error", "A threshold rule (class B) needs threshold_count and threshold_window_minutes")
    conn.execute(text("""INSERT INTO novrsoc.alert_rule_policies (rule_id, title, classification, incident_group, entity, threshold_count,
                           threshold_window_minutes, correlation_window_minutes, reopen_window_minutes, case_severity, enabled, verified,
                           verification_reference, notes, updated_by, updated_label, updated_at)
                         VALUES (:r, :t, :c, :g, :e, :tc, :tw, :cw, :rw, :cs, :en, :v, :vr, :n, :u, :l, now())
                         ON CONFLICT (rule_id) DO UPDATE SET title = EXCLUDED.title, classification = EXCLUDED.classification,
                           incident_group = EXCLUDED.incident_group, entity = EXCLUDED.entity, threshold_count = EXCLUDED.threshold_count,
                           threshold_window_minutes = EXCLUDED.threshold_window_minutes,
                           correlation_window_minutes = EXCLUDED.correlation_window_minutes,
                           reopen_window_minutes = EXCLUDED.reopen_window_minutes, case_severity = EXCLUDED.case_severity,
                           enabled = EXCLUDED.enabled, verified = EXCLUDED.verified,
                           verification_reference = EXCLUDED.verification_reference, notes = EXCLUDED.notes,
                           updated_by = EXCLUDED.updated_by, updated_label = EXCLUDED.updated_label, updated_at = now()"""),
                 {"r": rule_id, "t": body.title, "c": body.classification, "g": body.incident_group, "e": body.entity,
                  "tc": body.threshold_count, "tw": body.threshold_window_minutes, "cw": body.correlation_window_minutes,
                  "rw": body.reopen_window_minutes, "cs": body.case_severity, "en": body.enabled, "v": body.verified,
                  "vr": body.verification_reference.strip(), "n": body.notes, "u": user_id, "l": label})


@router.put("/rules/{rule_id}", response_model=RuleCatalogue, summary="Add or change one catalogue rule (platform administrators)")
def put_rule(body: RulePolicyUpsert, request: Request, rule_id: str = Path(..., pattern=r"^[0-9]{1,10}$"),
             p: Principal = Depends(require("soar:manage")), conn: Connection = Depends(request_connection),
             settings: Settings = Depends(get_settings)) -> RuleCatalogue:
    _platform_admin(conn, p)
    upsert_rule(conn, rule_id, body, user_id=p.user_id, label=p.email)
    audit.record("RULE_POLICY_SAVED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="rule_policy",
                 resource_id=rule_id, request_id=request.state.request_id, ip=client_ip(request), details=body.model_dump(mode="json"))
    return catalogue(conn, settings)


@router.delete("/rules/{rule_id}", response_model=RuleCatalogue, summary="Remove a catalogue rule (platform administrators)")
def delete_rule(request: Request, rule_id: str = Path(..., pattern=r"^[0-9]{1,10}$"), p: Principal = Depends(require("soar:manage")),
                conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> RuleCatalogue:
    _platform_admin(conn, p)
    if conn.execute(text("DELETE FROM novrsoc.alert_rule_policies WHERE rule_id = :r RETURNING rule_id"), {"r": rule_id}).first() is None:
        raise not_found("Rule not in the catalogue")
    audit.record("RULE_POLICY_REMOVED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="rule_policy",
                 resource_id=rule_id, request_id=request.state.request_id, ip=client_ip(request))
    return catalogue(conn, settings)


# ---------------------------------------------------------------- suppressions (operators)
def _sup(r) -> SuppressionView:
    return SuppressionView(id=r.id, rule_id=r.rule_id, agent_id=r.agent_id, src_cidr=str(r.src_cidr) if r.src_cidr else None,
                           user_name=r.user_name, reason=r.reason, created_label=r.created_label, created_at=r.created_at,
                           expires_at=r.expires_at, revoked_at=r.revoked_at, hits=r.hits,
                           active=r.revoked_at is None and r.expires_at > _now())


@router.get("/suppressions", response_model=SuppressionList, summary="Alert suppressions of the organization")
def list_suppressions(p: Principal = Depends(require("soar:manage")), conn: Connection = Depends(request_connection)) -> SuppressionList:
    rows = conn.execute(text("SELECT * FROM novrsoc.alert_suppressions ORDER BY created_at DESC LIMIT 200")).all()
    return SuppressionList(items=[_sup(r) for r in rows])


@router.post("/suppressions", response_model=SuppressionView, status_code=201,
             summary="Suppress case creation for a rule / agent / source / account (alerts stay stored and searchable)")
def create_suppression(body: SuppressionCreate, request: Request, p: Principal = Depends(require("soar:manage")),
                       conn: Connection = Depends(request_connection)) -> SuppressionView:
    _staff(p)
    cidr = None
    if body.src_cidr.strip():
        try:
            cidr = str(ipaddress.ip_network(body.src_cidr.strip(), strict=False))
        except ValueError:
            raise ApiError(422, "validation_error", "src_cidr must be an address or a network (CIDR)") from None
    if not (body.rule_id or body.agent_id or cidr or body.user_name):
        raise ApiError(422, "validation_error", "A suppression names at least a rule, an agent, a source network or an account")
    r = conn.execute(text("""INSERT INTO novrsoc.alert_suppressions (org_id, rule_id, agent_id, src_cidr, user_name, reason, created_by,
                                                                     created_label, expires_at)
                             VALUES (:o, :r, :a, CAST(:c AS cidr), :u, :why, :by, :l, now() + make_interval(hours => :h)) RETURNING *"""),
                     {"o": p.org_id, "r": body.rule_id.strip(), "a": body.agent_id.strip(), "c": cidr, "u": body.user_name.strip(),
                      "why": body.reason, "by": p.user_id, "l": p.email, "h": body.expires_in_hours}).one()
    audit.record("ALERT_SUPPRESSION_CREATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="alert_suppression", resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request),
                 details=body.model_dump(mode="json"))
    return _sup(r)


@router.post("/suppressions/{sid}/revoke", response_model=SuppressionView, summary="Revoke a suppression")
def revoke_suppression(sid: uuid.UUID, request: Request, p: Principal = Depends(require("soar:manage")),
                       conn: Connection = Depends(request_connection)) -> SuppressionView:
    r = conn.execute(text("""UPDATE novrsoc.alert_suppressions SET revoked_at = now(), revoked_label = :l
                             WHERE id = :i AND revoked_at IS NULL RETURNING *"""), {"i": sid, "l": p.email}).first()
    if r is None:
        raise not_found("Active suppression not found")
    audit.record("ALERT_SUPPRESSION_REVOKED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="alert_suppression", resource_id=str(sid), request_id=request.state.request_id, ip=client_ip(request))
    return _sup(r)


# ---------------------------------------------------------------- organization portal: reporting overview
@router.get("/client-overview", response_model=ClientOverview,
            summary="The organization's security overview for its own members (read-only reporting)")
def client_overview(p: Principal = Depends(require("org:read")), conn: Connection = Depends(request_connection),
                    settings: Settings = Depends(get_settings)) -> ClientOverview:
    from app.modules.integrations import integration_items
    org = conn.execute(text("SELECT coalesce(nullif(brand_display_name, ''), name) FROM novrsoc.organizations WHERE id = :o"), {"o": p.org_id}).scalar()
    a = conn.execute(text("""SELECT count(*) FILTER (WHERE observed_at > now() - interval '30 days') AS cur,
                                    count(*) FILTER (WHERE observed_at <= now() - interval '30 days' AND observed_at > now() - interval '60 days') AS prev
                             FROM novrsoc.alerts WHERE observed_at > now() - interval '60 days'""")).one()
    inc = conn.execute(text("""SELECT c.id, c.number, c.title, c.severity, c.status, c.created_at, c.updated_at, c.sla_resolution_due_at,
                                      (SELECT count(*) FROM novrsoc.case_alerts ca WHERE ca.case_id = c.id) AS alerts
                               FROM novrsoc.cases c ORDER BY (c.status IN ('open', 'in_progress')) DESC, c.updated_at DESC LIMIT 25""")).all()
    counts = conn.execute(text("""SELECT count(*) FILTER (WHERE status IN ('open', 'in_progress')) AS open,
                                         count(*) FILTER (WHERE status IN ('resolved', 'closed') AND coalesce(resolved_at, closed_at, updated_at)
                                                          > now() - interval '30 days') AS resolved
                                  FROM novrsoc.cases""")).one()
    ep = conn.execute(text("""SELECT count(*) AS total, count(*) FILTER (WHERE last_seen_at > now() - interval '24 hours') AS active
                              FROM novrsoc.assets a WHERE EXISTS (SELECT 1 FROM novrsoc.asset_identifiers i WHERE i.asset_id = a.id
                                                                  AND i.kind = 'wazuh_agent') AND a.status <> 'retired'""")).one()
    vulns = {r[0]: r[1] for r in conn.execute(text("""SELECT severity, count(*) FROM novrsoc.vms_findings
                                                       WHERE status IN ('open', 'acknowledged', 'in_progress', 'reopened') GROUP BY 1"""))}
    reports = conn.execute(text("SELECT count(*) FROM novrsoc.report_requests WHERE status = 'ready'")).scalar()
    unread = conn.execute(text("SELECT count(*) FROM novrsoc.notifications WHERE read_at IS NULL")).scalar()
    return ClientOverview(organization=org or "", generated_at=_now(), alerts_30d=a.cur, alerts_previous_30d=a.prev,
                          open_incidents=counts.open, resolved_incidents_30d=counts.resolved,
                          incidents=[ClientIncident(id=r.id, number=r.number, title=r.title, severity=r.severity, status=r.status,
                                                    opened_at=r.created_at, updated_at=r.updated_at,
                                                    sla_resolution_due_at=r.sla_resolution_due_at, alerts=r.alerts) for r in inc],
                          endpoints=ep.total, endpoints_active=ep.active,
                          vulnerabilities_open={k: vulns.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
                          reports_available=reports, integrations=integration_items(conn, settings, p.org_id, org or ""),
                          notifications_unread=unread)
