"""Tenant administration (pilot): organizations, users and memberships, service identities, backup history.

Organizations, users and memberships are managed by platform administrators (super_admin; the database enforces it
through the platform-admin RLS context and two SECURITY DEFINER helpers). Service identities are managed per
organization with service_identities:manage; the credential is returned once and only its hash is stored. A
forwarder identity belongs to the platform organization; each kind may only hold its own scope.
"""
from __future__ import annotations

import secrets
import uuid

from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError, InternalError, ProgrammingError

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.core.errors import ApiError, not_found
from app.core.security import hash_password, new_machine_credential
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.administration import (OnboardingStatus, OrgDetail, OrgDirectory, OrgDirectoryRow, OrgIntegrations,
                                                 OrgStatusChange, OrgUpdate, UserSearchList, UserSearchResult)
from novrsoc_contracts.v1.platform import PLATFORM_ONLY_KINDS, SERVICE_KIND_SCOPES
from novrsoc_contracts.v1.platform import (AdminOrg, AdminOrgCreate, AdminOrgList, AdminUser, AdminUserCreate, AdminUserCreated,
                                           AdminUserList, BackupRunList, BackupRunView, ServiceIdentityCreate, ServiceIdentityIssued,
                                           ServiceIdentityList, ServiceIdentityView, UserStatusUpdate)

MODULE = ModuleInfo(name="admin", workstream="E", prefix="/api/v1/admin",
                    summary="Organizations, users, memberships, service identities and backup history")
router = APIRouter(prefix="/api/v1/admin", tags=["admin"], responses=ERRORS)

KIND_SCOPES = SERVICE_KIND_SCOPES   # one definition (novrsoc_contracts.v1.platform)


def _audit(p: Principal, request: Request, action: str, rtype: str, rid: str, details: dict | None = None) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type=rtype, resource_id=rid,
                 request_id=request.state.request_id, ip=client_ip(request), details=details or {})


# ---------------------------------------------------------------- organizations
def _org(r) -> AdminOrg:
    return AdminOrg(id=r.id, slug=str(r.slug), name=r.name, kind=r.kind, status=r.status, created_at=r.created_at,
                    contact_name=r.contact_name, contact_email=r.contact_email, timezone=r.timezone, notes=r.notes,
                    status_reason=r.status_reason, updated_at=r.updated_at, archived_at=r.archived_at)


def _platform_admin(p: Principal) -> None:
    """Organization management spans tenants: platform administrators only (the database checks it again)."""
    if p.role != "super_admin":
        raise ApiError(403, "forbidden", "Platform administrators only")


@router.get("/organizations", response_model=AdminOrgList, summary="All organizations (platform administrators)")
def list_orgs(p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> AdminOrgList:
    return AdminOrgList(items=[_org(r) for r in conn.execute(text("SELECT * FROM novrsoc.organizations ORDER BY kind DESC, name"))])


@router.post("/organizations", response_model=AdminOrg, status_code=201, summary="Create a client organization")
def create_org(body: AdminOrgCreate, request: Request, p: Principal = Depends(require("users:manage")),
               conn: Connection = Depends(request_connection)) -> AdminOrg:
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.organizations (slug, name, kind, contact_name, contact_email, timezone)
                                     VALUES (:s, :n, 'client', :cn, :ce, :tz) RETURNING *"""),
                             {"s": body.slug, "n": body.name, "cn": body.contact_name, "ce": body.contact_email, "tz": body.timezone}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "An organization with this slug already exists")
    _audit(p, request, "ORG_CREATED", "organization", str(r.id), {"slug": body.slug})
    return _org(r)


# Onboarding: computed by novrsoc.org_onboarding() from the organization's real configuration. Telemetry is configured
# when Wazuh groups are mapped OR syslog/agentless sources are registered: each of those two alone is optional.
ONBOARDING_ORDER = ("organization_created", "profile_completed", "users_added", "telemetry_configured", "wazuh_groups_mapped",
                    "log_sources_registered", "telemetry_received", "sites_defined", "assets_inventoried", "sla_policies_set",
                    "response_policy_set", "subscription_set")
ONBOARDING_OPTIONAL = ("wazuh_groups_mapped", "log_sources_registered")


def _onboarding(org_id: uuid.UUID, slug: str, raw: dict) -> OnboardingStatus:
    raw = dict(raw or {})
    raw["telemetry_configured"] = bool(raw.get("wazuh_groups_mapped") or raw.get("log_sources_registered"))
    steps = {k: bool(raw.get(k)) for k in ONBOARDING_ORDER}
    required = [k for k in ONBOARDING_ORDER if k not in ONBOARDING_OPTIONAL]
    return OnboardingStatus(org_id=org_id, org_slug=slug, steps=steps, optional_steps=list(ONBOARDING_OPTIONAL),
                            next_step=next((k for k in required if not steps[k]), None),
                            completed=sum(1 for k in required if steps[k]), total=len(required))


def _integrations(r) -> OrgIntegrations:
    notes: list[str] = []
    configured = r.wazuh_groups > 0 or r.log_sources > 0
    if r.status != "active":
        health = "inactive"
        notes.append(f"Organization is {r.status}")
    elif not configured:
        health = "not_configured"
        notes.append("No Wazuh agent group mapped and no syslog or agentless source registered")
    else:
        health = "ok"
        if r.wazuh_groups and not r.wazuh_agents:
            health = "attention"; notes.append("Wazuh agent groups are mapped but no agent has been reconciled into the inventory yet")
        if r.log_sources_never:
            health = "attention"; notes.append(f"{r.log_sources_never} enabled source(s) have not sent any event yet")
        if r.log_sources_disabled:
            notes.append(f"{r.log_sources_disabled} source(s) disabled: their events are quarantined")
        if r.last_alert_at is None:
            health = "attention"; notes.append("No security event has been received yet")
    return OrgIntegrations(wazuh_groups=r.wazuh_groups, wazuh_agents=r.wazuh_agents, log_sources=r.log_sources,
                           log_sources_receiving=r.log_sources_receiving, log_sources_never=r.log_sources_never,
                           log_sources_disabled=r.log_sources_disabled, service_identities=r.service_identities,
                           last_alert_at=r.last_alert_at, health=health, notes=notes)


def _row(r) -> OrgDirectoryRow:
    ob = _onboarding(r.org_id, r.slug, r.onboarding)
    return OrgDirectoryRow(id=r.org_id, slug=r.slug, name=r.name, kind=r.kind, status=r.status, status_reason=r.status_reason,
                           contact_name=r.contact_name, contact_email=r.contact_email, timezone=r.timezone, created_at=r.created_at,
                           updated_at=r.updated_at, users=r.users, assets=r.assets, sites=r.sites, alerts_7d=r.alerts_7d,
                           open_cases=r.open_cases, onboarding_completed=ob.completed, onboarding_total=ob.total,
                           next_step=ob.next_step, integrations=_integrations(r))


def _directory(conn: Connection) -> list:
    return conn.execute(text("SELECT * FROM novrsoc.org_directory()")).all()


@router.get("/organizations/directory", response_model=OrgDirectory, summary="Organization directory with status, onboarding and integrations")
def directory(q: str | None = Query(None, max_length=200), status: Literal["active", "suspended", "archived"] | None = None,
              kind: Literal["platform", "client"] | None = None, health: Literal["ok", "attention", "not_configured", "inactive"] | None = None,
              p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> OrgDirectory:
    _platform_admin(p)
    rows = [_row(r) for r in _directory(conn)]
    needle = (q or "").strip().lower()
    rows = [r for r in rows
            if (not needle or needle in r.name.lower() or needle in r.slug.lower() or needle in r.contact_email.lower())
            and (status is None or r.status == status) and (kind is None or r.kind == kind)
            and (health is None or r.integrations.health == health)]
    return OrgDirectory(generated_at=_NOW(), items=rows, total=len(rows))


def _detail(conn: Connection, org_id: uuid.UUID) -> OrgDetail:
    r = next((x for x in _directory(conn) if x.org_id == org_id), None)
    if r is None:
        raise not_found("Organization not found")
    o = conn.execute(text("SELECT notes, archived_at FROM novrsoc.organizations WHERE id = :o"), {"o": org_id}).one()
    row = _row(r)
    return OrgDetail(**row.model_dump(), notes=o.notes, archived_at=o.archived_at, onboarding=_onboarding(r.org_id, r.slug, r.onboarding))


@router.get("/organizations/{org_id}", response_model=OrgDetail, summary="One organization: profile, status, onboarding and integrations")
def get_org(org_id: uuid.UUID, p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> OrgDetail:
    _platform_admin(p)
    return _detail(conn, org_id)


_ORG_EDITABLE = frozenset(OrgUpdate.model_fields)      # the only organization columns this endpoint may write


@router.patch("/organizations/{org_id}", response_model=OrgDetail, summary="Edit an organization's profile (audited)")
def update_org(org_id: uuid.UUID, body: OrgUpdate, request: Request, p: Principal = Depends(require("users:manage")),
               conn: Connection = Depends(request_connection)) -> OrgDetail:
    _platform_admin(p)
    cur = conn.execute(text("SELECT * FROM novrsoc.organizations WHERE id = :o"), {"o": org_id}).first()
    if cur is None:
        raise not_found("Organization not found")
    new = {k: v for k, v in body.model_dump().items() if v is not None}
    changed = sorted(k for k, v in new.items() if k in _ORG_EDITABLE and getattr(cur, k) != v)
    if changed:
        sets = ", ".join(f"{k} = :{k}" for k in changed)        # k is allow-listed above; values are bound
        conn.execute(text(f"UPDATE novrsoc.organizations SET {sets}, updated_at = now() WHERE id = :o"), {**{k: new[k] for k in changed}, "o": org_id})  # nosec B608  # column names allow-listed in code; values bound
        _audit(p, request, "ORG_UPDATED", "organization", str(org_id), {"fields": changed})
    return _detail(conn, org_id)


@router.post("/organizations/{org_id}/status", response_model=OrgDetail, summary="Suspend, archive or reactivate an organization (audited)")
def change_org_status(org_id: uuid.UUID, body: OrgStatusChange, request: Request, p: Principal = Depends(require("users:manage")),
                      conn: Connection = Depends(request_connection)) -> OrgDetail:
    _platform_admin(p)
    r = next((x for x in _directory(conn) if x.org_id == org_id), None)
    if r is None:
        raise not_found("Organization not found")
    if r.kind == "platform" and body.status != "active":
        raise ApiError(422, "validation_error", "The platform organization cannot be suspended or archived")
    if r.status == body.status:
        raise ApiError(409, "conflict", f"The organization is already {body.status}")
    if body.status == "archived" and (r.wazuh_groups or r.log_sources):
        raise ApiError(409, "conflict", "Remove its Wazuh agent group mappings and retire or reassign its log sources before archiving: "
                                        "an archived organization must not receive security events",
                       {"wazuh_groups": r.wazuh_groups, "log_sources": r.log_sources})
    conn.execute(text("""UPDATE novrsoc.organizations SET status = :s, status_reason = :r, updated_at = now(),
                         archived_at = CASE WHEN :s = 'archived' THEN now() WHEN :s = 'active' THEN NULL ELSE archived_at END
                         WHERE id = :o"""), {"s": body.status, "r": body.reason, "o": org_id})
    _audit(p, request, {"active": "ORG_REACTIVATED", "suspended": "ORG_SUSPENDED", "archived": "ORG_ARCHIVED"}[body.status],
           "organization", str(org_id), {"from": r.status, "to": body.status, "reason": body.reason})
    return _detail(conn, org_id)


# ---------------------------------------------------------------- users and memberships (active organization)
_USER_SQL = """SELECT u.id, u.email, u.display_name, u.status, u.last_login_at, (u.locked_until > now()) AS locked,
                      m.role_key, m.access_scope
               FROM novrsoc.memberships m JOIN novrsoc.users u ON u.id = m.user_id WHERE m.org_id = :o"""


def _user(r) -> AdminUser:
    return AdminUser(id=r.id, email=str(r.email), display_name=r.display_name, status=r.status, role=r.role_key,
                     access_scope=r.access_scope, locked=bool(r.locked), last_login_at=r.last_login_at)


@router.get("/users", response_model=AdminUserList, summary="Users with a membership in the active organization")
def list_users(p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> AdminUserList:
    return AdminUserList(items=[_user(r) for r in conn.execute(text(_USER_SQL + " ORDER BY u.email"), {"o": p.org_id})])


@router.post("/users", response_model=AdminUserCreated, status_code=201, summary="Create a user in the active organization")
def create_user(body: AdminUserCreate, request: Request, p: Principal = Depends(require("users:manage")),
                conn: Connection = Depends(request_connection)) -> AdminUserCreated:
    kind = conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": p.org_id}).scalar()
    if body.role == "super_admin" and kind != "platform":
        raise ApiError(422, "validation_error", "super_admin exists only in the platform organization")
    if kind != "client" and body.role == "client_admin":
        raise ApiError(422, "validation_error", "client_admin is the administrator of a client organization")
    if kind == "client" and body.role in ("soc_manager", "analyst"):
        raise ApiError(422, "validation_error", "NovrSOC operators (soc_manager, analyst) belong to the platform organization; a client "
                       "organization's own members are executive or portal_user accounts")
    password = secrets.token_urlsafe(18)
    try:
        with conn.begin_nested():
            uid = conn.execute(text("SELECT novrsoc.admin_create_user(:e, :n, :h)"),
                               {"e": body.email.lower(), "n": body.display_name, "h": hash_password(password)}).scalar()
            conn.execute(text("""INSERT INTO novrsoc.memberships (user_id, org_id, role_key, access_scope) VALUES (:u, :o, :r, :s)"""),
                         {"u": uid, "o": p.org_id, "r": body.role, "s": body.access_scope})
    except IntegrityError:
        raise ApiError(409, "conflict", "A user with this email already exists")
    _audit(p, request, "USER_CREATED", "user", str(uid), {"role": body.role})
    return AdminUserCreated(user=_user(conn.execute(text(_USER_SQL + " AND u.id = :u"), {"o": p.org_id, "u": uid}).one()),
                            temporary_password=password)


@router.post("/users/{user_id}/status", response_model=AdminUser, summary="Disable or re-enable a user (sessions revoked on disable)")
def set_status(user_id: uuid.UUID, body: UserStatusUpdate, request: Request, p: Principal = Depends(require("users:manage")),
               conn: Connection = Depends(request_connection)) -> AdminUser:
    if conn.execute(text(_USER_SQL + " AND u.id = :u"), {"o": p.org_id, "u": user_id}).first() is None:
        raise not_found("User not found in this organization")
    try:
        with conn.begin_nested():
            conn.execute(text("SELECT novrsoc.admin_set_user_status(:u, :s)"), {"u": user_id, "s": body.status})
    except (InternalError, ProgrammingError) as e:
        raise ApiError(409, "conflict", "You cannot change your own status" if "own status" in str(e) else "Not allowed")
    _audit(p, request, "USER_STATUS_CHANGED", "user", str(user_id), {"status": body.status})
    return _user(conn.execute(text(_USER_SQL + " AND u.id = :u"), {"o": p.org_id, "u": user_id}).one())


@router.post("/users/{user_id}/reset-password", response_model=AdminUserCreated,
             summary="Issue a new temporary password (shown once; sessions revoked; must be changed at sign-in)")
def reset_password(user_id: uuid.UUID, request: Request, p: Principal = Depends(require("users:manage")),
                   conn: Connection = Depends(request_connection)) -> AdminUserCreated:
    if conn.execute(text(_USER_SQL + " AND u.id = :u"), {"o": p.org_id, "u": user_id}).first() is None:
        raise not_found("User not found in this organization")
    password = secrets.token_urlsafe(18)
    try:
        with conn.begin_nested():
            conn.execute(text("SELECT novrsoc.admin_reset_password(:u, :h)"), {"u": user_id, "h": hash_password(password)})
    except (InternalError, ProgrammingError) as e:
        raise ApiError(409, "conflict", "Change your own password under Account" if "own password" in str(e) else "Not allowed")
    _audit(p, request, "USER_PASSWORD_RESET", "user", str(user_id), {})
    return AdminUserCreated(user=_user(conn.execute(text(_USER_SQL + " AND u.id = :u"), {"o": p.org_id, "u": user_id}).one()),
                            temporary_password=password)


# ---------------------------------------------------------------- service identities (active organization)
def _identity(r) -> ServiceIdentityView:
    return ServiceIdentityView(id=r.id, kind=r.kind, name=r.name, scopes=list(r.scopes), status=r.status, site_id=r.site_id,
                               created_at=r.created_at, last_used_at=r.last_used_at, revoked_at=r.revoked_at)


@router.get("/service-identities", response_model=ServiceIdentityList, summary="Machine identities of the active organization")
def list_identities(p: Principal = Depends(require("service_identities:manage")),
                    conn: Connection = Depends(request_connection)) -> ServiceIdentityList:
    return ServiceIdentityList(items=[_identity(r) for r in conn.execute(text("SELECT * FROM novrsoc.service_identities ORDER BY created_at DESC"))])


@router.post("/service-identities", response_model=ServiceIdentityIssued, status_code=201,
             summary="Issue a machine credential (shown once)")
def issue_identity(body: ServiceIdentityCreate, request: Request, p: Principal = Depends(require("service_identities:manage")),
                   conn: Connection = Depends(request_connection)) -> ServiceIdentityIssued:
    if not body.scopes or not set(body.scopes) <= KIND_SCOPES[body.kind]:
        raise ApiError(422, "validation_error", f"A {body.kind} identity holds: {', '.join(sorted(KIND_SCOPES[body.kind]))}")
    kind = conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": p.org_id}).scalar()
    if body.kind in PLATFORM_ONLY_KINDS and kind != "platform":
        raise ApiError(422, "validation_error", "A NovrFORWARDER identity belongs to the platform organization")
    ident = uuid.uuid4()
    token, secret_hash = new_machine_credential(ident)
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.service_identities (id, org_id, site_id, kind, name, secret_hash, scopes, created_by)
                                     VALUES (:i, :o, :s, :k, :n, :h, :sc, :u) RETURNING *"""),
                             {"i": ident, "o": p.org_id, "s": body.site_id, "k": body.kind, "n": body.name, "h": secret_hash,
                              "sc": body.scopes, "u": p.user_id}).one()
    except IntegrityError:
        raise ApiError(422, "validation_error", "The site must belong to the active organization")
    _audit(p, request, "SERVICE_IDENTITY_ISSUED", "service_identity", str(ident), {"kind": body.kind, "scopes": body.scopes})
    return ServiceIdentityIssued(identity=_identity(r), credential=token)


@router.post("/service-identities/{identity_id}/revoke", response_model=ServiceIdentityView, summary="Revoke a machine credential")
def revoke_identity(identity_id: uuid.UUID, request: Request, p: Principal = Depends(require("service_identities:manage")),
                    conn: Connection = Depends(request_connection)) -> ServiceIdentityView:
    r = conn.execute(text("""UPDATE novrsoc.service_identities SET status = 'revoked', revoked_at = now()
                             WHERE id = :i AND status = 'active' RETURNING *"""), {"i": identity_id}).first()
    if r is None:
        raise not_found("Active identity not found")
    _audit(p, request, "SERVICE_IDENTITY_REVOKED", "service_identity", str(identity_id))
    return _identity(r)


# ---------------------------------------------------------------- backups (platform)
@router.get("/backups", response_model=BackupRunList, summary="Backup runs and their latest restore drill")
def list_backups(p: Principal = Depends(require("backups:read")), conn: Connection = Depends(request_connection)) -> BackupRunList:
    rows = conn.execute(text("""SELECT b.*, d.status AS drill_status, d.finished_at AS drill_at FROM novrsoc.backup_runs b
                                LEFT JOIN LATERAL (SELECT status, finished_at FROM novrsoc.restore_drills r WHERE r.backup_id = b.id
                                                   ORDER BY finished_at DESC LIMIT 1) d ON true
                                ORDER BY b.started_at DESC LIMIT 100""")).all()
    return BackupRunList(items=[BackupRunView(id=r.id, kind=r.kind, started_at=r.started_at, finished_at=r.finished_at, status=r.status,
                                              target=r.target, size_bytes=r.size_bytes, sha256=r.sha256, encrypted=r.encrypted, note=r.note,
                                              last_drill_status=r.drill_status, last_drill_at=r.drill_at) for r in rows])


# ================================================================ consolidation: billing, exports, teams, analytics, health
import csv as _csv  # noqa: E402
import hashlib as _hashlib  # noqa: E402
import io as _io  # noqa: E402
import json as _json  # noqa: E402
from datetime import datetime as _dt, timedelta as _td, timezone as _tz  # noqa: E402

from fastapi import Query as _Query  # noqa: E402
from fastapi.responses import Response as _Response  # noqa: E402

from app.connectors import registry as _registry  # noqa: E402
from app.core.config import Settings as _Settings, get_settings as _get_settings  # noqa: E402
from novrsoc_contracts.v1.administration import (BillingOverview, BillingPlanCreate, BillingPlanUpdate, BillingPlanView,  # noqa: E402
                                                 ComponentHealth, DataExportCreate, DataExportList, DataExportView, MembershipGrant,
                                                 MembershipList, MembershipView, OnboardingStatus, OrgAnalyticsRow, OrgBillingRow,
                                                 OrgDetail, OrgDirectory, OrgDirectoryRow, OrgIntegrations, OrgStatusChange, OrgUpdate,
                                                 PlatformAnalytics, PlatformHealth, QuarantinedSource, QuarantineSummary, SubscriptionSet,
                                                 TeamCreate, TeamList, TeamMemberAdd, TeamMemberView, TeamView, UserSearchList,
                                                 UserSearchResult)
from app.secops.log_sources import classify_location  # noqa: E402
from novrsoc_contracts.v1.common import ActorRef as _ActorRef  # noqa: E402

EXPORT_MAX_ROWS = 50_000
_NOW = lambda: _dt.now(_tz.utc)  # noqa: E731


# ---------------------------------------------------------------- billing (platform)
def _plan(r) -> BillingPlanView:
    return BillingPlanView(id=r.id, code=r.code, name=r.name, description=r.description, price_minor=r.price_minor, currency=r.currency,
                           billing_interval=r.billing_interval, max_assets=r.max_assets, max_users=r.max_users, features=list(r.features),
                           active=r.active, created_at=r.created_at)


@router.get("/billing", response_model=BillingOverview, summary="Plans, subscriptions and usage (no payment provider is configured)")
def billing(p: Principal = Depends(require("billing:manage")), conn: Connection = Depends(request_connection)) -> BillingOverview:
    plans = [_plan(r) for r in conn.execute(text("SELECT * FROM novrsoc.billing_plans ORDER BY active DESC, price_minor"))]
    subs = {r.org_id: r for r in conn.execute(text("""SELECT s.*, p.code, p.name AS plan_name, p.max_assets, p.max_users
                                                      FROM novrsoc.org_subscriptions s JOIN novrsoc.billing_plans p ON p.id = s.plan_id"""))}
    rows = []
    for a in conn.execute(text("SELECT * FROM novrsoc.platform_analytics()")):
        if a.kind != "client":
            continue
        s = subs.get(a.org_id)
        over = []
        if s and s.max_assets and a.assets > s.max_assets:
            over.append(f"assets {a.assets}/{s.max_assets}")
        if s and s.max_users and a.users > s.max_users:
            over.append(f"users {a.users}/{s.max_users}")
        rows.append(OrgBillingRow(org_id=a.org_id, org_name=a.org_name, plan_code=s.code if s else None, plan_name=s.plan_name if s else None,
                                  status=s.status if s else None, renews_at=s.renews_at if s else None, assets=a.assets, users=a.users,
                                  max_assets=s.max_assets if s else None, max_users=s.max_users if s else None, over_limit=over))
    return BillingOverview(plans=plans, organizations=rows,
                           note="No payment provider is configured. Subscriptions are administrative records: NovrSOC takes no payments "
                                "and issues no invoices.")


@router.post("/billing/plans", response_model=BillingPlanView, status_code=201, summary="Create a billing plan")
def create_plan(body: BillingPlanCreate, request: Request, p: Principal = Depends(require("billing:manage")),
                conn: Connection = Depends(request_connection)) -> BillingPlanView:
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.billing_plans (code, name, description, price_minor, currency, billing_interval,
                                                                        max_assets, max_users, features)
                                     VALUES (:c, :n, :d, :pm, :cu, :bi, :ma, :mu, :f) RETURNING *"""),
                             {"c": body.code, "n": body.name, "d": body.description, "pm": body.price_minor, "cu": body.currency,
                              "bi": body.billing_interval, "ma": body.max_assets, "mu": body.max_users, "f": body.features}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "A plan with this code already exists")
    _audit(p, request, "BILLING_PLAN_CREATED", "billing_plan", body.code)
    return _plan(r)


@router.patch("/billing/plans/{plan_id}", response_model=BillingPlanView, summary="Activate or retire a plan")
def update_plan(plan_id: uuid.UUID, body: BillingPlanUpdate, request: Request, p: Principal = Depends(require("billing:manage")),
                conn: Connection = Depends(request_connection)) -> BillingPlanView:
    r = conn.execute(text("UPDATE novrsoc.billing_plans SET active = :a WHERE id = :i RETURNING *"), {"a": body.active, "i": plan_id}).first()
    if r is None:
        raise not_found("Plan not found")
    _audit(p, request, "BILLING_PLAN_UPDATED", "billing_plan", r.code, {"active": body.active})
    return _plan(r)


@router.put("/billing/subscriptions", response_model=BillingOverview, summary="Set an organization's plan and subscription status")
def set_subscription(body: SubscriptionSet, request: Request, p: Principal = Depends(require("billing:manage")),
                     conn: Connection = Depends(request_connection)) -> BillingOverview:
    kind = conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": body.org_id}).scalar()
    if kind != "client":
        raise not_found("Client organization not found")
    plan = conn.execute(text("SELECT active, code FROM novrsoc.billing_plans WHERE id = :i"), {"i": body.plan_id}).first()
    if plan is None or not plan.active:
        raise ApiError(422, "validation_error", "The plan does not exist or is retired")
    conn.execute(text("""INSERT INTO novrsoc.org_subscriptions (org_id, plan_id, status, renews_at, notes, updated_by)
                         VALUES (:o, :p, :s, :r, :n, :u)
                         ON CONFLICT (org_id) DO UPDATE SET plan_id = EXCLUDED.plan_id, status = EXCLUDED.status, renews_at = EXCLUDED.renews_at,
                           notes = EXCLUDED.notes, updated_by = EXCLUDED.updated_by, updated_at = now()"""),
                 {"o": body.org_id, "p": body.plan_id, "s": body.status, "r": body.renews_at, "n": body.notes, "u": p.user_id})
    _audit(p, request, "SUBSCRIPTION_SET", "organization", str(body.org_id), {"plan": plan.code, "status": body.status})
    return billing(p, conn)


# ---------------------------------------------------------------- authorized data exports (active organization)
_DATASETS = {
    "alerts": ("observed_at", """SELECT id, observed_at, severity, status, rule_id, rule_description, agent_id, agent_name, host(src_ip) AS src_ip,
                                        source FROM novrsoc.alerts WHERE observed_at >= :s AND observed_at < :e ORDER BY observed_at"""),
    "cases": ("created_at", """SELECT id, 'CASE-' || lpad(number::text, 6, '0') AS reference, title, severity, status, source, created_at, closed_at,
                                      sla_response_due_at, sla_resolution_due_at, resolved_at FROM novrsoc.cases
                               WHERE created_at >= :s AND created_at < :e ORDER BY created_at"""),
    "vms_findings": ("first_seen_at", """SELECT id, host, port, protocol, title, severity, cvss, array_to_string(cves, ' ') AS cves, status, priority,
                                                risk_score, first_seen_at, last_seen_at FROM novrsoc.vms_findings
                                         WHERE last_seen_at >= :s AND first_seen_at < :e ORDER BY first_seen_at"""),
    "assets": ("last_seen_at", """SELECT id, kind, display_name, hostname, fqdn, host(primary_ip) AS primary_ip, classification, criticality,
                                         exposure, owner, status, first_seen_at, last_seen_at FROM novrsoc.assets
                                  WHERE last_seen_at >= :s AND first_seen_at < :e ORDER BY display_name"""),
    "audit_events": ("occurred_at", """SELECT id, occurred_at, actor_type, actor_label, action, outcome, resource_type, resource_id
                                       FROM novrsoc.audit_events WHERE occurred_at >= :s AND occurred_at < :e ORDER BY id"""),
    "ti_indicators": ("imported_at", """SELECT id, type, value, tlp, confidence, source, valid_from, valid_until, imported_at
                                        FROM novrsoc.ti_indicators WHERE imported_at >= :s AND imported_at < :e ORDER BY imported_at"""),
}


def _export_view(r) -> DataExportView:
    state = "revoked" if r.revoked_at else "expired" if r.expires_at <= _NOW() else "available"
    return DataExportView(id=r.id, dataset=r.dataset, format=r.format, period_start=r.period_start, period_end=r.period_end,
                          justification=r.justification, recipient=r.recipient, row_count=r.row_count, truncated=r.truncated, sha256=r.sha256,
                          requested_by=_ActorRef(type="user", id=r.requested_by, label=r.requested_label), created_at=r.created_at,
                          expires_at=r.expires_at, downloads=r.downloads, state=state)


_EXPORT_COLS = ("id, dataset, format, period_start, period_end, justification, recipient, row_count, truncated, sha256, requested_by, "
                "requested_label, created_at, expires_at, downloads, revoked_at")


@router.get("/exports", response_model=DataExportList, summary="Authorized data exports of the active organization")
def list_exports(p: Principal = Depends(require("exports:manage")), conn: Connection = Depends(request_connection)) -> DataExportList:
    rows = conn.execute(text(f"SELECT {_EXPORT_COLS} FROM novrsoc.data_exports ORDER BY created_at DESC LIMIT 200")).all()  # nosec B608  # interpolates the module constant(s) _EXPORT_COLS only; values bound
    return DataExportList(items=[_export_view(r) for r in rows], max_rows=EXPORT_MAX_ROWS)


@router.post("/exports", response_model=DataExportView, status_code=201, summary="Create an authorized export (justification and recipient required)")
def create_export(body: DataExportCreate, request: Request, p: Principal = Depends(require("exports:manage")),
                  conn: Connection = Depends(request_connection)) -> DataExportView:
    if body.dataset == "audit_events" and not p.has("audit:read"):
        raise ApiError(403, "forbidden", "Exporting audit events needs audit:read", {"required": "audit:read"})
    _, sql = _DATASETS[body.dataset]
    rows = conn.execute(text(sql + f" LIMIT {EXPORT_MAX_ROWS + 1}"), {"s": body.period_start, "e": body.period_end}).mappings().all()
    truncated = len(rows) > EXPORT_MAX_ROWS
    rows = rows[:EXPORT_MAX_ROWS]
    if body.format == "json":
        content = _json.dumps({"dataset": body.dataset, "period_start": body.period_start.isoformat(), "period_end": body.period_end.isoformat(),
                               "rows": [dict(r) for r in rows]}, default=str, sort_keys=True)
    else:
        buf = _io.StringIO()
        w = _csv.writer(buf)
        cols = list(rows[0].keys()) if rows else []
        w.writerow(cols)
        for r in rows:
            w.writerow(["" if r[c] is None else str(r[c]) for c in cols])
        content = buf.getvalue()
    digest = _hashlib.sha256(content.encode()).hexdigest()
    r = conn.execute(text(f"""INSERT INTO novrsoc.data_exports (org_id, dataset, format, period_start, period_end, justification, recipient,
                                                                row_count, truncated, content, sha256, requested_by, requested_label, expires_at)
                              VALUES (:o, :d, :f, :s, :e, :j, :rc, :n, :t, :c, :h, :u, :l, :x) RETURNING {_EXPORT_COLS}"""),  # nosec B608  # interpolates the module constant(s) _EXPORT_COLS only; values bound
                     {"o": p.org_id, "d": body.dataset, "f": body.format, "s": body.period_start, "e": body.period_end, "j": body.justification,
                      "rc": body.recipient, "n": len(rows), "t": truncated, "c": content, "h": digest, "u": p.user_id, "l": p.email,
                      "x": _NOW() + _td(days=body.expires_in_days)}).one()
    _audit(p, request, "DATA_EXPORT_CREATED", "data_export", str(r.id), {"dataset": body.dataset, "rows": len(rows), "recipient": body.recipient,
                                                                        "sha256": digest})
    return _export_view(r)


@router.get("/exports/{export_id}/download", summary="Download an export (audited; refused once expired or revoked)",
            responses={200: {"content": {"text/csv": {}, "application/json": {}}}})
def download_export(export_id: uuid.UUID, request: Request, p: Principal = Depends(require("exports:manage")),
                    conn: Connection = Depends(request_connection)) -> _Response:
    r = conn.execute(text("SELECT * FROM novrsoc.data_exports WHERE id = :i FOR UPDATE"), {"i": export_id}).first()
    if r is None:
        raise not_found("Export not found")
    if r.revoked_at or r.expires_at <= _NOW():
        audit.record("DATA_EXPORT_DOWNLOAD_REFUSED", "denied", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="data_export",
                     resource_id=str(export_id), request_id=request.state.request_id, ip=client_ip(request))
        raise ApiError(410, "export_unavailable", "This export has expired or was revoked")
    if _hashlib.sha256(r.content.encode()).hexdigest() != r.sha256:
        raise ApiError(409, "integrity_check_failed", "The stored export does not match its checksum")
    conn.execute(text("UPDATE novrsoc.data_exports SET downloads = downloads + 1 WHERE id = :i"), {"i": export_id})
    _audit(p, request, "DATA_EXPORT_DOWNLOADED", "data_export", str(export_id), {"dataset": r.dataset})
    return _Response(r.content, media_type="application/json" if r.format == "json" else "text/csv",
                     headers={"Content-Disposition": f'attachment; filename="novrsoc-{r.dataset}-{r.created_at:%Y%m%d-%H%M%S}.{r.format}"',
                              "X-Content-SHA256": r.sha256})


@router.post("/exports/{export_id}/revoke", response_model=DataExportView, summary="Revoke an export (it can no longer be downloaded)")
def revoke_export(export_id: uuid.UUID, request: Request, p: Principal = Depends(require("exports:manage")),
                  conn: Connection = Depends(request_connection)) -> DataExportView:
    r = conn.execute(text(f"UPDATE novrsoc.data_exports SET revoked_at = now() WHERE id = :i AND revoked_at IS NULL RETURNING {_EXPORT_COLS}"),  # nosec B608  # interpolates the module constant(s) _EXPORT_COLS only; values bound
                     {"i": export_id}).first()
    if r is None:
        raise not_found("Active export not found")
    _audit(p, request, "DATA_EXPORT_REVOKED", "data_export", str(export_id))
    return _export_view(r)


# ---------------------------------------------------------------- teams and memberships (analyst onboarding)
def _team(conn: Connection, r) -> TeamView:
    members = conn.execute(text("""SELECT tm.user_id, u.email::text AS email, m.role_key, tm.team_role FROM novrsoc.team_members tm
                                   JOIN novrsoc.users u ON u.id = tm.user_id LEFT JOIN novrsoc.memberships m ON m.user_id = tm.user_id AND m.org_id = tm.org_id
                                   WHERE tm.team_id = :t ORDER BY tm.team_role, u.email"""), {"t": r.id}).all()
    return TeamView(id=r.id, name=r.name, description=r.description, created_at=r.created_at,
                    members=[TeamMemberView(user_id=m.user_id, email=m.email, role=m.role_key or "", team_role=m.team_role) for m in members])


@router.get("/teams", response_model=TeamList, summary="Analyst teams of the active organization")
def list_teams(p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> TeamList:
    return TeamList(items=[_team(conn, r) for r in conn.execute(text("SELECT * FROM novrsoc.teams ORDER BY name"))])


@router.post("/teams", response_model=TeamView, status_code=201, summary="Create a team")
def create_team(body: TeamCreate, request: Request, p: Principal = Depends(require("users:manage")),
                conn: Connection = Depends(request_connection)) -> TeamView:
    try:
        with conn.begin_nested():
            r = conn.execute(text("INSERT INTO novrsoc.teams (org_id, name, description) VALUES (:o, :n, :d) RETURNING *"),
                             {"o": p.org_id, "n": body.name, "d": body.description}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "A team with this name already exists")
    _audit(p, request, "TEAM_CREATED", "team", str(r.id), {"name": body.name})
    return _team(conn, r)


@router.post("/teams/{team_id}/members", response_model=TeamView, summary="Add a member of the organization to a team")
def add_member(team_id: uuid.UUID, body: TeamMemberAdd, request: Request, p: Principal = Depends(require("users:manage")),
               conn: Connection = Depends(request_connection)) -> TeamView:
    r = conn.execute(text("SELECT * FROM novrsoc.teams WHERE id = :i"), {"i": team_id}).first()
    if r is None:
        raise not_found("Team not found")
    if conn.execute(text("SELECT 1 FROM novrsoc.memberships WHERE org_id = :o AND user_id = :u"), {"o": p.org_id, "u": body.user_id}).first() is None:
        raise ApiError(422, "validation_error", "The user is not a member of this organization")
    conn.execute(text("""INSERT INTO novrsoc.team_members (team_id, org_id, user_id, team_role) VALUES (:t, :o, :u, :r)
                         ON CONFLICT (team_id, user_id) DO NOTHING"""), {"t": team_id, "o": p.org_id, "u": body.user_id, "r": body.team_role})
    _audit(p, request, "TEAM_MEMBER_ADDED", "team", str(team_id), {"user": str(body.user_id), "team_role": body.team_role})
    return _team(conn, r)


@router.delete("/teams/{team_id}/members/{user_id}", response_model=TeamView, summary="Remove a member from a team")
def remove_member(team_id: uuid.UUID, user_id: uuid.UUID, request: Request, p: Principal = Depends(require("users:manage")),
                  conn: Connection = Depends(request_connection)) -> TeamView:
    r = conn.execute(text("SELECT * FROM novrsoc.teams WHERE id = :i"), {"i": team_id}).first()
    if r is None or conn.execute(text("DELETE FROM novrsoc.team_members WHERE team_id = :t AND user_id = :u RETURNING user_id"),
                                 {"t": team_id, "u": user_id}).first() is None:
        raise not_found("Team member not found")
    _audit(p, request, "TEAM_MEMBER_REMOVED", "team", str(team_id), {"user": str(user_id)})
    return _team(conn, r)


def _memberships(conn: Connection, user_id: uuid.UUID) -> MembershipList:
    rows = conn.execute(text("""SELECT m.org_id, o.name, m.role_key, m.access_scope FROM novrsoc.memberships m
                                JOIN novrsoc.organizations o ON o.id = m.org_id WHERE m.user_id = :u ORDER BY m.access_scope, o.name"""),
                        {"u": user_id}).all()
    return MembershipList(user_id=user_id, items=[MembershipView(org_id=r.org_id, org_name=r.name, role=r.role_key, access_scope=r.access_scope)
                                                  for r in rows])


@router.get("/users/search", response_model=UserSearchList, summary="Find existing users across organizations (to assign, never duplicate)")
def search_users(q: str = Query(..., min_length=2, max_length=200), p: Principal = Depends(require("users:manage")),
                 conn: Connection = Depends(request_connection)) -> UserSearchList:
    _platform_admin(p)
    rows = conn.execute(text("""SELECT u.id, u.email::text AS email, u.display_name, u.status FROM novrsoc.users u
                                WHERE u.email ILIKE :q OR u.display_name ILIKE :q ORDER BY u.email LIMIT 25"""),
                        {"q": f"%{q.strip()}%"}).all()
    out = []
    for r in rows:
        ms = _memberships(conn, r.id).items
        home = next((m for m in ms if m.access_scope == "home"), None)
        out.append(UserSearchResult(id=r.id, email=r.email, display_name=r.display_name, status=r.status,
                                    home_org_id=home.org_id if home else None, home_org_name=home.org_name if home else None,
                                    role=home.role if home else None, memberships=ms))
    return UserSearchList(items=out)


@router.get("/users/{user_id}/memberships", response_model=MembershipList, summary="A user's organizations (home and assignments)")
def list_memberships(user_id: uuid.UUID, p: Principal = Depends(require("users:manage")),
                     conn: Connection = Depends(request_connection)) -> MembershipList:
    if conn.execute(text("SELECT 1 FROM novrsoc.users WHERE id = :u"), {"u": user_id}).first() is None:
        raise not_found("User not found")
    return _memberships(conn, user_id)


@router.post("/users/{user_id}/memberships", response_model=MembershipList, summary="Assign a user to another organization (analyst onboarding)")
def grant_membership(user_id: uuid.UUID, body: MembershipGrant, request: Request, p: Principal = Depends(require("users:manage")),
                     conn: Connection = Depends(request_connection)) -> MembershipList:
    home = conn.execute(text("SELECT role_key, org_id FROM novrsoc.memberships WHERE user_id = :u AND access_scope = 'home'"), {"u": user_id}).first()
    if home is None:
        raise not_found("User not found")
    if home.role_key in ("portal_user", "super_admin"):
        raise ApiError(422, "validation_error", f"A {home.role_key} account cannot be assigned to other organizations")
    if conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": home.org_id}).scalar() != "platform":
        raise ApiError(422, "validation_error", "Only NovrSOC platform staff can be assigned to other organizations: a client "
                       "organization's members never reach another organization")
    if body.access_scope == "operations" and home.role_key == "executive":
        raise ApiError(422, "validation_error", "Executives receive reporting assignments only")
    if conn.execute(text("SELECT kind FROM novrsoc.organizations WHERE id = :o"), {"o": body.org_id}).scalar() != "client":
        raise not_found("Client organization not found")
    try:
        with conn.begin_nested():
            conn.execute(text("""INSERT INTO novrsoc.memberships (user_id, org_id, role_key, access_scope) VALUES (:u, :o, :r, :s)"""),
                         {"u": user_id, "o": body.org_id, "r": home.role_key, "s": body.access_scope})
    except IntegrityError:
        raise ApiError(409, "conflict", "The user already has access to this organization")
    _audit(p, request, "MEMBERSHIP_GRANTED", "user", str(user_id), {"org": str(body.org_id), "scope": body.access_scope})
    return _memberships(conn, user_id)


@router.delete("/users/{user_id}/memberships/{org_id}", response_model=MembershipList, summary="Remove an assignment (never the home membership)")
def revoke_membership(user_id: uuid.UUID, org_id: uuid.UUID, request: Request, p: Principal = Depends(require("users:manage")),
                      conn: Connection = Depends(request_connection)) -> MembershipList:
    r = conn.execute(text("""DELETE FROM novrsoc.memberships WHERE user_id = :u AND org_id = :o AND access_scope <> 'home' RETURNING id"""),
                     {"u": user_id, "o": org_id}).first()
    if r is None:
        raise not_found("Assignment not found")
    _audit(p, request, "MEMBERSHIP_REVOKED", "user", str(user_id), {"org": str(org_id)})
    return _memberships(conn, user_id)


@router.get("/onboarding", response_model=OnboardingStatus, summary="Onboarding progress of the active organization")
def onboarding(p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> OnboardingStatus:
    org = conn.execute(text("SELECT id, slug, novrsoc.org_onboarding(id) AS steps FROM novrsoc.organizations WHERE id = :o"),
                       {"o": p.org_id}).one()
    return _onboarding(org.id, str(org.slug), org.steps)


# ---------------------------------------------------------------- platform analytics and health
@router.get("/analytics", response_model=PlatformAnalytics, summary="Platform analytics across organizations (counts only)")
def analytics(p: Principal = Depends(require("platform:monitor")), conn: Connection = Depends(request_connection)) -> PlatformAnalytics:
    rows = [OrgAnalyticsRow(**dict(r._mapping)) for r in conn.execute(text("SELECT * FROM novrsoc.platform_analytics()"))]
    totals = {k: sum(getattr(r, k) for r in rows) for k in ("users", "assets", "alerts_7d", "open_alerts", "open_cases", "open_findings",
                                                            "critical_findings")}
    totals["organizations"] = len(rows)
    return PlatformAnalytics(generated_at=_NOW(), organizations=rows, totals=totals)


_COMPONENT_LABEL = {"jobs_worker": "Background jobs", "nhai_worker": "NHAAI", "vms_worker": "NovrVMS", "forwarder": "NovrFORWARDER",
                    "response_bridge": "NovrSOAR", "ti_feeder": "Threat intelligence feeder"}
_CONNECTOR = {"connected": "ok", "local_fixture": "degraded", "unconfigured": "unconfigured", "unavailable": "failing", "error": "failing"}


@router.get("/health", response_model=PlatformHealth, summary="Platform health: measured component states, queues, workers and failures")
def health(p: Principal = Depends(require("platform:monitor")), conn: Connection = Depends(request_connection),
           settings: _Settings = Depends(_get_settings)) -> PlatformHealth:
    from app.main import expected_migration_head
    from app.routers.platform import _nhai
    h = conn.execute(text("SELECT novrsoc.platform_health()")).scalar()
    now = _NOW()
    c: list[ComponentHealth] = []
    db = h["database"]
    c.append(ComponentHealth(key="database", label="PostgreSQL", state="ok", checked_at=now,
                             detail=f"PostgreSQL {db['server_version']}, {round(db['size_bytes'] / 1048576, 1)} MiB, {db['connections']} connections"))
    rev = conn.execute(text("SELECT version_num FROM novrsoc.alembic_version")).scalar()
    head = expected_migration_head()
    c.append(ComponentHealth(key="migrations", label="Schema migrations", state="ok" if rev == head else "failing", checked_at=now,
                             detail=f"at {rev}, build expects {head}"))
    for st in _registry.wazuh_states(settings):
        c.append(ComponentHealth(key=st.connector, label={"wazuh_manager": "NovrSIEM", "wazuh_indexer": "NovrSIEM event store"}.get(st.connector, st.connector.replace("_", " ").title()), state=_CONNECTOR[st.state],
                                 detail=st.detail or st.state, checked_at=st.checked_at))
    nhai_mod, nvidia = _nhai(conn, settings)
    c.append(ComponentHealth(key="nhai", label="NHAAI inference", state=_CONNECTOR[nvidia.state], detail=nhai_mod.note, checked_at=nvidia.checked_at))
    c.append(ComponentHealth(key="soar_bridge", label="NovrSOAR", checked_at=now,
                             state="unconfigured" if not settings.soar_bridge_url else "unknown",
                             detail="Not configured: consequential steps fail closed." if not settings.soar_bridge_url else
                             "Configured; its state is established by each dispatch receipt (see SOAR failures below)."))
    workers = h["vms_workers"]
    stale = [w for w in workers if _dt.fromisoformat(w["received_at"]) < now - _td(seconds=180)]
    c.append(ComponentHealth(key="vms_workers", label="NovrVMS",
                             state="unconfigured" if not workers else "degraded" if stale else "ok",
                             detail=f"{len(workers)} NovrVMS instance(s), {len(stale)} stale" if workers else "NovrVMS has not reported."))
    last = h["ingest"]["last_batch_at"]
    c.append(ComponentHealth(key="forwarder", label="NovrFORWARDER",
                             state="unconfigured" if last is None else "ok" if _dt.fromisoformat(last) > now - _td(hours=1) else "degraded",
                             detail="No alert batch received yet." if last is None else f"Last batch {last}; {h['ingest']['batches_24h']} in 24 h; "
                                                                                       f"{h['ingest']['quarantined_24h']} quarantined"))
    q = h["nhai_queue"]
    oldest = q["oldest_queued_at"]
    c.append(ComponentHealth(key="nhai_queue", label="NHAAI job queue",
                             state="degraded" if oldest and _dt.fromisoformat(oldest) < now - _td(minutes=30) else "ok",
                             detail=f"{q['queued']} queued, {q['running']} running, {q['failed_24h']} failed in 24 h"))
    b = h["backups"]
    c.append(ComponentHealth(key="backups", label="Encrypted database backups",
                             state="unconfigured" if b["last_succeeded_at"] is None else
                             "ok" if _dt.fromisoformat(b["last_succeeded_at"]) > now - _td(hours=26) else "degraded",
                             detail="No backup recorded." if b["last_succeeded_at"] is None else
                             f"Last success {b['last_succeeded_at']}; last drill {b['last_drill_status'] or 'none'}"))
    for hb in conn.execute(text("SELECT * FROM novrsoc.platform_heartbeats ORDER BY component")):
        fresh = hb.last_seen_at > now - _td(minutes=10)
        c.append(ComponentHealth(key=hb.component, label=_COMPONENT_LABEL.get(hb.component, hb.component.replace("_", " ").title()), checked_at=hb.last_seen_at,
                                 state=hb.state if fresh else "failing", detail=hb.detail if fresh else f"No heartbeat since {hb.last_seen_at}"))
    if not any(x.key == "jobs_worker" for x in c):
        c.append(ComponentHealth(key="jobs_worker", label="Background jobs", state="unknown", detail="The background jobs service has not reported."))
    return PlatformHealth(generated_at=now, components=c, workers=workers, failures_24h=h["failures_24h"],
                          queues={"nhai": q, "soar": h["soar"], "vms": h["vms_jobs"], "ingest": h["ingest"]})


@router.get("/wazuh/quarantine", response_model=QuarantineSummary, summary="Alerts quarantined because no organization maps their groups")
def quarantine(p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> QuarantineSummary:
    n = conn.execute(text("SELECT count(*) FROM novrsoc.alert_quarantine WHERE received_at > now() - interval '24 hours'")).scalar()
    by = {r[0]: r[1] for r in conn.execute(text("SELECT reason, count(*) FROM novrsoc.alert_quarantine GROUP BY reason"))}
    groups = [r[0] for r in conn.execute(text("""SELECT DISTINCT g FROM novrsoc.alert_quarantine q, unnest(q.agent_groups) g
                                                 WHERE q.reason = 'no_organization_for_groups' ORDER BY g LIMIT 100"""))]
    srcs = []
    for r in conn.execute(text("""SELECT reason, coalesce(raw->>'location', '') AS loc, count(*) AS n, max(received_at) AS last
                                  FROM novrsoc.alert_quarantine
                                  WHERE reason IN ('unknown_log_source', 'log_source_disabled', 'manager_local_event')
                                  GROUP BY 1, 2 ORDER BY max(received_at) DESC LIMIT 100""")):
        kind, value = classify_location(r.loc)
        srcs.append(QuarantinedSource(kind=kind, value=value, reason=r.reason, events=r.n, last_seen_at=r.last))
    return QuarantineSummary(last_24h=n, by_reason=by, unmapped_groups=groups, unattributed_sources=srcs)


from app import portal as portals  # noqa: E402
from app.core.security import new_token, sha256  # noqa: E402
from app.connectors.base import ConnectorError as _ConnectorError  # noqa: E402
from novrsoc_contracts.v1.portal import (AgentGroupView, InvitationCreate, InvitationCreated, InvitationList, InvitationView,  # noqa: E402
                                         LogoUpload, OrgPortalUpdate, OrgPortalView)


# ================================================================ organization portals, branding, invitations, agent group
def _in_org(conn: Connection, org_id: uuid.UUID) -> None:
    conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org_id)})


def _org_row(conn: Connection, org_id: uuid.UUID):
    r = conn.execute(text("""SELECT id, slug::text AS slug, name, kind, status, portal_subdomain::text AS sub, portal_enabled,
                                    brand_display_name, brand_primary_color, brand_secondary_color, brand_logo_sha256
                             FROM novrsoc.organizations WHERE id = :o"""), {"o": org_id}).first()
    if r is None:
        raise not_found("Organization not found")
    return r


def _portal_view(r, settings: _Settings) -> OrgPortalView:
    warnings = []
    c = portals.contrast(r.brand_primary_color, "#ffffff") if r.brand_primary_color else None
    if r.portal_enabled and not settings.portal_base_domain:
        warnings.append("This installation has no portal base domain: the portal is not reachable until one is configured.")
    applied = portals.theme_for(r.brand_primary_color) is not None
    if r.brand_primary_color and not applied:
        warnings.append(f"The primary color is not applied to the portal theme: it needs a contrast of at least "
                        f"{portals.THEME_MIN_CONTRAST}:1 against white (it has {c}:1). The logo and name are still shown.")
    url = portals.base_url(settings, r.sub, r.portal_enabled) if r.portal_enabled and settings.portal_base_domain else None
    return OrgPortalView(portal_subdomain=r.sub, portal_enabled=r.portal_enabled, url=url, display_name=r.brand_display_name or r.name,
                         primary_color=r.brand_primary_color, secondary_color=r.brand_secondary_color,
                         text_on_primary=portals.text_on(r.brand_primary_color) if r.brand_primary_color else None,
                         contrast_primary_on_white=c, has_logo=r.brand_logo_sha256 is not None, logo_sha256=r.brand_logo_sha256,
                         theme_applied=applied, warnings=warnings)


@router.get("/organizations/{org_id}/portal", response_model=OrgPortalView, summary="An organization's portal address and branding")
def get_portal(org_id: uuid.UUID, p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection),
               settings: _Settings = Depends(_get_settings)) -> OrgPortalView:
    _platform_admin(p)
    return _portal_view(_org_row(conn, org_id), settings)


@router.put("/organizations/{org_id}/portal", response_model=OrgPortalView, summary="Set an organization's portal and branding (audited)")
def put_portal(org_id: uuid.UUID, body: OrgPortalUpdate, request: Request, p: Principal = Depends(require("users:manage")),
               conn: Connection = Depends(request_connection), settings: _Settings = Depends(_get_settings)) -> OrgPortalView:
    _platform_admin(p)
    cur = _org_row(conn, org_id)
    if cur.kind != "client" and (body.portal_enabled or body.portal_subdomain):
        raise ApiError(422, "validation_error", "Portals are for client organizations; the platform has the platform address")
    sub = body.portal_subdomain.lower() if body.portal_subdomain else None
    if sub in portals.RESERVED:
        raise ApiError(422, "subdomain_reserved", f"'{sub}' is reserved")
    if body.portal_enabled and not sub:
        raise ApiError(422, "validation_error", "Enabling a portal needs a subdomain")
    if body.portal_enabled and cur.status != "active":
        raise ApiError(409, "conflict", "Only an active organization can have an enabled portal")
    primary = body.primary_color.lower() if body.primary_color else None
    secondary = body.secondary_color.lower() if body.secondary_color else None
    try:
        with conn.begin_nested():
            conn.execute(text("""UPDATE novrsoc.organizations SET portal_subdomain = :s, portal_enabled = :e, brand_display_name = :d,
                                   brand_primary_color = :p1, brand_secondary_color = :p2, updated_at = now() WHERE id = :o"""),
                         {"s": sub, "e": body.portal_enabled, "d": body.display_name.strip(), "p1": primary, "p2": secondary, "o": org_id})
    except IntegrityError:
        raise ApiError(409, "subdomain_taken", "Another organization already uses this subdomain") from None
    changed = {k: [a, b] for k, a, b in (("portal_subdomain", cur.sub, sub), ("portal_enabled", cur.portal_enabled, body.portal_enabled),
                                         ("display_name", cur.brand_display_name, body.display_name.strip()),
                                         ("primary_color", cur.brand_primary_color, primary),
                                         ("secondary_color", cur.brand_secondary_color, secondary)) if a != b}
    if changed:
        _audit(p, request, "ORG_PORTAL_UPDATED", "organization", str(org_id), {"changed": changed})
    if body.portal_enabled and not cur.portal_enabled:
        # Members signed in on the platform address before the portal existed sign in again at the portal.
        ended = conn.execute(text("SELECT novrsoc.admin_end_platform_sessions(:o)"), {"o": org_id}).scalar()
        _audit(p, request, "ORG_PORTAL_ENABLED", "organization", str(org_id), {"platform_sessions_ended": ended})
    return _portal_view(_org_row(conn, org_id), settings)


@router.put("/organizations/{org_id}/logo", response_model=OrgPortalView, summary="Upload an organization's logo (PNG, JPEG, WebP; audited)")
def put_logo(org_id: uuid.UUID, body: LogoUpload, request: Request, p: Principal = Depends(require("users:manage")),
             conn: Connection = Depends(request_connection), settings: _Settings = Depends(_get_settings)) -> OrgPortalView:
    _platform_admin(p)
    _org_row(conn, org_id)
    data, digest = portals.check_logo(body.content_type, body.data_base64)
    conn.execute(text("""UPDATE novrsoc.organizations SET brand_logo = :b, brand_logo_type = :t, brand_logo_sha256 = :h, updated_at = now()
                         WHERE id = :o"""), {"b": data, "t": body.content_type, "h": digest, "o": org_id})
    _audit(p, request, "ORG_LOGO_UPDATED", "organization", str(org_id), {"bytes": len(data), "sha256": digest, "type": body.content_type})
    return _portal_view(_org_row(conn, org_id), settings)


@router.delete("/organizations/{org_id}/logo", response_model=OrgPortalView, summary="Remove an organization's logo (audited)")
def delete_logo(org_id: uuid.UUID, request: Request, p: Principal = Depends(require("users:manage")),
                conn: Connection = Depends(request_connection), settings: _Settings = Depends(_get_settings)) -> OrgPortalView:
    _platform_admin(p)
    _org_row(conn, org_id)
    conn.execute(text("UPDATE novrsoc.organizations SET brand_logo = NULL, brand_logo_type = NULL, brand_logo_sha256 = NULL WHERE id = :o"),
                 {"o": org_id})
    _audit(p, request, "ORG_LOGO_REMOVED", "organization", str(org_id), {})
    return _portal_view(_org_row(conn, org_id), settings)


def _invitation(r) -> InvitationView:
    now = _NOW()
    state = "revoked" if r.revoked_at else "accepted" if r.accepted_at else "expired" if r.expires_at <= now else "open"
    return InvitationView(id=r.id, email=str(r.email), role=r.role_key, state=state, invited_label=r.invited_label, created_at=r.created_at,
                          expires_at=r.expires_at, accepted_at=r.accepted_at)


@router.get("/organizations/{org_id}/invitations", response_model=InvitationList, summary="Invitations of an organization")
def list_invitations(org_id: uuid.UUID, p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection)) -> InvitationList:
    _platform_admin(p)
    _org_row(conn, org_id)
    _in_org(conn, org_id)
    rows = conn.execute(text("SELECT * FROM novrsoc.user_invitations ORDER BY created_at DESC LIMIT 200")).all()
    _in_org(conn, p.org_id)
    return InvitationList(items=[_invitation(r) for r in rows])


@router.post("/organizations/{org_id}/invitations", response_model=InvitationCreated, status_code=201,
             summary="Invite an organization administrator or member (the link is shown once; audited)")
def create_invitation(org_id: uuid.UUID, body: InvitationCreate, request: Request, p: Principal = Depends(require("users:manage")),
                      conn: Connection = Depends(request_connection), settings: _Settings = Depends(_get_settings)) -> InvitationCreated:
    _platform_admin(p)
    org = _org_row(conn, org_id)
    if org.kind != "client" or org.status != "active":
        raise ApiError(409, "conflict", "Invitations are for active client organizations")
    if body.role in ("soc_manager", "analyst"):
        raise ApiError(422, "validation_error", "A client organization's members are client_admin, executive or portal_user accounts; NovrSOC "
                       "operators belong to the platform organization")
    email = body.email.strip().lower()
    if conn.execute(text("SELECT 1 FROM novrsoc.users WHERE email = :e"), {"e": email}).first():   # platform administrators see users
        raise ApiError(409, "account_exists", "An account with this email already exists: add it to the organization as a member instead")
    token = new_token()
    _in_org(conn, org_id)
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.user_invitations (org_id, email, role_key, token_hash, invited_by, invited_label,
                                                                          expires_at)
                                     VALUES (:o, :e, :r, :h, :u, :l, now() + make_interval(hours => :ttl)) RETURNING *"""),
                             {"o": org_id, "e": email, "r": body.role, "h": sha256(token), "u": p.user_id, "l": p.email,
                              "ttl": settings.invitation_ttl_hours}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "An open invitation for this email already exists: revoke it first") from None
    finally:
        _in_org(conn, p.org_id)
    _audit(p, request, "INVITATION_CREATED", "invitation", str(r.id), {"org": org.slug, "email": email, "role": body.role})
    link = f"{portals.base_url(settings, org.sub, org.portal_enabled)}/invite#{token}"
    from app.notify import email as mail
    delivery = "not requested"
    if body.send_email:
        delivery = mail.send(settings, [email], f"Your NovrSOC portal invitation ({org.name})",
                             f"You have been invited to {org.name}'s NovrSOC security portal.\n"
                             f"Open this one-time link to create your account (it expires in {settings.invitation_ttl_hours} hours):\n"
                             f"{link}")
        _audit(p, request, "INVITATION_EMAILED", "invitation", str(r.id), {"delivery": delivery})
    return InvitationCreated(invitation=_invitation(r), link=link, delivery=delivery)


@router.post("/organizations/{org_id}/invitations/{invitation_id}/revoke", response_model=InvitationView, summary="Revoke an invitation (audited)")
def revoke_invitation(org_id: uuid.UUID, invitation_id: uuid.UUID, request: Request, p: Principal = Depends(require("users:manage")),
                      conn: Connection = Depends(request_connection)) -> InvitationView:
    _platform_admin(p)
    _org_row(conn, org_id)
    _in_org(conn, org_id)
    r = conn.execute(text("""UPDATE novrsoc.user_invitations SET revoked_at = now()
                             WHERE id = :i AND accepted_at IS NULL AND revoked_at IS NULL RETURNING *"""), {"i": invitation_id}).first()
    _in_org(conn, p.org_id)
    if r is None:
        raise not_found("No open invitation with this id")
    _audit(p, request, "INVITATION_REVOKED", "invitation", str(invitation_id), {"email": str(r.email)})
    return _invitation(r)


@router.get("/organizations/{org_id}/agent-group", response_model=AgentGroupView, summary="The organization's provisioned agent group")
def get_agent_group(org_id: uuid.UUID, p: Principal = Depends(require("users:manage")), conn: Connection = Depends(request_connection),
                    settings: _Settings = Depends(_get_settings)) -> AgentGroupView:
    _platform_admin(p)
    _org_row(conn, org_id)
    _in_org(conn, org_id)
    g = conn.execute(text("SELECT group_name, created_at FROM novrsoc.wazuh_group_mappings WHERE provisioned")).first()
    _in_org(conn, p.org_id)
    on, detail = _on_manager(settings, g.group_name, create=False) if g else (None, "")
    return AgentGroupView(provisioned=g is not None, group_name=g.group_name if g else None, created_at=g.created_at if g else None,
                          on_manager=on, manager_detail=detail)


def _on_manager(settings: _Settings, group: str, *, create: bool) -> tuple[bool | None, str]:
    """Whether the group exists on the NovrSIEM manager (created now when `create`). None: enrollment not configured."""
    client = _registry.enrollment(settings)
    if client is None:
        return None, _registry.enrollment_problem(settings) or ""
    try:
        if create:
            return True, "created on the NovrSIEM manager" if client.ensure_group(group) else "present on the NovrSIEM manager"
        return client.has_group(group), ""
    except _ConnectorError as e:
        return False, f"NovrSIEM: {e}"[:300]


@router.post("/organizations/{org_id}/agent-group", response_model=AgentGroupView,
             summary="Provision the organization's agent group: an unguessable name, mapped to it (idempotent; audited)")
def provision_agent_group(org_id: uuid.UUID, request: Request, p: Principal = Depends(require("users:manage")),
                          conn: Connection = Depends(request_connection), settings: _Settings = Depends(_get_settings)) -> AgentGroupView:
    _platform_admin(p)
    org = _org_row(conn, org_id)
    if org.kind != "client" or org.status != "active":
        raise ApiError(409, "conflict", "Agent groups are provisioned for active client organizations")
    _in_org(conn, org_id)
    try:
        g = conn.execute(text("SELECT group_name, created_at FROM novrsoc.wazuh_group_mappings WHERE provisioned")).first()
        if g is None:
            name = portals.provisioned_group_name(org.slug)
            g = conn.execute(text("""INSERT INTO novrsoc.wazuh_group_mappings (org_id, group_name, created_by, provisioned)
                                     VALUES (:o, :g, :u, true) RETURNING group_name, created_at"""),
                             {"o": org_id, "g": name, "u": p.user_id}).one()
            _audit(p, request, "AGENT_GROUP_PROVISIONED", "wazuh_group", g.group_name, {"org": org.slug})
    finally:
        _in_org(conn, p.org_id)
    on, detail = _on_manager(settings, g.group_name, create=True)
    if on:
        _audit(p, request, "AGENT_GROUP_ON_MANAGER", "wazuh_group", g.group_name, {"detail": detail})
    return AgentGroupView(provisioned=True, group_name=g.group_name, created_at=g.created_at, on_manager=on, manager_detail=detail)
