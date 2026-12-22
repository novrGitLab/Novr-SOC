"""NovrAgent: the supervisor's heartbeat, per-asset component and coverage views, Greenbone controller registry, identity conflicts.

  POST /heartbeat                        the supervisor reports (PUBLIC: its device credential, a bearer secret issued once at
                                         enrollment and stored only as a SHA-256, is the only key; revoked or removed devices are refused)
  GET  /assets/{id}/coverage             the three coverage dimensions, components and addresses of one asset (assets:read)
  POST /assets/{id}/components/{name}/revoke   revoke a device or vendor-agent record (assets:manage)
  GET/POST /controllers, POST /controllers/{id}/enabled   Greenbone Agent Controller registry (assets:manage to change)
  GET /conflicts, POST /conflicts/{id}/resolve            identity conflicts that need a person (assets:manage to resolve)

The API never talks to a vendor controller itself: controller operations run in the VMS worker, which holds the Greenbone access.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.assets import components as comp
from app.audit import service as audit
from app.auth.deps import Principal, ServicePrincipal, client_ip, current_service, require
from app.core.errors import ApiError, forbidden, not_found
from app.core.ratelimit import limited
from app.core.security import sha256
from app.db.session import request_connection, set_context
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.novragent import (AddressView, AssetCoverageView, ComponentView, IdentityConflictList, IdentityConflictResolve, IdentityConflictView, ControllerCreate,
                                            ControllerEnable, ControllerView, DimensionView, GreenboneSnapshot, GreenboneSnapshotAck, NovragentHeartbeat,
                                            NovragentHeartbeatAck, WorkerController)

MODULE = ModuleInfo(name="novragent", workstream="C", prefix="/api/v1/novragent",
                    summary="NovrAgent device heartbeat, independent Wazuh and Greenbone agent components, coverage and identity conflicts")
router = APIRouter(prefix="/api/v1/novragent", tags=["novragent"], responses=ERRORS)

_REFUSED = ApiError(401, "unauthorized", "The device credential is not valid.")


def _dim(d) -> DimensionView:
    return DimensionView(state=d.state, reason=d.reason, last_evidence_at=d.last_evidence_at, vendor_maturity=d.vendor_maturity)


@router.post("/heartbeat", response_model=NovragentHeartbeatAck, dependencies=[Depends(limited("device"))],
             summary="NovrAgent supervisor: report health, managed vendor agents and addresses (device credential)")
def heartbeat(body: NovragentHeartbeat, request: Request, authorization: str | None = Header(default=None),
              conn: Connection = Depends(request_connection)) -> NovragentHeartbeatAck:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not (20 <= len(token) <= 200):
        raise _REFUSED
    digest = sha256(token)
    org_id = conn.execute(text("SELECT novrsoc.novragent_device_org(:h)"), {"h": digest}).scalar()
    if org_id is None:
        raise _REFUSED
    set_context(conn, org_id=org_id)
    out = comp.apply_heartbeat(conn, digest, body.model_dump(mode="json"))
    if not out["accepted"]:
        raise _REFUSED
    return NovragentHeartbeatAck(accepted=True, server_time=datetime.now(timezone.utc))


@router.get("/assets/{asset_id}/coverage", response_model=AssetCoverageView, summary="Independent Wazuh, Greenbone-agent and network coverage of an asset")
def asset_coverage(asset_id: uuid.UUID, p: Principal = Depends(require("assets:read")), conn: Connection = Depends(request_connection)) -> AssetCoverageView:
    if conn.execute(text("SELECT 1 FROM novrsoc.assets WHERE id = :a"), {"a": asset_id}).first() is None:
        raise not_found("Asset not found")
    cv = comp.coverage_for_asset(conn, asset_id)
    comps = conn.execute(text("""SELECT id, component, status, external_id, manager_ref, version, platform, architecture, last_seen_at, last_report_at, last_error_code
                                 FROM novrsoc.asset_components WHERE asset_id = :a AND status NOT IN ('removed') ORDER BY component, created_at DESC"""), {"a": asset_id}).all()
    addrs = conn.execute(text("""SELECT host(address) AS address, family, interface_name, CAST(mac AS text) AS mac, source, first_seen_at, last_seen_at, active
                                 FROM novrsoc.asset_ip_observations WHERE asset_id = :a ORDER BY active DESC, last_seen_at DESC LIMIT 200"""), {"a": asset_id}).all()
    conflicts = conn.execute(text("SELECT count(*) FROM novrsoc.identity_conflicts WHERE status = 'open' AND :a = ANY(candidate_asset_ids)"), {"a": asset_id}).scalar()
    return AssetCoverageView(asset_id=asset_id, overall=cv.overall, missing=list(cv.missing), wazuh=_dim(cv.wazuh), greenbone_agent=_dim(cv.greenbone_agent),
                             network=_dim(cv.network), components=[ComponentView(**r._mapping) for r in comps],
                             addresses=[AddressView(**r._mapping) for r in addrs], open_identity_conflicts=conflicts)


@router.post("/assets/{asset_id}/components/{component}/revoke", status_code=204, summary="Revoke a NovrAgent, Wazuh or Greenbone agent record of an asset")
def revoke(asset_id: uuid.UUID, component: str, request: Request, p: Principal = Depends(require("assets:manage")),
           conn: Connection = Depends(request_connection)) -> None:
    if component not in comp.COMPONENTS:
        raise not_found("Component not found")
    if comp.revoke_component(conn, asset_id, component, actor=p.email) == 0:
        raise not_found("No active component of that kind on this asset")
    audit.record("ASSET_COMPONENT_REVOKED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="asset",
                 resource_id=str(asset_id), request_id=request.state.request_id, ip=client_ip(request), details={"component": component})


_CTL = "id, name, endpoint_url, cert_sha256, gmp_credential_ref, product_version, enabled, last_checked_at, last_state"


@router.get("/controllers", response_model=list[ControllerView], summary="Greenbone Agent Controllers registered for the active organization")
def controllers(p: Principal = Depends(require("assets:read")), conn: Connection = Depends(request_connection)) -> list[ControllerView]:
    return [ControllerView(**r._mapping) for r in conn.execute(text(f"SELECT {_CTL} FROM novrsoc.greenbone_controllers ORDER BY name"))]  # nosec B608  # fixed column list


@router.post("/controllers", response_model=ControllerView, status_code=201, summary="Register a Greenbone Agent Controller (disabled until enabled)")
def create_controller(body: ControllerCreate, request: Request, p: Principal = Depends(require("assets:manage")),
                      conn: Connection = Depends(request_connection)) -> ControllerView:
    if conn.execute(text("SELECT 1 FROM novrsoc.greenbone_controllers WHERE lower(name) = lower(:n)"), {"n": body.name}).first():
        raise ApiError(409, "conflict", "A controller with this name already exists.")
    r = conn.execute(text(f"""INSERT INTO novrsoc.greenbone_controllers (org_id, name, endpoint_url, cert_sha256, gmp_credential_ref, product_version)
                              VALUES (novrsoc.app_org(), :n, :u, :c, :g, :v) RETURNING {_CTL}"""),  # nosec B608  # fixed column list
                     {"n": body.name, "u": body.endpoint_url, "c": body.cert_sha256, "g": body.gmp_credential_ref, "v": body.product_version}).one()
    audit.record("GREENBONE_CONTROLLER_REGISTERED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="greenbone_controller",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request), details={"name": body.name})
    return ControllerView(**r._mapping)


@router.post("/controllers/{controller_id}/enabled", response_model=ControllerView, summary="Enable or disable a registered controller")
def enable_controller(controller_id: uuid.UUID, body: ControllerEnable, request: Request, p: Principal = Depends(require("assets:manage")),
                      conn: Connection = Depends(request_connection)) -> ControllerView:
    r = conn.execute(text(f"UPDATE novrsoc.greenbone_controllers SET enabled = :e, updated_at = now() WHERE id = :i RETURNING {_CTL}"),  # nosec B608  # fixed column list
                     {"e": body.enabled, "i": controller_id}).first()
    if r is None:
        raise not_found("Controller not found")
    audit.record("GREENBONE_CONTROLLER_ENABLED" if body.enabled else "GREENBONE_CONTROLLER_DISABLED", "success", org_id=p.org_id, actor_id=p.user_id,
                 actor_label=p.email, resource_type="greenbone_controller", resource_id=str(controller_id), request_id=request.state.request_id,
                 ip=client_ip(request))
    return ControllerView(**r._mapping)


@router.get("/conflicts", response_model=IdentityConflictList, summary="Identity conflicts of the active organization (open first)")
def conflicts(p: Principal = Depends(require("assets:read")), conn: Connection = Depends(request_connection)) -> IdentityConflictList:
    rows = conn.execute(text("""SELECT id, reason, source, candidate_asset_ids, status, created_at, resolved_at, resolution_note FROM novrsoc.identity_conflicts
                                ORDER BY (status = 'open') DESC, created_at DESC LIMIT 200""")).all()
    return IdentityConflictList(items=[IdentityConflictView(**r._mapping) for r in rows])


@router.post("/conflicts/{conflict_id}/resolve", response_model=IdentityConflictView, summary="Record how an identity conflict was resolved (nothing is merged automatically)")
def resolve_conflict(conflict_id: uuid.UUID, body: IdentityConflictResolve, request: Request, p: Principal = Depends(require("assets:manage")),
                     conn: Connection = Depends(request_connection)) -> IdentityConflictView:
    r = conn.execute(text("""UPDATE novrsoc.identity_conflicts SET status = :s, resolution_note = :n, resolved_by = :u, resolved_at = now()
                             WHERE id = :i AND status = 'open' RETURNING id, reason, source, candidate_asset_ids, status, created_at, resolved_at, resolution_note"""),
                     {"s": body.status, "n": body.note, "u": p.user_id, "i": conflict_id}).first()
    if r is None:
        raise not_found("No open conflict with that id")
    audit.record("IDENTITY_CONFLICT_RESOLVED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="identity_conflict",
                 resource_id=str(conflict_id), request_id=request.state.request_id, ip=client_ip(request), details={"status": body.status})
    return IdentityConflictView(**r._mapping)


# ---------------------------------------------------------------- the VMS worker (machine identity of ONE organization)
def _worker(s: ServicePrincipal, request: Request, conn: Connection) -> None:
    if s.kind != "vms_worker" or "vms:worker" not in s.scopes:
        audit.record("NOVRAGENT_WORKER_REFUSED", "denied", org_id=s.org_id, actor_type="service", actor_id=s.identity_id, resource_type="service_identity",
                     resource_id=str(s.identity_id), request_id=request.state.request_id, ip=client_ip(request))
        raise forbidden("Only a vms_worker identity with the vms:worker scope may use the worker protocol")
    conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(s.org_id)})


@router.get("/worker/greenbone/controllers", response_model=list[WorkerController], summary="VMS worker: the organization's enabled Greenbone controllers")
def worker_controllers(request: Request, s: ServicePrincipal = Depends(current_service), conn: Connection = Depends(request_connection)) -> list[WorkerController]:
    _worker(s, request, conn)
    return [WorkerController(**r._mapping) for r in conn.execute(text("SELECT id, name, endpoint_url, enabled FROM novrsoc.greenbone_controllers WHERE enabled ORDER BY name"))]


@router.post("/worker/greenbone/snapshot", response_model=GreenboneSnapshotAck,
             summary="VMS worker: the agents one Greenbone Agent Controller reports (controller state only; never a report or a finding)")
def worker_snapshot(body: GreenboneSnapshot, request: Request, s: ServicePrincipal = Depends(current_service),
                    conn: Connection = Depends(request_connection)) -> GreenboneSnapshotAck:
    _worker(s, request, conn)
    if conn.execute(text("SELECT 1 FROM novrsoc.greenbone_controllers WHERE id = :i AND enabled"), {"i": body.controller_id}).first() is None:
        raise not_found("Controller not found or not enabled")
    conn.execute(text("UPDATE novrsoc.greenbone_controllers SET last_checked_at = now(), last_state = :s WHERE id = :i"), {"s": body.state, "i": body.controller_id})
    out = comp.ingest_controller_agents(conn, body.controller_id, [a.model_dump(mode="json") for a in body.agents]) if body.state == "reachable" else \
        {"updated": 0, "linked": 0, "awaiting_authorization": 0, "unlinked": 0, "conflicts_opened": 0}
    if body.state != "reachable":
        # an unreachable controller makes every agent of it unverifiable now: disconnected, never silently current
        conn.execute(text("""UPDATE novrsoc.asset_components SET status = 'disconnected', updated_at = now() WHERE component = 'greenbone_agent'
                             AND controller_id = :c AND status = 'enrolled'"""), {"c": body.controller_id})
    audit.record("GREENBONE_CONTROLLER_SYNCED", "success" if body.state == "reachable" else "failure", org_id=s.org_id, actor_type="service", actor_id=s.identity_id,
                 resource_type="greenbone_controller", resource_id=str(body.controller_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"state": body.state, **out})
    return GreenboneSnapshotAck(**out)
