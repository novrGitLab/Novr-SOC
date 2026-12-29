"""Private networks: a customer registers a network, declares the ranges it owns, installs a Linux connector inside it, and watches
its health (migration 0044).

  * Registering a network or a range authorizes NOTHING. A range is `pending` until a platform administrator approves it
    (networks:approve); a route and an access policy exist in the private network service only for approved ranges; and scanning
    authorization (VLM) stays a separate, explicit decision.
  * A connector enrolls with a single-use, expiring, revocable ticket (only its SHA-256 is stored), receives ONE machine credential
    (a service identity of kind network_connector, revocable like every other) and a one-time key to join the private network.
  * The connector reports every minute with a strictly increasing sequence number (replays are refused). Revocation invalidates its
    credential at once and removes its peer; the connector then leaves the network and deletes its credential.
  * Every change is audited (audit_events) and shown in the network's own activity timeline (network_events).
No browser ever reaches the private network service; the API holds its credentials.
"""
from __future__ import annotations

import hashlib
import ipaddress
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path as FilePath

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from app import portal as portals
from app.audit import service as audit
from app.auth.deps import Principal, ServicePrincipal, client_ip, current_service, require
from app.connectors.base import ConnectorError
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, forbidden, not_found
from app.core.ratelimit import limited
from app.core.security import new_machine_credential, new_token, sha256
from app.db.session import request_connection, set_context
from app.modules import ModuleInfo
from app.modules.private_networks import discovery, service as svc
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.networks import (CidrCreate, CidrDecision, CidrView, NetworkConnectorCreate, ConnectorEnrollRequest, ConnectorEnrollResult,
                                           ConnectorHeartbeat, ConnectorHeartbeatResult, ConnectorInstall, ConnectorView, NetworkAssetList,
                                           NetworkAssetView, NetworkCreate, NetworkDetail, NetworkEventList, NetworkEventView, NetworkList,
                                           NetworkScanScope, NetworkSummary, NetworkTotals, NetworkUpdate, NetworkVerification, OverlayEnrollment, ServiceState,
                                           VerifyHost, AdoptResult, DiscoveryAck, NetworkDiscoveryReport, DiscoveryRunCreate, DiscoveryRunList, DiscoveryRunView,
                                           DiscoveryTask, HostDetail, HostEventView, HostFinding, HostList, HostSelection, HostView, ServiceView)

MODULE = ModuleInfo(name="private_networks", workstream="C", prefix="/api/v1/private-networks",
                    summary="Customer private networks: registered ranges (approved separately), Linux connectors and their health")
router = APIRouter(prefix="/api/v1/private-networks", tags=["private_networks"], responses=ERRORS)

_DIR = FilePath(__file__).parent / "connector"
_GONE = "This installation link is not valid, has expired or was already used. Generate a new one in your portal."
NetworkId = Path(...)
SCOPE = "network:connector"

_CONNECTOR_STATE = """CASE WHEN k.status = 'revoked' THEN 'revoked' WHEN k.status = 'pending' THEN 'pending'
                           WHEN k.last_seen_at > now() - make_interval(secs => :stale) THEN 'online' ELSE 'offline' END"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- views
def _network_row(conn: Connection, network_id: uuid.UUID):
    r = conn.execute(text("SELECT * FROM novrsoc.private_networks WHERE id = :i"), {"i": network_id}).mappings().first()
    if r is None:
        raise not_found("Network not found")
    return r


def _summaries(conn: Connection, settings: Settings, network_id: uuid.UUID | None = None) -> list[NetworkSummary]:
    rows = conn.execute(text("""
        SELECT n.id, n.name, n.description, n.environment, n.status, n.created_at, n.overlay_model, n.last_sync_at, n.last_sync_error,
          host(n.verify_target) AS verify_target, n.verify_port,
          (SELECT count(*) FROM novrsoc.network_cidrs c WHERE c.network_id = n.id AND c.status = 'approved') AS cidrs_approved,
          (SELECT count(*) FROM novrsoc.network_cidrs c WHERE c.network_id = n.id AND c.status = 'approved'
              AND c.netbird_resource_id <> '' AND c.netbird_policy_id <> '') AS resources,
          (SELECT count(*) FROM novrsoc.network_cidrs c WHERE c.network_id = n.id AND c.status = 'pending') AS cidrs_pending,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status <> 'revoked') AS total,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled') AS enrolled,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled'
              AND k.last_seen_at > now() - make_interval(secs => :stale)) AS online,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled' AND k.netbird_peer_id <> '') AS peers_joined,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled' AND k.peer_connected
              AND k.peer_checked_at > now() - make_interval(secs => :peer_stale)) AS peers_connected,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled' AND k.netbird_router_id <> '') AS routers,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled' AND k.lan_state = 'passed'
              AND k.lan_target = n.verify_target AND k.lan_checked_at > now() - make_interval(secs => :lan_stale)) AS lan_passed,
          (SELECT count(*) FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled' AND k.lan_state = 'failed'
              AND k.lan_target = n.verify_target) AS lan_failed,
          (SELECT max(k.last_seen_at) FROM novrsoc.network_connectors k WHERE k.network_id = n.id) AS last_seen_at
        FROM novrsoc.private_networks n WHERE (CAST(:id AS uuid) IS NULL OR n.id = :id) ORDER BY lower(n.name)"""),
        {"stale": svc.stale_seconds(settings), "peer_stale": 10 * 60, "lan_stale": 15 * 60, "id": network_id}).mappings().all()
    out = []
    scanner = svc.scanner_state(settings) if any(r["resources"] for r in rows) else None
    for r in rows:
        facts = {"total": r["total"], "enrolled": r["enrolled"], "approved": r["cidrs_approved"], "peers_joined": r["peers_joined"], "resources": r["resources"],
                 "routers": r["routers"], "online": r["online"], "peers_connected": r["peers_connected"], "lan_passed": r["lan_passed"], "lan_failed": r["lan_failed"],
                 "scanner": scanner}
        state, reason = svc.operational_state(r, facts)
        out.append(NetworkSummary(id=r["id"], name=r["name"], description=r["description"], environment=r["environment"], status=r["status"],
                                  connection=svc.connection(r, r["enrolled"], r["online"], r["total"]), cidrs_approved=r["cidrs_approved"],
                                  cidrs_pending=r["cidrs_pending"], connectors_online=r["online"], connectors_total=r["total"],
                                  last_seen_at=r["last_seen_at"], created_at=r["created_at"], state=state, state_reason=reason,
                                  routing_model="current" if r["overlay_model"] == "networks" else "legacy", last_sync_at=r["last_sync_at"],
                                  last_sync_error=r["last_sync_error"], verify_target=r["verify_target"], verify_port=r["verify_port"]))
    return out


def _cidr_views(conn: Connection, network_id: uuid.UUID) -> list[CidrView]:
    rows = conn.execute(text("""SELECT id, cidr::text AS cidr, status, note, decided_label, decided_at, created_at, (netbird_route_id <> '' OR (netbird_resource_id <> '' AND netbird_policy_id <> '')) AS routed
                                FROM novrsoc.network_cidrs WHERE network_id = :n ORDER BY cidr"""), {"n": network_id}).mappings().all()
    return [CidrView(**r) for r in rows]


def _connector_views(conn: Connection, settings: Settings, network_id: uuid.UUID, connector_id: uuid.UUID | None = None) -> list[ConnectorView]:
    approved = {r[0] for r in conn.execute(text("SELECT cidr::text FROM novrsoc.network_cidrs WHERE network_id = :n AND status = 'approved'"), {"n": network_id})}
    rows = conn.execute(text(f"""
        SELECT k.id, k.network_id, k.name, k.status, ({_CONNECTOR_STATE}) AS state, k.hostname, k.os, k.version, k.last_seen_at,
               k.enrolled_at, k.revoked_at, k.advertised_routes, (k.netbird_peer_id <> '') AS peer_joined, k.peer_connected, k.peer_checked_at,
               (k.netbird_router_id <> '') AS routing_peer, k.lan_state, k.lan_detail, k.lan_checked_at,
               (SELECT max(t.expires_at) FROM novrsoc.connector_enrollment_tickets t
                 WHERE t.connector_id = k.id AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()) AS ticket_expires_at
          FROM novrsoc.network_connectors k WHERE k.network_id = :n AND (CAST(:c AS uuid) IS NULL OR k.id = :c)
         ORDER BY k.created_at"""), {"n": network_id, "c": connector_id, "stale": svc.stale_seconds(settings)}).mappings().all()  # nosec B608
    return [ConnectorView(**{**r, "advertised_routes": list(r["advertised_routes"] or []),
                             "unapproved_routes": sorted(set(r["advertised_routes"] or []) - approved) if r["status"] == "enrolled" else []}) for r in rows]


def _detail(conn: Connection, settings: Settings, network_id: uuid.UUID) -> NetworkDetail:
    s = _summaries(conn, settings, network_id)
    if not s:
        raise not_found("Network not found")
    state, detail = svc.service_state(settings)
    return NetworkDetail(network=s[0], cidrs=_cidr_views(conn, network_id), connectors=_connector_views(conn, settings, network_id),
                         service=ServiceState(state=state, detail=detail))


def _audit(request: Request, p: Principal, action: str, network_id: uuid.UUID | str, details: dict, outcome: str = "success") -> None:
    audit.record(action, outcome, org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="private_network",
                 resource_id=str(network_id), request_id=request.state.request_id, ip=client_ip(request), details=details)


def _add_cidr(conn: Connection, settings: Settings, p: Principal, network_id: uuid.UUID, raw: str, note: str) -> uuid.UUID:
    cidr = svc.normalize_cidr(raw, settings.private_networks_reserved)
    try:
        with conn.begin_nested():
            cid = conn.execute(text("""INSERT INTO novrsoc.network_cidrs (org_id, network_id, cidr, note, requested_by)
                                       VALUES (novrsoc.app_org(), :n, CAST(:c AS cidr), :t, :u) RETURNING id"""),
                               {"n": network_id, "c": cidr, "t": note.strip(), "u": p.user_id}).scalar_one()
    except IntegrityError as e:
        state = getattr(e.orig, "sqlstate", "")
        if state == "23P01":
            raise ApiError(409, "range_overlaps", f"{cidr} overlaps a range that is already registered. Each address range can belong to one network "
                           "only. If you own this range, contact support.") from None
        if state == "23505":
            raise ApiError(409, "range_exists", f"{cidr} is already registered in this network.") from None
        raise
    svc.event(conn, network_id, "range_requested", actor=p.email, detail=f"{cidr} requested; waiting for approval")
    return cid


# ---------------------------------------------------------------- list, create, read, update, delete
@router.get("", response_model=NetworkList, summary="The organization's private networks with their connection state (networks:read)")
def list_networks(p: Principal = Depends(require("networks:read")), conn: Connection = Depends(request_connection),
                  settings: Settings = Depends(get_settings)) -> NetworkList:
    items = _summaries(conn, settings)
    connectors = conn.execute(text("""SELECT count(*) FILTER (WHERE status <> 'revoked') AS total,
                                             count(*) FILTER (WHERE status = 'enrolled' AND last_seen_at > now() - make_interval(secs => :s)) AS online
                                      FROM novrsoc.network_connectors"""), {"s": svc.stale_seconds(settings)}).one()
    state, detail = svc.service_state(settings)
    return NetworkList(items=items, service=ServiceState(state=state, detail=detail),
                       totals=NetworkTotals(networks=len(items), connected=sum(i.connection == "connected" for i in items),
                                            offline=sum(i.connection == "offline" for i in items), pending=sum(i.connection in ("pending", "no_connector") for i in items),
                                            connectors=connectors.total, connectors_online=connectors.online))


@router.post("", response_model=NetworkDetail, status_code=201,
             summary="Register a private network and request approval of its ranges (networks:manage; authorizes nothing)")
def create_network(body: NetworkCreate, request: Request, p: Principal = Depends(require("networks:manage")),
                   conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> NetworkDetail:
    try:
        with conn.begin_nested():
            nid = conn.execute(text("""INSERT INTO novrsoc.private_networks (org_id, name, description, environment, created_by, created_label)
                                       VALUES (novrsoc.app_org(), :n, :d, :e, :u, :l) RETURNING id"""),
                               {"n": body.name.strip(), "d": body.description.strip(), "e": body.environment, "u": p.user_id, "l": p.email}).scalar_one()
    except IntegrityError:
        raise ApiError(409, "name_taken", "A network with this name already exists.") from None
    seen = set()
    for raw in body.cidrs:
        key = svc.normalize_cidr(raw, settings.private_networks_reserved)
        if key in seen:
            continue
        seen.add(key)
        _add_cidr(conn, settings, p, nid, key, "")
    svc.event(conn, nid, "network_registered", actor=p.email, detail=body.name.strip())
    _audit(request, p, "PRIVATE_NETWORK_REGISTERED", nid, {"name": body.name.strip(), "environment": body.environment, "ranges": sorted(seen)})
    return _detail(conn, settings, nid)


@router.get("/{network_id}", response_model=NetworkDetail, summary="One network with its ranges and connectors (networks:read)")
def get_network(network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:read")),
                conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> NetworkDetail:
    return _detail(conn, settings, network_id)


@router.patch("/{network_id}", response_model=NetworkDetail, summary="Rename, describe, enable or disable a network (networks:manage)")
def update_network(body: NetworkUpdate, request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                   conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> NetworkDetail:
    n = _network_row(conn, network_id)
    changes = body.model_dump(exclude_none=True)
    if not changes:
        return _detail(conn, settings, network_id)
    try:
        with conn.begin_nested():
            conn.execute(text("""UPDATE novrsoc.private_networks SET name = COALESCE(:n, name), description = COALESCE(:d, description),
                                 environment = COALESCE(:e, environment), status = COALESCE(:s, status), updated_at = now() WHERE id = :i"""),
                         {"n": changes.get("name", "").strip() or None, "d": changes.get("description"), "e": changes.get("environment"),
                          "s": changes.get("status"), "i": network_id})
    except IntegrityError:
        raise ApiError(409, "name_taken", "A network with this name already exists.") from None
    if "status" in changes and changes["status"] != n["status"]:
        svc.event(conn, network_id, "network_" + ("disabled" if changes["status"] == "disabled" else "enabled"), actor=p.email)
        svc.try_sync(conn, settings, network_id, p.email)      # a disabled network keeps no route and no access policy
    _audit(request, p, "PRIVATE_NETWORK_UPDATED", network_id, {k: v for k, v in changes.items()})
    return _detail(conn, settings, network_id)


@router.delete("/{network_id}", status_code=204, summary="Delete a network that has no enrolled connector (networks:manage)")
def delete_network(request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                   conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> Response:
    n = _network_row(conn, network_id)
    if conn.execute(text("SELECT count(*) FROM novrsoc.network_connectors WHERE network_id = :i AND status = 'enrolled'"), {"i": network_id}).scalar():
        raise ApiError(409, "connectors_enrolled", "Revoke this network's connectors first.")
    if svc.has_overlay_objects(conn, n):
        client = svc.get_client(settings)
        if client is None:
            raise ApiError(409, "service_unavailable", "The private network service is not available, so this network's access paths cannot be removed yet.")
        try:
            svc.teardown_overlay(conn, client, n)
        except ConnectorError as e:
            raise ApiError(502, "service_unavailable", "The private network service could not remove this network's access paths. Nothing was deleted. " + str(e)[:160]) from None
    conn.execute(text("DELETE FROM novrsoc.private_networks WHERE id = :i"), {"i": network_id})
    _audit(request, p, "PRIVATE_NETWORK_DELETED", network_id, {"name": n["name"]})
    return Response(status_code=204)


# ---------------------------------------------------------------- ranges
@router.post("/{network_id}/cidrs", response_model=CidrView, status_code=201, summary="Request another range (networks:manage; pending until approved)")
def add_cidr(body: CidrCreate, request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
             conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> CidrView:
    _network_row(conn, network_id)
    cid = _add_cidr(conn, settings, p, network_id, body.cidr, body.note)
    _audit(request, p, "PRIVATE_NETWORK_RANGE_REQUESTED", network_id, {"cidr": body.cidr.strip()})
    return next(v for v in _cidr_views(conn, network_id) if v.id == cid)


@router.post("/{network_id}/cidrs/{cidr_id}/decision", response_model=NetworkDetail,
             summary="Approve or reject a registered range (networks:approve, a platform decision; approval creates the access path, never scan authorization)")
def decide_cidr(body: CidrDecision, request: Request, network_id: uuid.UUID = NetworkId, cidr_id: uuid.UUID = Path(...),
                p: Principal = Depends(require("networks:approve")), conn: Connection = Depends(request_connection),
                settings: Settings = Depends(get_settings)) -> NetworkDetail:
    _network_row(conn, network_id)
    row = conn.execute(text("SELECT cidr::text AS cidr, status FROM novrsoc.network_cidrs WHERE id = :c AND network_id = :n FOR UPDATE"),
                       {"c": cidr_id, "n": network_id}).first()
    if row is None:
        raise not_found("Range not found")
    status = "approved" if body.decision == "approve" else "rejected"
    if row.status == status:
        return _detail(conn, settings, network_id)
    try:
        with conn.begin_nested():
            conn.execute(text("""UPDATE novrsoc.network_cidrs SET status = :s, note = CASE WHEN :t = '' THEN note ELSE :t END, decided_by = :u,
                                 decided_label = :l, decided_at = now() WHERE id = :c"""),
                         {"s": status, "t": body.note.strip(), "u": p.user_id, "l": p.email, "c": cidr_id})
    except IntegrityError:
        raise ApiError(409, "range_overlaps", "This range now overlaps another registered range and cannot be approved.") from None
    svc.event(conn, network_id, "range_" + status, actor=p.email, detail=row.cidr)
    synced = svc.try_sync(conn, settings, network_id, p.email)
    _audit(request, p, "PRIVATE_NETWORK_RANGE_" + status.upper(), network_id, {"cidr": row.cidr, "overlay_synced": synced, "note": body.note.strip()[:300]})
    return _detail(conn, settings, network_id)


@router.delete("/{network_id}/cidrs/{cidr_id}", status_code=204, summary="Remove a range and its access path (networks:manage)")
def delete_cidr(request: Request, network_id: uuid.UUID = NetworkId, cidr_id: uuid.UUID = Path(...), p: Principal = Depends(require("networks:manage")),
                conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> Response:
    _network_row(conn, network_id)
    row = conn.execute(text("SELECT cidr::text AS cidr, netbird_route_id FROM novrsoc.network_cidrs WHERE id = :c AND network_id = :n"),
                       {"c": cidr_id, "n": network_id}).first()
    if row is None:
        raise not_found("Range not found")
    if row.netbird_route_id:
        client = svc.get_client(settings)
        try:
            if client is None:
                raise ConnectorError("the private network service is not configured")
            client.delete_route(row.netbird_route_id)
        except ConnectorError as e:
            raise ApiError(502, "service_unavailable", "The access path for this range could not be removed, so the range was kept. " + str(e)[:160]) from None
    conn.execute(text("DELETE FROM novrsoc.network_cidrs WHERE id = :c"), {"c": cidr_id})
    svc.event(conn, network_id, "range_removed", actor=p.email, detail=row.cidr)
    svc.try_sync(conn, settings, network_id, p.email)
    _audit(request, p, "PRIVATE_NETWORK_RANGE_REMOVED", network_id, {"cidr": row.cidr})
    return Response(status_code=204)


@router.post("/{network_id}/sync", response_model=NetworkDetail,
             summary="Retry matching the private network service to the approved ranges and finish pending peer cleanups (networks:manage)")
def sync_network(request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                 conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> NetworkDetail | JSONResponse:
    _network_row(conn, network_id)
    state, detail = svc.service_state(settings, live=True)
    if state != "ready":
        raise ApiError(409, "service_unavailable", detail or "The private network service is not available.")
    if not svc.try_sync(conn, settings, network_id, p.email):
        # Returned, not raised: the failure (its activity entry and the recorded reason) must be committed with this request.
        return _recorded_failure(request, "sync_failed", "The private network service did not accept the change. It was recorded in this network's activity; try again shortly.")
    svc.retry_cleanups(conn, settings)
    _audit(request, p, "PRIVATE_NETWORK_SYNCED", network_id, {})
    return _detail(conn, settings, network_id)


# ---------------------------------------------------------------- connectors (portal side)
@router.put("/{network_id}/verification", response_model=NetworkDetail,
            summary="Choose the one LAN host the connector probes to prove the approved range is reachable (networks:manage)")
def set_verification(body: NetworkVerification, request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                     conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> NetworkDetail:
    _network_row(conn, network_id)
    try:
        addr = ipaddress.ip_address(body.target.strip())
    except ValueError:
        raise ApiError(422, "invalid_target", "Enter an IPv4 address such as 192.168.10.20.") from None
    if addr.version != 4:
        raise ApiError(422, "invalid_target", "Only IPv4 addresses are supported.")
    inside = conn.execute(text("SELECT 1 FROM novrsoc.network_cidrs WHERE network_id = :n AND status = 'approved' AND CAST(:a AS inet) <<= cidr LIMIT 1"),
                          {"n": network_id, "a": str(addr)}).first()
    if inside is None:
        raise ApiError(422, "target_outside_ranges", "The verification host must be inside an approved range of this network.")
    conn.execute(text("UPDATE novrsoc.private_networks SET verify_target = CAST(:a AS inet), verify_port = :p, updated_at = now() WHERE id = :i"),
                 {"a": str(addr), "p": body.port, "i": network_id})
    conn.execute(text("UPDATE novrsoc.network_connectors SET lan_state = 'none', lan_detail = '', lan_checked_at = NULL, lan_target = NULL WHERE network_id = :i"), {"i": network_id})
    svc.event(conn, network_id, "verification_target_set", actor=p.email, detail=f"{addr}:{body.port}")
    _audit(request, p, "PRIVATE_NETWORK_VERIFICATION_SET", network_id, {"target": str(addr), "port": body.port})
    return _detail(conn, settings, network_id)


@router.post("/{network_id}/overlay/upgrade", response_model=NetworkDetail,
             summary="Move a network from the first routing model to the current one; the old access path is removed only after the new one exists (networks:manage)")
def upgrade_network(request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                    conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> NetworkDetail | JSONResponse:
    _network_row(conn, network_id)
    state, detail = svc.service_state(settings, live=True)
    if state != "ready":
        raise ApiError(409, "service_unavailable", detail or "The private network service is not available.")
    try:
        with conn.begin_nested():
            result = svc.upgrade_overlay(conn, settings, network_id)
    except ConnectorError as e:
        svc.event(conn, network_id, "overlay_upgrade_failed", actor=p.email, detail=str(e))
        conn.execute(text("UPDATE novrsoc.private_networks SET last_sync_error = :e WHERE id = :i"), {"e": str(e)[:300], "i": network_id})
        return _recorded_failure(request, "upgrade_failed", "The upgrade did not complete; the existing access path was left in place. " + str(e)[:160])
    svc.event(conn, network_id, "overlay_upgraded", actor=p.email, detail="now uses the current routing model")
    _audit(request, p, "PRIVATE_NETWORK_UPGRADED", network_id, result)
    return _detail(conn, settings, network_id)


def _recorded_failure(request: Request, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, "request_id": getattr(request.state, "request_id", "")}}, status_code=502)


def _issue_ticket(conn: Connection, request: Request, settings: Settings, p: Principal, network_id: uuid.UUID, connector_id: uuid.UUID) -> tuple[str, datetime]:
    """A new single-use enrollment ticket for a PENDING connector; earlier unused tickets stop working. Returns (command, expiry)."""
    state, detail = svc.service_state(settings, live=True)
    if state != "ready":
        raise ApiError(409, "service_unavailable", detail or "The private network service is not available, so connectors cannot be enrolled now.")
    conn.execute(text("UPDATE novrsoc.connector_enrollment_tickets SET revoked_at = now() WHERE connector_id = :c AND used_at IS NULL AND revoked_at IS NULL"),
                 {"c": connector_id})
    token = new_token()
    expires = _now() + timedelta(minutes=settings.connector_ticket_ttl_minutes)
    conn.execute(text("""INSERT INTO novrsoc.connector_enrollment_tickets (org_id, network_id, connector_id, token_hash, expires_at, created_by, created_label)
                         VALUES (novrsoc.app_org(), :n, :c, :h, :e, :u, :l)"""),
                 {"n": network_id, "c": connector_id, "h": sha256(token), "e": expires, "u": p.user_id, "l": p.email})
    org = conn.execute(text("SELECT portal_subdomain::text AS sub, portal_enabled FROM novrsoc.organizations WHERE id = :o"), {"o": p.org_id}).one()
    url = f"{portals.base_url(settings, org.sub, org.portal_enabled)}/api/v1/private-networks/connector/install.sh?t={token}"
    return f'curl -fsSLo novrsoc-connector-install.sh "{url}" && sudo sh novrsoc-connector-install.sh', expires


_NOTES = ["Run the command as an administrator on a Linux server (Ubuntu or Debian) inside the network. The server needs outbound HTTPS only.",
          "The command works once and expires at the time shown. If it expires, generate a new one.",
          "The installer adds the private network client's signed software repository, installs the NovrSOC connector service and turns on IPv4 forwarding on that server. Read the file first to see exactly what it does.",
          "Registering this network does not authorize scanning. Ranges must be approved, and scanning is authorized separately.",
          "You can download the file first and read it before running it."]


@router.post("/{network_id}/connectors", response_model=ConnectorInstall, status_code=201,
             summary="Add a connector and get its single-use install command, shown once (networks:manage)")
def add_connector(body: NetworkConnectorCreate, request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                  conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> ConnectorInstall:
    n = _network_row(conn, network_id)
    if n["status"] != "active":
        raise ApiError(409, "network_disabled", "This network is disabled. Enable it before adding a connector.")
    if conn.execute(text("SELECT count(*) FROM novrsoc.network_connectors WHERE network_id = :i AND status <> 'revoked'"), {"i": network_id}).scalar() >= 8:
        raise ApiError(409, "connector_limit", "A network can have up to 8 connectors. Revoke one first.")
    kid = conn.execute(text("""INSERT INTO novrsoc.network_connectors (org_id, network_id, name, created_by, created_label)
                               VALUES (novrsoc.app_org(), :n, :nm, :u, :l) RETURNING id"""),
                       {"n": network_id, "nm": body.name.strip(), "u": p.user_id, "l": p.email}).scalar_one()
    command, expires = _issue_ticket(conn, request, settings, p, network_id, kid)
    svc.event(conn, network_id, "connector_added", connector_id=kid, actor=p.email, detail=body.name.strip())
    _audit(request, p, "NETWORK_CONNECTOR_ADDED", network_id, {"connector": str(kid), "name": body.name.strip(), "expires_at": expires.isoformat()})
    return ConnectorInstall(connector=_connector_views(conn, settings, network_id, kid)[0], command=command, expires_at=expires, notes=_NOTES)


@router.post("/{network_id}/connectors/{connector_id}/ticket", response_model=ConnectorInstall,
             summary="A new install command for a connector that has not enrolled yet; earlier commands stop working (networks:manage)")
def reissue_ticket(request: Request, network_id: uuid.UUID = NetworkId, connector_id: uuid.UUID = Path(...), p: Principal = Depends(require("networks:manage")),
                   conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> ConnectorInstall:
    k = conn.execute(text("SELECT status FROM novrsoc.network_connectors WHERE id = :c AND network_id = :n FOR UPDATE"), {"c": connector_id, "n": network_id}).first()
    if k is None:
        raise not_found("Connector not found")
    if k.status != "pending":
        raise ApiError(409, "not_pending", "This connector is already enrolled or revoked. To re-enroll, revoke it and add a new connector.")
    command, expires = _issue_ticket(conn, request, settings, p, network_id, connector_id)
    svc.event(conn, network_id, "ticket_reissued", connector_id=connector_id, actor=p.email)
    _audit(request, p, "NETWORK_CONNECTOR_TICKET_REISSUED", network_id, {"connector": str(connector_id), "expires_at": expires.isoformat()})
    return ConnectorInstall(connector=_connector_views(conn, settings, network_id, connector_id)[0], command=command, expires_at=expires, notes=_NOTES)


@router.post("/{network_id}/connectors/{connector_id}/revoke", response_model=ConnectorView,
             summary="Revoke a connector: its credential stops working at once and its peer is removed (networks:manage)")
def revoke_connector(request: Request, network_id: uuid.UUID = NetworkId, connector_id: uuid.UUID = Path(...), p: Principal = Depends(require("networks:manage")),
                     conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> ConnectorView:
    k = conn.execute(text("SELECT * FROM novrsoc.network_connectors WHERE id = :c AND network_id = :n FOR UPDATE"), {"c": connector_id, "n": network_id}).mappings().first()
    if k is None:
        raise not_found("Connector not found")
    if k["status"] != "revoked":
        conn.execute(text("UPDATE novrsoc.connector_enrollment_tickets SET revoked_at = now() WHERE connector_id = :c AND revoked_at IS NULL"), {"c": connector_id})
        if k["service_identity_id"]:                       # the credential stops authenticating before anything else happens
            conn.execute(text("UPDATE novrsoc.service_identities SET status = 'revoked', revoked_at = now() WHERE id = :i"), {"i": k["service_identity_id"]})
        cleaned = svc.release_connector(conn, settings, k)
        conn.execute(text("""UPDATE novrsoc.network_connectors SET status = 'revoked', revoked_at = now(), revoked_label = :l, overlay_cleaned = :cl,
                             netbird_peer_id = CASE WHEN :cl THEN '' ELSE netbird_peer_id END,
                             netbird_setup_key_id = CASE WHEN :cl THEN '' ELSE netbird_setup_key_id END WHERE id = :c"""),
                     {"l": p.email, "cl": cleaned, "c": connector_id})
        svc.event(conn, network_id, "connector_revoked", connector_id=connector_id, actor=p.email,
                  detail=k["name"] + ("" if cleaned else "; its peer could not be removed yet and will be retried"))
        _audit(request, p, "NETWORK_CONNECTOR_REVOKED", network_id, {"connector": str(connector_id), "peer_removed": cleaned})
        svc.try_sync(conn, settings, network_id, p.email)
    return _connector_views(conn, settings, network_id, connector_id)[0]


@router.get("/{network_id}/events", response_model=NetworkEventList, summary="The network's activity timeline, newest first (networks:read)")
def events(network_id: uuid.UUID = NetworkId, limit: int = Query(100, ge=1, le=500), p: Principal = Depends(require("networks:read")),
           conn: Connection = Depends(request_connection)) -> NetworkEventList:
    _network_row(conn, network_id)
    rows = conn.execute(text("""SELECT id, connector_id, kind, actor_label, detail, created_at FROM novrsoc.network_events
                                WHERE network_id = :n ORDER BY created_at DESC, id LIMIT :l"""), {"n": network_id, "l": limit}).mappings().all()
    return NetworkEventList(items=[NetworkEventView(**r) for r in rows])


@router.get("/{network_id}/assets", response_model=NetworkAssetList, summary="Assets whose address is inside an approved range of this network (assets:read)")
def network_assets(network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("assets:read")), conn: Connection = Depends(request_connection)) -> NetworkAssetList:
    _network_row(conn, network_id)
    rows = conn.execute(text("""
        SELECT a.id AS asset_id, a.display_name AS name, host(a.primary_ip) AS address, a.kind, c.cidr::text AS cidr,
               COALESCE((SELECT array_agg(DISTINCT s) FROM novrsoc.asset_identifiers i, LATERAL unnest(i.sources) s WHERE i.asset_id = a.id), '{}') AS sources
          FROM novrsoc.assets a JOIN novrsoc.network_cidrs c ON c.network_id = :n AND c.status = 'approved' AND a.primary_ip <<= c.cidr
         WHERE a.status = 'active' AND a.merged_into IS NULL ORDER BY a.primary_ip LIMIT 500"""), {"n": network_id}).mappings().all()
    return NetworkAssetList(items=[NetworkAssetView(**{**r, "sources": list(r["sources"])}) for r in rows])


@router.get("/{network_id}/scan-scope", response_model=NetworkScanScope,
            summary="Whether scanning is authorized for this network: explicit scopes only; registration never grants it (vms:read)")
def scan_scope(network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection),
               settings: Settings = Depends(get_settings)) -> NetworkScanScope:
    _network_row(conn, network_id)
    nets = [ipaddress.ip_network(r[0]) for r in conn.execute(text("SELECT cidr::text FROM novrsoc.network_cidrs WHERE network_id = :n AND status = 'approved'"), {"n": network_id})]
    scopes = []
    for r in conn.execute(text("SELECT value FROM novrsoc.vms_scopes WHERE valid_until > now() AND origin <> 'standing' AND kind IN ('ip', 'cidr')")):
        try:
            s = ipaddress.ip_network(r[0], strict=False)
        except ValueError:
            continue
        if any(s.overlaps(n) for n in nets):
            scopes.append(str(s))
    standing = bool(conn.execute(text("SELECT standing_valid_until > now() FROM novrsoc.vms_scan_policies WHERE org_id = novrsoc.app_org()")).scalar())
    online = bool(conn.execute(text("SELECT 1 FROM novrsoc.network_connectors WHERE network_id = :n AND status = 'enrolled' AND last_seen_at > now() - make_interval(secs => :s) LIMIT 1"),
                                {"n": network_id, "s": svc.stale_seconds(settings)}).first())
    if not nets:
        detail = "No range of this network is approved yet, so nothing can be scanned."
    elif not scopes:
        detail = "No scan scope covers this network. Registering and approving a range does not authorize scanning; create an explicit scope in Vulnerability Management."
    elif not online:
        detail = "A scope covers this network, but no connector is online, so scans cannot reach it."
    else:
        detail = "A scope covers this network and a connector is online."
    return NetworkScanScope(standing_authorization_active=standing, scanning_authorized=bool(scopes), scopes=sorted(set(scopes)), connector_online=online, detail=detail)


# ---------------------------------------------------------------- connector side (public with a ticket, machine with a credential)
def _ticket(conn: Connection, token: str, *, lock: bool = False):
    """(ticket, connector, network, organization) for a valid, unused, unexpired, unrevoked ticket; ApiError(404) otherwise."""
    gone = ApiError(404, "not_found", _GONE)
    if not portals.TICKET.match(token):
        raise gone
    org_id = conn.execute(text("SELECT novrsoc.connector_ticket_org(:h)"), {"h": sha256(token)}).scalar()
    if org_id is None:
        raise gone
    set_context(conn, org_id=org_id)
    t = conn.execute(text("SELECT * FROM novrsoc.connector_enrollment_tickets WHERE token_hash = :h" + (" FOR UPDATE" if lock else "")),  # nosec B608  # fixed suffix; hash bound
                     {"h": sha256(token)}).mappings().one()
    if t["used_at"] is not None or t["revoked_at"] is not None or conn.execute(text("SELECT clock_timestamp() >= :e"), {"e": t["expires_at"]}).scalar():
        raise gone
    k = conn.execute(text("SELECT * FROM novrsoc.network_connectors WHERE id = :c" + (" FOR UPDATE" if lock else "")), {"c": t["connector_id"]}).mappings().one()  # nosec B608
    n = conn.execute(text("SELECT * FROM novrsoc.private_networks WHERE id = :n"), {"n": t["network_id"]}).mappings().one()
    org = conn.execute(text("SELECT id, name, brand_display_name, portal_subdomain::text AS sub, portal_enabled, status FROM novrsoc.organizations WHERE id = :o"),
                       {"o": org_id}).mappings().one()
    if k["status"] != "pending" or n["status"] != "active" or org["status"] != "active":
        raise gone
    return t, k, n, org


@router.get("/connector/install.sh", response_class=Response, dependencies=[Depends(limited("installer"))],
            summary="The connector installer for one enrollment ticket (public; the ticket is the only key)")
def install_script(request: Request, t: str = Query(..., min_length=30, max_length=80), conn: Connection = Depends(request_connection),
                   settings: Settings = Depends(get_settings)) -> Response:
    ticket, k, n, org = _ticket(conn, t)
    agent = (_DIR / "novrsoc-connector.py").read_text(encoding="utf-8")
    api = portals.base_url(settings, org["sub"], org["portal_enabled"])
    org_name = "".join(ch for ch in (org["brand_display_name"] or org["name"]) if ch.isalnum() or ch in " .-_")[:80]
    body = ((_DIR / "install.sh.tmpl").read_text(encoding="utf-8")
            .replace("@@ORG@@", org_name).replace("@@EXPIRES@@", ticket["expires_at"].astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M"))
            .replace("@@API@@", api).replace("@@TICKET@@", t).replace("@@SHA256@@", hashlib.sha256(agent.encode()).hexdigest())
            .replace("@@AGENT@@", agent.rstrip("\n")))
    audit.record("NETWORK_CONNECTOR_INSTALLER_DOWNLOADED", "success", org_id=org["id"], actor_type="system", actor_label="connector ticket",
                 resource_type="private_network", resource_id=str(n["id"]), request_id=request.state.request_id, ip=client_ip(request),
                 details={"connector": str(k["id"])})
    return Response(body, media_type="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-store", "Content-Disposition": 'attachment; filename="novrsoc-connector-install.sh"', "X-Content-Type-Options": "nosniff"})


@router.post("/connector/enroll", response_model=ConnectorEnrollResult, status_code=201, dependencies=[Depends(limited("enroll"))],
             summary="The installer enrolls this connector with its single-use ticket (public; the ticket is the only key)")
def enroll(body: ConnectorEnrollRequest, request: Request, conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)):
    ticket, k, n, org = _ticket(conn, body.ticket, lock=True)
    client = svc.get_client(settings)
    state, detail = svc.service_state(settings, live=True)
    if client is None or state != "ready":
        raise ApiError(409, "enrollment_unavailable", "Connector enrollment is not available now. Try again later or contact support.")
    key_id = None
    try:
        group = n["netbird_group_id"] or client.ensure_group(svc.group_name(org["id"], n["id"]))
        key_id, setup_key = client.create_setup_key(f"nv-k-{k['id'].hex[:12]}", group, settings.connector_ticket_ttl_minutes * 60)
    except ConnectorError as e:
        audit.record("NETWORK_CONNECTOR_ENROLLMENT_FAILED", "failure", org_id=org["id"], actor_type="system", actor_label="connector ticket",
                     resource_type="private_network", resource_id=str(n["id"]), request_id=request.state.request_id, ip=client_ip(request),
                     details={"connector": str(k["id"]), "reason": str(e)[:200]})
        raise ApiError(502, "enrollment_failed", "NovrSOC could not enroll this connector now. The command was not used; try again shortly.") from None
    ident = uuid.uuid4()
    credential, secret_hash = new_machine_credential(ident)
    # Single use: the ticket is consumed in the same transaction that creates the credential (a concurrent second request waits on the row lock above).
    used = conn.execute(text("UPDATE novrsoc.connector_enrollment_tickets SET used_at = now() WHERE id = :t AND used_at IS NULL"), {"t": ticket["id"]}).rowcount
    if used != 1:
        _release_key(client, key_id)
        raise ApiError(404, "not_found", _GONE)
    conn.execute(text("""INSERT INTO novrsoc.service_identities (id, org_id, kind, name, secret_hash, scopes)
                         VALUES (:i, :o, 'network_connector', :n, :h, ARRAY[:s])"""),
                 {"i": ident, "o": org["id"], "n": f"connector {k['id'].hex[:12]}", "h": secret_hash, "s": SCOPE})
    conn.execute(text("""UPDATE novrsoc.network_connectors SET status = 'enrolled', service_identity_id = :i, netbird_setup_key_id = :k,
                         hostname = :h, os = :os, version = :v, enrolled_at = now(), last_seen_at = now(), last_state = 'starting' WHERE id = :c"""),
                 {"i": ident, "k": key_id, "h": body.hostname.strip()[:64], "os": body.os.strip()[:80], "v": body.version.strip()[:40], "c": k["id"]})
    conn.execute(text("UPDATE novrsoc.private_networks SET netbird_group_id = :g WHERE id = :n"), {"g": group, "n": n["id"]})
    svc.event(conn, n["id"], "connector_enrolled", connector_id=k["id"], actor="enrollment ticket", detail=f"{k['name']} ({body.hostname.strip()[:64]})")
    svc.try_sync(conn, settings, n["id"], "enrollment ticket")
    audit.record("NETWORK_CONNECTOR_ENROLLED", "success", org_id=org["id"], actor_type="system", actor_label="enrollment ticket",
                 resource_type="private_network", resource_id=str(n["id"]), request_id=request.state.request_id, ip=client_ip(request),
                 details={"connector": str(k["id"]), "ticket": str(ticket["id"]), "version": body.version.strip()[:40]})
    return JSONResponse(ConnectorEnrollResult(connector_id=k["id"], credential=credential, heartbeat_seconds=settings.connector_heartbeat_seconds,
                                              overlay=OverlayEnrollment(management_url=client.management_url, peer_name=svc.peer_name(k["id"]),
                                                                        setup_key=setup_key)).model_dump(mode="json"),
                        status_code=201, headers={"Cache-Control": "no-store"})


def _release_key(client, key_id: str | None) -> None:
    if key_id:
        try:
            client.revoke_setup_key(key_id)
        except ConnectorError:
            pass


def _routes(values: list[str]) -> list[str]:
    out = []
    for v in values:
        try:
            out.append(str(ipaddress.ip_network(v, strict=False)))
        except ValueError:
            continue
    return sorted(set(out))


@router.post("/connector/heartbeat", response_model=ConnectorHeartbeatResult, dependencies=[Depends(limited("device"))],
             summary="A connector reports its health (machine identity with the network:connector scope)")
def heartbeat(body: ConnectorHeartbeat, request: Request, s: ServicePrincipal = Depends(current_service), conn: Connection = Depends(request_connection),
              settings: Settings = Depends(get_settings)) -> ConnectorHeartbeatResult:
    if s.kind != "network_connector" or SCOPE not in s.scopes:
        raise forbidden("This credential is not a network connector")
    k = conn.execute(text("SELECT * FROM novrsoc.network_connectors WHERE service_identity_id = :i FOR UPDATE"), {"i": s.identity_id}).mappings().first()
    if k is None or k["status"] != "enrolled":
        raise forbidden("This connector is not active")
    if body.sequence <= k["last_sequence"]:
        audit.record("NETWORK_CONNECTOR_REPLAY_REFUSED", "denied", org_id=s.org_id, actor_type="service", actor_id=s.identity_id,
                     resource_type="network_connector", resource_id=str(k["id"]), request_id=request.state.request_id, ip=client_ip(request))
        raise ApiError(409, "stale_sequence", "This report is older than one already received.")
    n = conn.execute(text("SELECT * FROM novrsoc.private_networks WHERE id = :n"), {"n": k["network_id"]}).mappings().one()
    approved = [r[0] for r in conn.execute(text("SELECT cidr::text FROM novrsoc.network_cidrs WHERE network_id = :n AND status = 'approved' ORDER BY cidr"), {"n": n["id"]})] \
        if n["status"] == "active" else []
    routes = _routes(body.advertised_routes)
    unapproved = sorted(set(routes) - set(approved))
    was_offline = k["last_state"] == "offline"
    first = k["last_state"] == "starting" and body.state == "connected"
    conn.execute(text("""UPDATE novrsoc.network_connectors SET last_seen_at = now(), last_sequence = :q, version = :v, last_state = :st, advertised_routes = :r
                         WHERE id = :c"""), {"q": body.sequence, "v": body.version.strip()[:40], "st": body.state, "r": routes, "c": k["id"]})
    if was_offline:
        svc.event(conn, n["id"], "connector_reconnected", connector_id=k["id"], actor="system", detail=k["name"])
    if set(routes) != set(k["advertised_routes"] or []) and unapproved:
        svc.event(conn, n["id"], "route_unapproved", connector_id=k["id"], actor="system", detail="advertises ranges that are not approved: " + ", ".join(unapproved[:5]))
        audit.record("NETWORK_ROUTE_NOT_APPROVED", "denied", org_id=s.org_id, actor_type="service", actor_id=s.identity_id, resource_type="network_connector",
                     resource_id=str(k["id"]), request_id=request.state.request_id, ip=client_ip(request), details={"ranges": unapproved[:16]})
    if first:
        svc.event(conn, n["id"], "connector_online", connector_id=k["id"], actor="system", detail=k["name"])
        _after_first_contact(conn, settings, k)
    verify = None
    if n["status"] == "active" and n["verify_target"] is not None and n["verify_port"]:
        target = str(n["verify_target"]).split("/")[0]
        if any(ipaddress.ip_address(target) in ipaddress.ip_network(a) for a in approved):     # only ever a host inside an approved range
            verify = VerifyHost(target=target, port=n["verify_port"])
            _record_lan_check(conn, n, k, body.lan_check, target)
    task = None
    if n["status"] == "active" and approved and body.state == "connected":
        t = discovery.claim_task(conn, k, approved)
        task = DiscoveryTask(**t) if t else None
    return ConnectorHeartbeatResult(desired_state="active", interval_seconds=settings.connector_heartbeat_seconds, approved_routes=approved, verify=verify,
                                    discovery=task, discovery_cancel=discovery.cancelled_for(conn, k))


def _record_lan_check(conn: Connection, n, k, report, target: str) -> None:
    """Keep the connector's own LAN reachability result, but only for the host it was told to probe (a report for any other address is ignored)."""
    if report is None or report.target != target or report.port != n["verify_port"]:
        return
    state = "passed" if report.ok else "failed"
    if state != k["lan_state"] or str(k["lan_target"] or "").split("/")[0] != target:
        svc.event(conn, n["id"], "connectivity_check_" + state, connector_id=k["id"], actor="connector", detail=f"{target}:{report.port} {report.detail[:80]}".strip())
    conn.execute(text("""UPDATE novrsoc.network_connectors SET lan_state = :s, lan_target = CAST(:t AS inet), lan_detail = :d, lan_checked_at = now() WHERE id = :c"""),
                 {"s": state, "t": target, "d": report.detail[:200], "c": k["id"]})


def _after_first_contact(conn: Connection, settings: Settings, k) -> None:
    """The connector joined the private network: record its peer and retire the one-time setup key (best effort; revocation cleans up either way)."""
    client = svc.get_client(settings)
    if client is None:
        return
    try:
        peer = client.find_peer(svc.peer_name(k["id"])) or ""
        if k["netbird_setup_key_id"]:
            client.revoke_setup_key(k["netbird_setup_key_id"])
        conn.execute(text("UPDATE novrsoc.network_connectors SET netbird_peer_id = :p, netbird_setup_key_id = '' WHERE id = :c"), {"p": peer, "c": k["id"]})
        if peer:
            svc.try_sync(conn, settings, k["network_id"], "system")      # the joined peer becomes the routing peer
    except ConnectorError:
        pass


# ---------------------------------------------------------------- discovery (user-started, run by the connector inside approved ranges)
def _run_view(r) -> DiscoveryRunView:
    return DiscoveryRunView(**discovery.view(r))


@router.post("/{network_id}/discovery", response_model=DiscoveryRunView, status_code=201,
             summary="Start a discovery run inside approved ranges; a connector of this network performs it (networks:manage)")
def start_discovery(body: DiscoveryRunCreate, request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                    conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> DiscoveryRunView:
    _network_row(conn, network_id)
    run = discovery.start_run(conn, network_id, body.cidrs, body.profile, p.user_id, p.email, svc.stale_seconds(settings))
    svc.event(conn, network_id, "discovery_requested", actor=p.email, detail=f"{body.profile}: {', '.join(run['cidrs'])}"[:300])
    _audit(request, p, "PRIVATE_NETWORK_DISCOVERY_REQUESTED", network_id, {"run": str(run["id"]), "profile": body.profile, "ranges": list(run["cidrs"])})
    return _run_view(run)


@router.get("/{network_id}/discovery", response_model=DiscoveryRunList, summary="Discovery runs of this network, newest first (networks:read)")
def list_discovery(network_id: uuid.UUID = NetworkId, limit: int = Query(25, ge=1, le=100), p: Principal = Depends(require("networks:read")),
                   conn: Connection = Depends(request_connection)) -> DiscoveryRunList:
    _network_row(conn, network_id)
    rows = conn.execute(text("SELECT * FROM novrsoc.network_discovery_runs WHERE network_id = :n ORDER BY created_at DESC LIMIT :l"), {"n": network_id, "l": limit}).mappings().all()
    return DiscoveryRunList(items=[_run_view(r) for r in rows])


@router.post("/{network_id}/discovery/{run_id}/cancel", response_model=DiscoveryRunView, summary="Cancel a queued or running discovery run (networks:manage)")
def cancel_discovery(request: Request, network_id: uuid.UUID = NetworkId, run_id: uuid.UUID = Path(...), p: Principal = Depends(require("networks:manage")),
                     conn: Connection = Depends(request_connection)) -> DiscoveryRunView:
    r = discovery.cancel_run(conn, run_id, network_id, p.email)
    _audit(request, p, "PRIVATE_NETWORK_DISCOVERY_CANCELLED", network_id, {"run": str(run_id)})
    return _run_view(r)


_HOST_SQL = """SELECT h.id, h.network_id, host(h.address) AS address, h.hostname, h.mac_address::text AS mac_address, h.os_guess, h.os_confidence, h.status,
                      h.first_seen_at, h.last_seen_at, h.asset_id,
                      (SELECT count(*) FROM novrsoc.network_services s WHERE s.host_id = h.id AND s.state = 'open') AS services_open,
                      (SELECT count(*) FROM novrsoc.vms_findings f WHERE f.host = host(h.address) AND f.status NOT IN ('verified', 'risk_accepted')) AS open_findings,
                      CASE WHEN h.asset_id IS NULL THEN 'discovered' ELSE COALESCE(
                        (SELECT CASE j.state WHEN 'running' THEN 'scanning' WHEN 'succeeded' THEN 'completed' WHEN 'completed' THEN 'completed'
                                             WHEN 'queued' THEN 'queued' WHEN 'cancelled' THEN 'cancelled' ELSE 'failed' END
                           FROM novrsoc.vms_scan_jobs j WHERE h.asset_id = ANY(j.asset_ids) ORDER BY j.created_at DESC LIMIT 1), 'discovered') END AS scan_state,
                      (SELECT max(j.finished_at) FROM novrsoc.vms_scan_jobs j WHERE h.asset_id = ANY(j.asset_ids) AND j.state IN ('succeeded', 'completed')) AS last_scan_at
                 FROM novrsoc.network_hosts h WHERE h.network_id = :n"""


@router.get("/{network_id}/hosts", response_model=HostList, summary="Hosts discovered in this network, with services and findings counts (networks:read)")
def list_hosts(network_id: uuid.UUID = NetworkId, status: str | None = Query(None, pattern="^(up|not_seen)$"), q: str = Query("", max_length=80),
               limit: int = Query(500, ge=1, le=1000), p: Principal = Depends(require("networks:read")), conn: Connection = Depends(request_connection)) -> HostList:
    _network_row(conn, network_id)
    rows = conn.execute(text(_HOST_SQL + """ AND (CAST(:st AS text) IS NULL OR h.status = :st)
                                   AND (:q = '' OR host(h.address) LIKE :like OR lower(h.hostname) LIKE :like OR h.mac_address::text LIKE :like OR lower(h.os_guess) LIKE :like)
                                 ORDER BY h.address LIMIT :l"""), {"n": network_id, "st": status, "q": q.strip(), "like": f"%{q.strip().lower()}%", "l": limit}).mappings().all()  # nosec B608
    return HostList(items=[HostView(**r) for r in rows], total=len(rows))


@router.get("/{network_id}/hosts/{host_id}", response_model=HostDetail, summary="One discovered host: services, history and findings (networks:read)")
def get_host(network_id: uuid.UUID = NetworkId, host_id: uuid.UUID = Path(...), p: Principal = Depends(require("networks:read")),
             conn: Connection = Depends(request_connection)) -> HostDetail:
    h = conn.execute(text(_HOST_SQL + " AND h.id = :h"), {"n": network_id, "h": host_id}).mappings().first()
    if h is None:
        raise not_found("Host not found")
    services = conn.execute(text("""SELECT id, port, protocol, state, service, product, version, banner, confidence, evidence, first_seen_at, last_seen_at
                                      FROM novrsoc.network_services WHERE host_id = :h ORDER BY port"""), {"h": host_id}).mappings().all()
    events_ = conn.execute(text("SELECT id, run_id, kind, detail, created_at FROM novrsoc.network_host_events WHERE host_id = :h ORDER BY created_at DESC LIMIT 100"), {"h": host_id}).mappings().all()
    findings = conn.execute(text("""SELECT id, title, severity, status, port, last_seen_at FROM novrsoc.vms_findings
                                     WHERE host = :a AND status NOT IN ('verified') ORDER BY risk_score DESC LIMIT 100"""), {"a": h["address"]}).mappings().all()
    return HostDetail(host=HostView(**h), services=[ServiceView(**s) for s in services], events=[HostEventView(**e) for e in events_],
                      findings=[HostFinding(**f) for f in findings])


@router.post("/{network_id}/hosts/inventory", response_model=AdoptResult, summary="Add discovered hosts to the asset inventory; repeating it never duplicates (networks:manage and assets:manage)")
def add_hosts_to_inventory(body: HostSelection, request: Request, network_id: uuid.UUID = NetworkId, p: Principal = Depends(require("networks:manage")),
                           conn: Connection = Depends(request_connection)) -> AdoptResult:
    if not p.has("assets:manage"):
        raise forbidden("Adding assets to the inventory needs the assets:manage permission")
    _network_row(conn, network_id)
    res = discovery.adopt(conn, network_id, list(body.host_ids), p.email)
    svc.event(conn, network_id, "hosts_added_to_inventory", actor=p.email, detail=f"{res['created']} new, {res['linked']} already known")
    _audit(request, p, "PRIVATE_NETWORK_HOSTS_ADDED", network_id, {"created": res["created"], "linked": res["linked"], "hosts": len(body.host_ids)})
    return AdoptResult(**res)


@router.post("/connector/discovery/{run_id}/results", response_model=DiscoveryAck, dependencies=[Depends(limited("device"))],
             summary="A connector delivers one batch of discovery observations (machine identity with the network:connector scope)")
def discovery_results(body: NetworkDiscoveryReport, run_id: uuid.UUID, request: Request, s: ServicePrincipal = Depends(current_service),
                      conn: Connection = Depends(request_connection)) -> DiscoveryAck:
    if s.kind != "network_connector" or SCOPE not in s.scopes:
        raise forbidden("This credential is not a network connector")
    k = conn.execute(text("SELECT * FROM novrsoc.network_connectors WHERE service_identity_id = :i FOR UPDATE"), {"i": s.identity_id}).mappings().first()
    if k is None or k["status"] != "enrolled":
        raise forbidden("This connector is not active")
    out = discovery.ingest(conn, k, run_id, body)
    if body.final:
        audit.record("NETWORK_DISCOVERY_FINISHED", "success", org_id=s.org_id, actor_type="service", actor_id=s.identity_id, resource_type="private_network",
                     resource_id=str(k["network_id"]), request_id=request.state.request_id, ip=client_ip(request), details={"run": str(run_id)})
    return DiscoveryAck(**out)
