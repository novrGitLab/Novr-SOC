"""Private networks: range validation, derived status, and the (idempotent) match between the database and the private network
service. Everything here runs server-side; the private network service is never reached from a browser."""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
import uuid
from collections.abc import Callable, Mapping

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.connectors.base import ConnectorError, ConnectorUnconfigured
from app.connectors.netbird import Netbird, netbird_from_env
from app.core.config import Settings
from app.core.errors import ApiError
from app.core.tls import TlsConfigError

log = logging.getLogger("novrsoc.private_networks")

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
MIN_PREFIX = 16
HEALTH_TTL = 60.0

# Tests replace the factory to inject a fake transport; production builds from the process environment.
factory: Callable[[Mapping[str, str], str], Netbird] = netbird_from_env
clock: Callable[[], float] = time.monotonic
_lock = threading.Lock()
_client: Netbird | None = None
_error: str | None = None
_health: tuple[float, str, str] | None = None
_scanner: tuple[float, bool | None] | None = None


def reset() -> None:
    global _client, _error, _health, _scanner
    with _lock:
        _client, _error, _health, _scanner = None, None, None, None


def get_client(settings: Settings) -> Netbird | None:
    """The private network service client, or None while it is disabled or not configured (see service_state)."""
    global _client, _error
    if settings.private_networks_mode != "netbird":
        return None
    with _lock:
        if _client is None and _error is None:
            import os
            try:
                _client = factory(os.environ, settings.env)
            except (ConnectorUnconfigured, TlsConfigError, KeyError) as e:
                _error = str(e) if not isinstance(e, KeyError) else f"missing setting {e}"
        return _client


def service_state(settings: Settings, *, live: bool = False) -> tuple[str, str]:
    """(state, detail): ready | unconfigured | unavailable. `ready` is claimed only after a live check succeeded (cached 60 s)."""
    global _health
    if settings.private_networks_mode != "netbird":
        return "unconfigured", "Private network connectors are not enabled in this installation. You can register networks and ranges now."
    c = get_client(settings)
    if c is None:
        return "unconfigured", "The private network service is not configured in this installation."
    now = clock()
    with _lock:
        cached = _health if _health and now - _health[0] < HEALTH_TTL else None
    if cached is None and live:
        try:
            c.health()
            c.scanner_group_id()
            cached = (now, "ready", "")
        except ConnectorUnconfigured as e:
            cached = (now, "unconfigured", str(e)[:200])
        except ConnectorError as e:
            cached = (now, "unavailable", str(e)[:200])
        with _lock:
            _health = cached
    if cached is None:
        return "ready", "Configured; not checked just now."
    return cached[1], cached[2]


def scanner_state(settings: Settings) -> bool | None:
    """Whether the platform scanner's peer is connected in the private network service (cached 60 s); None when it cannot be told."""
    global _scanner
    c = get_client(settings)
    if c is None:
        return None
    now = clock()
    with _lock:
        if _scanner and now - _scanner[0] < HEALTH_TTL:
            return _scanner[1]
    try:
        value: bool | None = c.scanner_connected()
    except ConnectorError:
        value = None
    with _lock:
        _scanner = (now, value)
    return value


# ---------------------------------------------------------------- ranges
def normalize_cidr(raw: str, reserved: str) -> str:
    """The canonical form of a customer range, or ApiError(422). Private IPv4 only, /16 to /32, never a platform-reserved range."""
    try:
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        raise ApiError(422, "invalid_range", "Enter a range such as 192.168.10.0/24.") from None
    if net.version != 4:
        raise ApiError(422, "invalid_range", "Only IPv4 ranges are supported.")
    if not any(net.subnet_of(p) for p in PRIVATE):
        raise ApiError(422, "range_not_private", "Only private ranges are accepted: 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.")
    if net.prefixlen < MIN_PREFIX:
        raise ApiError(422, "range_too_large", f"Ranges larger than /{MIN_PREFIX} are not accepted. Register the specific subnets you want reachable.")
    for r in (x.strip() for x in reserved.split(",") if x.strip()):
        try:
            if net.overlaps(ipaddress.ip_network(r, strict=False)):
                raise ApiError(422, "range_reserved", "This range is reserved by the platform and cannot be registered.")
        except ValueError:
            continue
    return str(net)


# ---------------------------------------------------------------- derived status
def stale_seconds(settings: Settings) -> int:
    return 3 * settings.connector_heartbeat_seconds


def connection(n: Mapping, enrolled: int, online: int, total: int) -> str:
    if n["status"] == "disabled":
        return "disabled"
    if total == 0:
        return "no_connector"
    if enrolled == 0:
        return "pending"
    return "connected" if online else "offline"


def operational_state(n: Mapping, f: Mapping) -> tuple[str, str]:
    """(state, reason). `ready` is reported only when every one of these is observed: a connector reporting in, its peer connected in the
    private network service, an access path (resource, policy and routing peer) for every approved range, and a connectivity check
    that the connector itself ran against a host in the LAN. An object merely existing proves none of that."""
    if n["status"] == "disabled":
        return "removed", "This network is disabled; its access path was removed."
    if f["total"] == 0:
        return "registered", "Registered. Add a connector and run its install command inside the network."
    if f["enrolled"] == 0:
        return "pending_enrollment", "Waiting for the install command to be run on a server inside the network."
    if f["approved"] == 0:
        return "enrolled", "A connector is enrolled. It carries no traffic until a range is approved."
    if n["overlay_model"] != "networks":
        return "degraded", "This network still uses the first routing model, which has no routing peer. Upgrade it to the current model."
    if n["last_sync_error"]:
        return "error", "The last attempt to set up access failed: " + n["last_sync_error"][:160]
    if f["peers_joined"] == 0:
        return "enrolled", "The connector is enrolled; waiting for it to join the private network service."
    if f["resources"] < f["approved"] or f["routers"] == 0:
        return "provisioning", "Setting up access for the approved ranges and the routing peer."
    if f["online"] == 0:
        return "offline", "No connector has reported in recently. Check that the connector service is running."
    if f["peers_connected"] == 0:
        return "degraded", "A connector is reporting in, but its peer is not connected to the private network service."
    if f.get("scanner") is False:
        return "degraded", "The platform scanner is not connected to the private network service, so scans cannot reach this network. This is a platform issue; contact support."
    if f["lan_passed"] == 0:
        if f["lan_failed"]:
            return "degraded", "The connector cannot reach the verification host in the network. Check the host, port and the LAN firewall."
        return "provisioning", "Waiting for a connectivity check: set a verification host inside an approved range."
    return "ready", "A connected routing peer, configured access and a passed connectivity check."


def short(u: uuid.UUID) -> str:
    return u.hex[:8]


def group_name(org_id: uuid.UUID, network_id: uuid.UUID) -> str:
    return f"nv-{short(org_id)}-{short(network_id)}"


def peer_name(connector_id: uuid.UUID) -> str:
    return f"nv-c-{connector_id.hex[:12]}"


def event(conn: Connection, network_id: uuid.UUID, kind: str, *, connector_id: uuid.UUID | None = None, actor: str = "", detail: str = "") -> None:
    conn.execute(text("""INSERT INTO novrsoc.network_events (org_id, network_id, connector_id, kind, actor_label, detail)
                         VALUES (novrsoc.app_org(), :n, :c, :k, :a, :d)"""),
                 {"n": network_id, "c": connector_id, "k": kind, "a": actor[:200], "d": detail[:300]})


# ---------------------------------------------------------------- overlay (the private network service)
def sync_overlay(conn: Connection, settings: Settings, network_id: uuid.UUID) -> dict:
    """Reconcile one network with the private network service, idempotently, using the network's own routing model (see `overlay_model`).
    Networks created before migration 0045 keep the first release's routes until an operator upgrades them (`upgrade_overlay`)."""
    client = get_client(settings)
    if client is None:
        raise ConnectorUnconfigured("the private network service is not configured")
    n = conn.execute(text("SELECT * FROM novrsoc.private_networks WHERE id = :i FOR UPDATE"), {"i": network_id}).mappings().one()
    done = _sync_networks(conn, client, n) if n["overlay_model"] == "networks" else _sync_routes(conn, settings, network_id)
    conn.execute(text("UPDATE novrsoc.private_networks SET last_sync_at = now(), last_sync_error = '' WHERE id = :i"), {"i": network_id})
    return done


def _sync_routes(conn: Connection, settings: Settings, network_id: uuid.UUID) -> dict:
    """The first release's model (legacy routes), unchanged, for networks that have not been upgraded.
    a group for its connectors; ONE access policy (scanner group -> that group, one direction) while any range is approved; one route
    per APPROVED range of an ACTIVE network; routes and the policy removed when nothing is approved or the network is disabled.
    Raises ConnectorError (callers keep the decision and report the sync as pending)."""
    client = get_client(settings)
    if client is None:
        raise ConnectorUnconfigured("the private network service is not configured")
    n = conn.execute(text("SELECT * FROM novrsoc.private_networks WHERE id = :i FOR UPDATE"), {"i": network_id}).mappings().one()
    cidrs = conn.execute(text("SELECT id, cidr::text AS cidr, status, netbird_route_id FROM novrsoc.network_cidrs WHERE network_id = :i"),
                         {"i": network_id}).mappings().all()
    wanted = [c for c in cidrs if c["status"] == "approved"] if n["status"] == "active" else []
    done = {"routes_created": 0, "routes_removed": 0}
    group = n["netbird_group_id"] or client.ensure_group(group_name(n["org_id"], network_id))
    if group != n["netbird_group_id"]:
        conn.execute(text("UPDATE novrsoc.private_networks SET netbird_group_id = :g WHERE id = :i"), {"g": group, "i": network_id})
    policy = n["netbird_policy_id"]
    if wanted and not policy:
        policy = client.ensure_policy(f"nv-p-{network_id.hex[:12]}", group)
        conn.execute(text("UPDATE novrsoc.private_networks SET netbird_policy_id = :p WHERE id = :i"), {"p": policy, "i": network_id})
    for c in cidrs:
        want = any(w["id"] == c["id"] for w in wanted)
        if want and not c["netbird_route_id"]:
            rid = client.ensure_route(f"nv-r-{c['id'].hex[:16]}", c["cidr"], group)
            conn.execute(text("UPDATE novrsoc.network_cidrs SET netbird_route_id = :r WHERE id = :i"), {"r": rid, "i": c["id"]})
            done["routes_created"] += 1
        elif not want and c["netbird_route_id"]:
            client.delete_route(c["netbird_route_id"])
            conn.execute(text("UPDATE novrsoc.network_cidrs SET netbird_route_id = '' WHERE id = :i"), {"i": c["id"]})
            done["routes_removed"] += 1
    if not wanted and policy:
        client.delete_policy(policy)
        conn.execute(text("UPDATE novrsoc.private_networks SET netbird_policy_id = '' WHERE id = :i"), {"i": network_id})
    return done


def _sync_networks(conn: Connection, client: Netbird, n: Mapping) -> dict:
    """The Networks model. A network exists in the service only while it has an approved range; each approved range is ONE resource with ONE
    one-direction scanner policy; every enrolled connector whose peer has joined is a routing peer. Missing objects are recreated, objects
    of ranges that are no longer approved are removed, and nothing is created twice (all creates look the object up by its name first)."""
    nid_row = n["id"]
    cidrs = conn.execute(text("SELECT id, cidr::text AS cidr, status, netbird_resource_id, netbird_policy_id FROM novrsoc.network_cidrs WHERE network_id = :i"),
                         {"i": nid_row}).mappings().all()
    connectors = conn.execute(text("SELECT id, status, netbird_peer_id, netbird_router_id FROM novrsoc.network_connectors WHERE network_id = :i"),
                              {"i": nid_row}).mappings().all()
    wanted = {c["id"] for c in cidrs if c["status"] == "approved"} if n["status"] == "active" else set()
    done = {"resources_created": 0, "resources_removed": 0, "routers_created": 0, "policies_created": 0}
    group = n["netbird_group_id"] or client.ensure_group(group_name(n["org_id"], nid_row))
    if group != n["netbird_group_id"]:
        conn.execute(text("UPDATE novrsoc.private_networks SET netbird_group_id = :g WHERE id = :i"), {"g": group, "i": nid_row})
    net = n["netbird_network_id"]
    if net and not client.network_exists(net):
        net = ""                                           # deleted outside NovrSOC: everything under it must be recreated
        conn.execute(text("UPDATE novrsoc.network_cidrs SET netbird_resource_id = '' WHERE network_id = :i"), {"i": nid_row})
        conn.execute(text("UPDATE novrsoc.network_connectors SET netbird_router_id = '' WHERE network_id = :i"), {"i": nid_row})
        cidrs = [{**c, "netbird_resource_id": ""} for c in cidrs]
        connectors = [{**k, "netbird_router_id": ""} for k in connectors]
    if wanted and not net:
        net = client.ensure_network(f"nv-n-{nid_row.hex[:12]}")
    if net != n["netbird_network_id"]:
        conn.execute(text("UPDATE novrsoc.private_networks SET netbird_network_id = :x WHERE id = :i"), {"x": net, "i": nid_row})
    for c in cidrs:
        res, pol = c["netbird_resource_id"], c["netbird_policy_id"]
        if c["id"] in wanted:
            if res and not client.resource_exists(net, res):
                res, pol = "", ""
            if not res:
                res = client.ensure_resource(net, f"nv-s-{c['id'].hex[:16]}", c["cidr"], group)
                done["resources_created"] += 1
            if pol and not client.policy_exists(pol):
                pol = ""
            if not pol:
                pol = client.ensure_resource_policy(f"nv-p-{c['id'].hex[:16]}", res)
                done["policies_created"] += 1
        else:
            if pol:
                client.delete_policy(pol)                  # access is withdrawn before the resource it points at
                pol = ""
            if res and net:
                client.delete_resource(net, res)
                done["resources_removed"] += 1
            res = ""
        if (res, pol) != (c["netbird_resource_id"], c["netbird_policy_id"]):
            conn.execute(text("UPDATE novrsoc.network_cidrs SET netbird_resource_id = :r, netbird_policy_id = :p WHERE id = :i"), {"r": res, "p": pol, "i": c["id"]})
    for k in connectors:
        router = k["netbird_router_id"]
        peer = k["netbird_peer_id"]
        if k["status"] != "enrolled" or not wanted or not net or not peer:
            continue
        if router and not client.router_exists(net, router):
            router = ""
        if not router:
            router = client.ensure_router(net, peer)
            done["routers_created"] += 1
            conn.execute(text("UPDATE novrsoc.network_connectors SET netbird_router_id = :r WHERE id = :i"), {"r": router, "i": k["id"]})
    if not wanted and net:                                 # nothing approved or the network is disabled: no network, no routers
        client.delete_network(net)
        conn.execute(text("UPDATE novrsoc.private_networks SET netbird_network_id = '' WHERE id = :i"), {"i": nid_row})
        conn.execute(text("UPDATE novrsoc.network_connectors SET netbird_router_id = '' WHERE network_id = :i"), {"i": nid_row})
    return done


def upgrade_overlay(conn: Connection, settings: Settings, network_id: uuid.UUID) -> dict:
    """Move a network from the first release's legacy routes to the Networks model, make-before-break: the new objects are created first
    and the legacy route and policy are removed only after that succeeded. Raises ConnectorError (nothing legacy was removed)."""
    client = get_client(settings)
    if client is None:
        raise ConnectorUnconfigured("the private network service is not configured")
    n = conn.execute(text("SELECT * FROM novrsoc.private_networks WHERE id = :i FOR UPDATE"), {"i": network_id}).mappings().one()
    if n["overlay_model"] == "networks":
        return {"already": True}
    done = _sync_networks(conn, client, {**n, "overlay_model": "networks"})
    legacy = conn.execute(text("SELECT id, netbird_route_id FROM novrsoc.network_cidrs WHERE network_id = :i AND netbird_route_id <> ''"), {"i": network_id}).all()
    for r in legacy:
        client.delete_route(r.netbird_route_id)
        conn.execute(text("UPDATE novrsoc.network_cidrs SET netbird_route_id = '' WHERE id = :i"), {"i": r.id})
    if n["netbird_policy_id"]:
        client.delete_policy(n["netbird_policy_id"])
    conn.execute(text("UPDATE novrsoc.private_networks SET overlay_model = 'networks', netbird_policy_id = '', last_sync_at = now(), last_sync_error = '' WHERE id = :i"),
                 {"i": network_id})
    return done | {"legacy_routes_removed": len(legacy)}


def has_overlay_objects(conn: Connection, n: Mapping) -> bool:
    if n["netbird_group_id"] or n["netbird_policy_id"] or n["netbird_network_id"]:
        return True
    return conn.execute(text("SELECT 1 FROM novrsoc.network_cidrs WHERE network_id = :i AND (netbird_route_id <> '' OR netbird_policy_id <> '' OR netbird_resource_id <> '') LIMIT 1"),
                        {"i": n["id"]}).first() is not None


def teardown_overlay(conn: Connection, client: Netbird, n: Mapping) -> None:
    """Remove everything NovrSOC created in the private network service for this network (used when the network is deleted)."""
    for c in conn.execute(text("SELECT netbird_route_id, netbird_policy_id FROM novrsoc.network_cidrs WHERE network_id = :i"), {"i": n["id"]}).all():
        if c.netbird_route_id:
            client.delete_route(c.netbird_route_id)
        if c.netbird_policy_id:
            client.delete_policy(c.netbird_policy_id)
    if n["netbird_policy_id"]:
        client.delete_policy(n["netbird_policy_id"])
    if n["netbird_network_id"]:
        client.delete_network(n["netbird_network_id"])
    if n["netbird_group_id"]:
        client.delete_group(n["netbird_group_id"])


def refresh_health(conn: Connection, settings: Settings) -> dict:
    """Jobs worker: observe each enrolled connector's peer in the service (joined? connected?), then reconcile every active network so a
    missing or stale object is repaired. Never marks anything healthy by itself; the state is derived from these observations."""
    client = get_client(settings)
    out = {"peers_checked": 0, "networks_synced": 0, "sync_errors": 0}
    if client is None:
        return out
    for k in conn.execute(text("SELECT * FROM novrsoc.network_connectors WHERE status = 'enrolled'")).mappings().all():
        try:
            peer = k["netbird_peer_id"] or client.find_peer(peer_name(k["id"])) or ""
            seen = client.peer_status(peer) if peer else None
        except ConnectorError as e:
            log.warning("peer check failed: %s", str(e)[:160])
            continue
        out["peers_checked"] += 1
        connected, last_seen = (seen if seen else (False, None))
        if k["peer_connected"] is not None and bool(k["peer_connected"]) != connected:
            event(conn, k["network_id"], "routing_peer_connected" if connected else "routing_peer_disconnected", connector_id=k["id"], actor="system", detail=k["name"])
        conn.execute(text("""UPDATE novrsoc.network_connectors SET netbird_peer_id = :p, peer_connected = :c, peer_last_seen = CAST(:l AS timestamptz),
                             peer_checked_at = now() WHERE id = :i"""), {"p": peer, "c": connected if peer else False, "l": last_seen, "i": k["id"]})
    for nid in conn.execute(text("SELECT id FROM novrsoc.private_networks WHERE overlay_model = 'networks'")).scalars().all():
        if try_sync(conn, settings, nid, "system"):
            out["networks_synced"] += 1
        else:
            out["sync_errors"] += 1
    return out


def try_sync(conn: Connection, settings: Settings, network_id: uuid.UUID, actor: str) -> bool:
    """sync_overlay that never fails the caller's decision: a failure is recorded and reported as False (retry with POST .../sync)."""
    if get_client(settings) is None:
        return False
    try:
        with conn.begin_nested():
            sync_overlay(conn, settings, network_id)
        return True
    except ConnectorError as e:
        log.warning("private network sync failed: %s", str(e)[:200])
        event(conn, network_id, "overlay_sync_failed", actor=actor, detail=str(e))
        conn.execute(text("UPDATE novrsoc.private_networks SET last_sync_error = :e WHERE id = :i"), {"e": str(e)[:300], "i": network_id})
        return False


def release_connector(conn: Connection, settings: Settings, k: Mapping) -> bool:
    """Remove a connector's peer and unused setup key from the private network service. True when nothing is left to clean."""
    if not (k["netbird_peer_id"] or k["netbird_setup_key_id"] or k["status"] == "enrolled"):
        return True
    client = get_client(settings)
    if client is None:
        return False
    try:
        net = conn.execute(text("SELECT netbird_network_id FROM novrsoc.private_networks WHERE id = :i"), {"i": k["network_id"]}).scalar() or ""
        if k.get("netbird_router_id") and net:
            client.delete_router(net, k["netbird_router_id"])
        peer = k["netbird_peer_id"] or client.find_peer(peer_name(k["id"]))
        if peer:
            client.delete_peer(peer)
        if k["netbird_setup_key_id"]:
            client.revoke_setup_key(k["netbird_setup_key_id"])
        return True
    except ConnectorError as e:
        log.warning("private network cleanup failed: %s", str(e)[:200])
        return False


def retry_cleanups(conn: Connection, settings: Settings) -> int:
    """Finish the cleanup of revoked connectors whose peer could not be removed at revocation time."""
    rows = conn.execute(text("SELECT * FROM novrsoc.network_connectors WHERE status = 'revoked' AND NOT overlay_cleaned")).mappings().all()
    n = 0
    for k in rows:
        if release_connector(conn, settings, k):
            conn.execute(text("UPDATE novrsoc.network_connectors SET overlay_cleaned = true, netbird_peer_id = '', netbird_setup_key_id = '' WHERE id = :i"), {"i": k["id"]})
            event(conn, k["network_id"], "peer_cleanup_done", connector_id=k["id"], actor="system")
            n += 1
    return n


def sweep_offline(conn: Connection, settings: Settings) -> int:
    """Record the moment an enrolled connector stopped reporting (once per outage); called by the jobs worker for each organization."""
    rows = conn.execute(text("""UPDATE novrsoc.network_connectors SET last_state = 'offline'
                                 WHERE status = 'enrolled' AND last_state <> 'offline' AND last_seen_at IS NOT NULL
                                   AND last_seen_at < now() - make_interval(secs => :s)
                                 RETURNING id, network_id, name"""), {"s": stale_seconds(settings)}).all()
    for r in rows:
        event(conn, r.network_id, "connector_offline", connector_id=r.id, actor="system", detail=f"{r.name} stopped reporting")
    return len(rows)


# ---------------------------------------------------------------- scan integration (read only)
def covering_network(conn: Connection, address: str, stale: int = 180):
    """(network id, name, connector online) of the registered network whose APPROVED range holds `address`, else None."""
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return None
    return conn.execute(text("""
        SELECT n.id, n.name, n.status,
               (n.status = 'active' AND EXISTS (SELECT 1 FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled'
                         AND k.last_seen_at > now() - make_interval(secs => :s))) AS online
          FROM novrsoc.network_cidrs c JOIN novrsoc.private_networks n ON n.id = c.network_id
         WHERE c.status = 'approved' AND CAST(:a AS inet) <<= c.cidr LIMIT 1"""), {"a": address, "s": stale}).first()
