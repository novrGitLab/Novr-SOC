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


def reset() -> None:
    global _client, _error, _health
    with _lock:
        _client, _error, _health = None, None, None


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
    """Make the private network service match the database for one network, idempotently:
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
        return False


def release_connector(conn: Connection, settings: Settings, k: Mapping) -> bool:
    """Remove a connector's peer and unused setup key from the private network service. True when nothing is left to clean."""
    if not (k["netbird_peer_id"] or k["netbird_setup_key_id"] or k["status"] == "enrolled"):
        return True
    client = get_client(settings)
    if client is None:
        return False
    try:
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
