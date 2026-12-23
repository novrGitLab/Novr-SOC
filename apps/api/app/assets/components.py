"""Device registration, vendor-agent components, time-aware addresses and coverage (database layer).

Runs inside the caller's tenant context (RLS: novrsoc.app_org()). The decisions come from app.assets.identity, the states from
app.assets.coverage; this module only reads and writes records. It never creates a second asset inventory: an asset is a row of
novrsoc.assets, a durable identifier is a row of novrsoc.asset_identifiers.
"""
from __future__ import annotations

import ipaddress
import json
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.assets import coverage as cov
from app.assets.identity import Binding, Decision, Evidence, clone_suspected, decide, normalize_serial, normalize_uuid, usable
from app.assets.reconcile import _event as asset_event
from app.core.security import sha256

COMPONENTS = ("novragent", "wazuh", "greenbone_agent", "novrvms")
WAZUH_MANAGER = "wazuh-manager"
# What the supervisor may report about a vendor agent it manages. Anything else is refused, never stored.
LOCAL_STATES = {"not_installed", "installed", "running", "stopped", "failed", "unsupported", "removed"}


@dataclass
class Registration:
    asset_id: uuid.UUID
    device_id: str
    credential: str                       # shown once; only its SHA-256 is stored
    created_asset: bool
    conflict_id: uuid.UUID | None = None
    notes: list[str] = field(default_factory=list)


def new_credential() -> tuple[str, bytes]:
    token = secrets.token_urlsafe(32)
    return token, sha256(token)


def _addr(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip().split("%")[0])) if value else None
    except ValueError:
        return None


def _mac(value: str | None) -> str | None:
    v = (value or "").strip().lower().replace("-", ":")
    return v if len(v) == 17 and all(c in "0123456789abcdef:" for c in v) and v.count(":") == 5 else None


def _bindings(conn: Connection, ev: list[Evidence]) -> list[Binding]:
    if not ev:
        return []
    rows = conn.execute(text("""SELECT i.asset_id, i.kind, i.value, i.site_key FROM novrsoc.asset_identifiers i JOIN novrsoc.assets a ON a.id = i.asset_id
                                WHERE a.status <> 'retired' AND (i.kind, i.value, i.site_key) IN
                                  (SELECT * FROM unnest(CAST(:k AS text[]), CAST(:v AS text[]), CAST(:s AS text[])))"""),
                        {"k": [e.kind for e in ev], "v": [e.value for e in ev], "s": [e.scope for e in ev]}).all()
    return [Binding(r.asset_id, r.kind, r.value, r.site_key) for r in rows]


def _attach(conn: Connection, asset_id: uuid.UUID, kind: str, value: str, source: str, scope: str = "") -> bool:
    r = conn.execute(text("""INSERT INTO novrsoc.asset_identifiers (org_id, asset_id, kind, value, site_key, sources)
                             VALUES (novrsoc.app_org(), :a, :k, :v, :s, ARRAY[CAST(:src AS text)])
                             ON CONFLICT (org_id, kind, value, site_key) DO NOTHING RETURNING id"""),
                     {"a": asset_id, "k": kind, "v": value, "s": scope, "src": source}).first()
    return r is not None


def component_event(conn: Connection, component_id: uuid.UUID, asset_id: uuid.UUID, kind: str, *, status: str = "", error_code: str = "",
                    actor: str = "", details: dict | None = None) -> None:
    conn.execute(text("""INSERT INTO novrsoc.asset_component_events (org_id, component_id, asset_id, kind, status, error_code, actor_label, details)
                         VALUES (novrsoc.app_org(), :c, :a, :k, :s, :e, :l, CAST(:d AS jsonb))"""),
                 {"c": component_id, "a": asset_id, "k": kind, "s": status, "e": error_code[:60], "l": actor[:200],
                  "d": json.dumps(details or {})})


def upsert_component(conn: Connection, asset_id: uuid.UUID, component: str, *, external_id: str | None = None, manager_ref: str = "",
                     controller_id: uuid.UUID | None = None, status: str, version: str = "", platform: str = "", architecture: str = "",
                     credential_hash: bytes | None = None, actor: str = "") -> uuid.UUID:
    """The one active component of this kind on the asset (per manager). Creating or changing it is recorded in its history."""
    if component not in COMPONENTS:
        raise ValueError("unknown component")
    row = conn.execute(text("""SELECT id, status FROM novrsoc.asset_components WHERE asset_id = :a AND component = :c AND manager_ref = :m
                               AND status NOT IN ('removed', 'revoked')"""), {"a": asset_id, "c": component, "m": manager_ref}).first()
    if row is None:
        cid = conn.execute(text("""INSERT INTO novrsoc.asset_components (org_id, asset_id, component, external_id, manager_ref, controller_id, status,
                                                                         version, platform, architecture, credential_hash)
                                   VALUES (novrsoc.app_org(), :a, :c, :e, :m, :ctl, :s, :v, :p, :ar, :h) RETURNING id"""),
                           {"a": asset_id, "c": component, "e": external_id, "m": manager_ref, "ctl": controller_id, "s": status,
                            "v": version[:80], "p": platform[:80], "ar": architecture[:40], "h": credential_hash}).scalar()
        component_event(conn, cid, asset_id, "registered", status=status, actor=actor)
        return cid
    changed = row.status != status
    conn.execute(text("""UPDATE novrsoc.asset_components SET external_id = coalesce(:e, external_id), controller_id = coalesce(:ctl, controller_id),
                         status = :s, version = CASE WHEN :v <> '' THEN :v ELSE version END, platform = CASE WHEN :p <> '' THEN :p ELSE platform END,
                         architecture = CASE WHEN :ar <> '' THEN :ar ELSE architecture END, updated_at = now() WHERE id = :i"""),
                 {"i": row.id, "e": external_id, "ctl": controller_id, "s": status, "v": version[:80], "p": platform[:80], "ar": architecture[:40]})
    if changed:
        component_event(conn, row.id, asset_id, "health_changed", status=status, actor=actor)
    return row.id


def register_device(conn: Connection, *, hostname: str, os_name: str, source_ip: str | None, wazuh_agent_id: str | None,
                    hardware_uuid: str | None = None, serial: str | None = None, macs: list[str] | None = None, addresses: list[str] | None = None,
                    platform: str = "", architecture: str = "", site_id: uuid.UUID | None = None, actor: str = "enrollment ticket") -> Registration:
    """Create or find the canonical asset for an endpoint whose enrollment the server has already authorised (a valid single-use
    ticket of this organization), issue the NovrAgent device identity and bind the Wazuh agent to the same asset.

    The client never names an asset: it presents evidence, and `identity.decide` says where it may bind. A conflict never merges
    anything: the endpoint gets its own asset WITHOUT the contested durable identifiers, and an identity conflict is opened."""
    device_id = str(uuid.uuid4())
    credential, digest = new_credential()
    hw, sn = normalize_uuid(hardware_uuid), normalize_serial(serial)
    ev: list[Evidence] = [Evidence("novragent_device", device_id, "novragent", confidence="high")]
    if hw:
        ev.append(Evidence("hardware_uuid", hw, "novragent", confidence="high"))
    if sn:
        ev.append(Evidence("serial", sn, "novragent", confidence="medium"))
    if wazuh_agent_id:
        ev.append(Evidence("wazuh_agent", wazuh_agent_id, "wazuh", confidence="high"))
    for m in filter(None, (_mac(x) for x in (macs or []))):
        ev.append(Evidence("mac", m, "novragent"))
    ev = [e for e in (usable(x) for x in ev) if e is not None]
    d = decide(ev, _bindings(conn, ev), registration_proven=True)
    if d.action == "match" and (hw or sn):
        # A durable hardware identifier matched. If the machine no longer looks like the same one (every NIC and the name differ),
        # a copied image is more likely than a rebuilt host: raise a conflict instead of moving the asset.
        held_macs = set(conn.execute(text("SELECT value FROM novrsoc.asset_identifiers WHERE asset_id = :a AND kind = 'mac'"), {"a": d.asset_id}).scalars())
        old_host = conn.execute(text("SELECT hostname FROM novrsoc.assets WHERE id = :a"), {"a": d.asset_id}).scalar()
        if clone_suspected(old_host, hostname, held_macs, {e.value for e in ev if e.kind == "mac"}, "hardware_uuid" if hw else "serial"):
            d = Decision("conflict", reason="a durable hardware identifier matches an existing asset, but every network card and the name differ (cloned image?)",
                         candidates=(d.asset_id,))
    notes: list[str] = []
    conflict_id = None
    contested = {e.key for e in ev if e.level == 1 and e.kind != "novragent_device"} if d.action == "conflict" else set()
    created = d.action != "match"
    if d.action == "match":
        asset_id = d.asset_id
        conn.execute(text("UPDATE novrsoc.assets SET last_seen_at = now(), updated_at = now() WHERE id = :i"), {"i": asset_id})
    else:
        ip = _addr(source_ip)
        asset_id = conn.execute(text("""INSERT INTO novrsoc.assets (org_id, site_id, kind, display_name, hostname, primary_ip, os_platform, os_name)
                                        VALUES (novrsoc.app_org(), :site, 'host', :name, :host, CAST(:ip AS inet), :osp, :osn) RETURNING id"""),
                                {"site": site_id, "name": hostname[:200], "host": hostname.lower()[:64], "ip": ip, "osp": platform[:80] or None,
                                 "osn": os_name[:80] or None}).scalar()
        asset_event(conn, asset_id, "discovered", "novragent", actor, {"decision": d.action, "reason": d.reason})
    if d.action == "conflict":
        conflict_id = conn.execute(text("""INSERT INTO novrsoc.identity_conflicts (org_id, reason, source, candidate_asset_ids, evidence)
                                           VALUES (novrsoc.app_org(), :r, 'novragent_enrollment', CAST(:c AS uuid[]), CAST(:e AS jsonb)) RETURNING id"""),
                                   {"r": d.reason[:300], "c": [str(x) for x in d.candidates] + [str(asset_id)],
                                    "e": json.dumps({"hostname": hostname[:64], "kinds": sorted({k for k, _, _ in contested})})}).scalar()
        notes.append("identity conflict opened for review; the contested durable identifiers were not attached")
    for e in ev:
        if e.key in contested:
            continue
        if e.kind == "mac" or e.kind in ("novragent_device", "hardware_uuid", "serial", "wazuh_agent"):
            _attach(conn, asset_id, e.kind, e.value, e.source, e.scope)
    cid = upsert_component(conn, asset_id, "novragent", external_id=device_id, status="enrolled", platform=platform, architecture=architecture,
                           credential_hash=digest, actor=actor)
    conn.execute(text("UPDATE novrsoc.asset_components SET last_seen_at = now() WHERE id = :i"), {"i": cid})
    if wazuh_agent_id:
        upsert_component(conn, asset_id, "wazuh", external_id=wazuh_agent_id, manager_ref=WAZUH_MANAGER, status="enrollment_pending", actor=actor)
    for a in filter(None, (_addr(x) for x in [source_ip, *(addresses or [])])):
        record_address(conn, asset_id, a, source="novragent", site_id=site_id)
    return Registration(asset_id, device_id, credential, created, conflict_id, notes)


def record_address(conn: Connection, asset_id: uuid.UUID, address: str, *, source: str, interface: str = "", mac: str | None = None,
                   site_id: uuid.UUID | None = None, network: str = "") -> None:
    a = _addr(address)
    if a is None:
        return
    conn.execute(text("""INSERT INTO novrsoc.asset_ip_observations (org_id, asset_id, address, interface_name, mac, site_id, network, source)
                         VALUES (novrsoc.app_org(), :a, CAST(:ip AS inet), :i, CAST(:m AS macaddr), :s, :n, :src)
                         ON CONFLICT (org_id, asset_id, address, interface_name, source) DO UPDATE SET last_seen_at = now(), active = true,
                           mac = coalesce(EXCLUDED.mac, asset_ip_observations.mac)"""),
                 {"a": asset_id, "ip": a, "i": interface[:80], "m": _mac(mac), "s": site_id, "n": network[:120], "src": source})


def deactivate_missing_addresses(conn: Connection, asset_id: uuid.UUID, source: str, keep: list[str]) -> int:
    """Addresses this source no longer reports stay as history, marked inactive. Nothing is deleted."""
    keep = [x for x in (_addr(k) for k in keep) if x]
    return conn.execute(text("""UPDATE novrsoc.asset_ip_observations SET active = false WHERE asset_id = :a AND source = :s AND active
                                AND NOT (host(address) = ANY(:k))"""), {"a": asset_id, "s": source, "k": keep}).rowcount


def apply_heartbeat(conn: Connection, credential_hash: bytes, report: dict, *, now: datetime | None = None) -> dict:
    """The supervisor's periodic report. The device is identified by its credential only (the asset is never named by the client).
    Records the supervisor's own health, each managed vendor agent's LOCAL state, and the addresses the host currently holds."""
    dev = conn.execute(text("""SELECT id, asset_id FROM novrsoc.asset_components WHERE credential_hash = :h AND component = 'novragent'
                               AND status NOT IN ('revoked', 'removed') FOR UPDATE"""), {"h": credential_hash}).first()
    if dev is None:
        return {"accepted": False}
    asset_id = dev.asset_id
    conn.execute(text("""UPDATE novrsoc.asset_components SET last_seen_at = now(), version = CASE WHEN :v <> '' THEN :v ELSE version END,
                         status = 'enrolled', updated_at = now() WHERE id = :i"""), {"v": str(report.get("version", ""))[:80], "i": dev.id})
    for c in report.get("components", []):
        name, state = c.get("component"), c.get("state")
        if name not in ("wazuh", "greenbone_agent", "novrvms") or state not in LOCAL_STATES:
            continue
        row = conn.execute(text("""SELECT id, status FROM novrsoc.asset_components WHERE asset_id = :a AND component = :c
                                   AND status NOT IN ('removed', 'revoked') ORDER BY created_at DESC LIMIT 1"""), {"a": asset_id, "c": name}).first()
        err = str(c.get("error_code", ""))[:60]
        if state in ("not_installed", "removed") and row is None:
            continue
        status = {"failed": "failed", "unsupported": "unsupported", "removed": "removed", "stopped": "disconnected"}.get(state)
        if row is None:
            ctl = None
            upsert_component(conn, asset_id, name, status=status or "enrollment_pending", version=str(c.get("version", "")), controller_id=ctl,
                             manager_ref=WAZUH_MANAGER if name == "wazuh" else "", actor="novragent")
            continue
        if status and row.status != status:
            conn.execute(text("UPDATE novrsoc.asset_components SET status = :s, last_error_code = :e, updated_at = now() WHERE id = :i"),
                         {"s": status, "e": err, "i": row.id})
            component_event(conn, row.id, asset_id, "error" if state == "failed" else "health_changed", status=status, error_code=err, actor="novragent")
        if c.get("version"):
            conn.execute(text("UPDATE novrsoc.asset_components SET version = :v WHERE id = :i"), {"v": str(c["version"])[:80], "i": row.id})
    seen: list[str] = []
    for n in report.get("interfaces", [])[:32]:
        for a in n.get("addresses", [])[:16]:
            record_address(conn, asset_id, a, source="novragent", interface=str(n.get("name", "")), mac=n.get("mac"))
            if _addr(a):
                seen.append(a)
    deactivate_missing_addresses(conn, asset_id, "novragent", seen)
    return {"accepted": True, "asset_id": asset_id}


def apply_wazuh_status(conn: Connection, agent_id: str, *, api_status: str, last_keepalive: datetime | None, version: str = "") -> bool:
    """Called with what the Wazuh manager itself reports. Only the manager's status makes the component `enrolled`."""
    row = conn.execute(text("""SELECT id, asset_id, status FROM novrsoc.asset_components WHERE org_id = novrsoc.app_org() AND component = 'wazuh' AND external_id = :a
                               AND status NOT IN ('removed', 'revoked')"""), {"a": agent_id}).first()
    if row is None:
        return False
    known = {"active": "enrolled", "disconnected": "disconnected", "never_connected": "enrollment_pending", "pending": "enrollment_pending"}
    status = known.get(api_status, "failed")
    err = "" if api_status in known else "unknown_manager_status"
    conn.execute(text("""UPDATE novrsoc.asset_components SET status = :s, last_seen_at = coalesce(:k, last_seen_at), version = CASE WHEN :v <> '' THEN :v ELSE version END,
                         last_error_code = :e, updated_at = now() WHERE id = :i"""), {"s": status, "k": last_keepalive, "v": version[:80], "e": err, "i": row.id})
    if status != row.status:
        component_event(conn, row.id, row.asset_id, "health_changed", status=status, actor="wazuh-manager")
    return True


def mark_wazuh_missing(conn: Connection, seen_agent_ids: set[str]) -> int:
    """After a SUCCESSFUL manager listing: a Wazuh component of this organization whose agent the manager no longer lists is failed, never kept healthy."""
    rows = conn.execute(text("""SELECT id, asset_id, external_id, status FROM novrsoc.asset_components WHERE org_id = novrsoc.app_org() AND component = 'wazuh' AND external_id IS NOT NULL
                                AND status NOT IN ('removed', 'revoked', 'unsupported', 'install_pending')""")).all()
    n = 0
    for r in rows:
        if r.external_id in seen_agent_ids:
            continue
        conn.execute(text("UPDATE novrsoc.asset_components SET status = 'failed', last_error_code = 'manager_record_missing', updated_at = now() WHERE id = :i"), {"i": r.id})
        if r.status != "failed":
            component_event(conn, r.id, r.asset_id, "health_changed", status="failed", error_code="manager_record_missing", actor="wazuh-manager")
        n += 1
    return n


def revoke_component(conn: Connection, asset_id: uuid.UUID, component: str, *, actor: str) -> int:
    rows = conn.execute(text("""UPDATE novrsoc.asset_components SET status = 'revoked', revoked_at = now(), credential_hash = NULL, updated_at = now()
                                WHERE asset_id = :a AND component = :c AND status NOT IN ('removed', 'revoked') RETURNING id"""),
                        {"a": asset_id, "c": component}).all()
    for r in rows:
        component_event(conn, r.id, asset_id, "revoked", status="revoked", actor=actor)
    return len(rows)


def _network_outcomes(conn: Connection, asset_id: uuid.UUID) -> list[cov.TargetOutcome]:
    """Per-target outcomes of network scans that were attributed to THIS asset at observation time (vms progress.asset_targets)."""
    rows = conn.execute(text("""SELECT j.finished_at, t.key AS target, j.progress->'outcomes'->>t.key AS outcome
                                FROM novrsoc.vms_scan_jobs j, LATERAL jsonb_each_text(coalesce(j.progress->'asset_targets', '{}'::jsonb)) t
                                WHERE j.state = 'completed' AND t.value = CAST(:a AS text) AND j.finished_at > now() - interval '120 days'"""),
                        {"a": str(asset_id)}).all()
    return [cov.TargetOutcome(r.target, r.outcome == "completed", r.finished_at if r.outcome == "completed" else None) for r in rows]


def coverage_for_asset(conn: Connection, asset_id: uuid.UUID, *, now: datetime | None = None, controller_configured: bool | None = None,
                       network_in_scope: bool | None = None) -> cov.AssetCoverage:
    now = now or datetime.now(timezone.utc)
    comps = {c: conn.execute(text("""SELECT * FROM novrsoc.asset_components WHERE asset_id = :a AND component = :c
                                     ORDER BY (status IN ('removed', 'revoked')), created_at DESC LIMIT 1"""), {"a": asset_id, "c": c}).first()
             for c in ("wazuh", "greenbone_agent")}
    w = comps["wazuh"]
    wazuh = cov.wazuh_state(enrolled=w is not None and w.status not in ("removed", "revoked"), revoked=w is not None and w.status == "revoked",
                            manager_error=w.last_error_code if w is not None and w.status == "failed" else "",
                            supported=not (w is not None and w.status == "unsupported"),
                            api_status={"enrolled": "active", "disconnected": "disconnected", "enrollment_pending": "never_connected"}.get(w.status) if w else None,
                            last_keepalive=w.last_seen_at if w else None, now=now)
    g = comps["greenbone_agent"]
    if controller_configured is None:
        controller_configured = bool(conn.execute(text("SELECT 1 FROM novrsoc.greenbone_controllers WHERE enabled LIMIT 1")).first())
    gb = cov.greenbone_agent_state(
        controller_configured=controller_configured, supported_platform=not (g is not None and g.status == "unsupported"),
        revoked=g is not None and g.status == "revoked", installed=g is not None and g.status not in ("removed", "revoked", "install_pending"),
        registered=g is not None and g.external_id is not None, authorized=g is not None and g.status in ("enrolled", "disconnected", "failed"),
        heartbeat_active=None if g is None else g.status != "disconnected", last_heartbeat=g.last_seen_at if g else None,
        last_report_at=g.last_report_at if g else None, last_report_failed=g is not None and g.status == "failed", now=now)
    outcomes = _network_outcomes(conn, asset_id)
    if network_in_scope is None:
        network_in_scope = bool(outcomes) or bool(conn.execute(text("""SELECT 1 FROM novrsoc.vms_enrollments WHERE asset_id = :a LIMIT 1"""), {"a": asset_id}).first())
    net = cov.network_state(in_scope=network_in_scope, outcomes=outcomes, now=now)
    return cov.combine(wazuh, gb, net)


def ingest_controller_agents(conn: Connection, controller_id: uuid.UUID, agents: list[dict], *, now: datetime | None = None) -> dict:
    """Apply one snapshot of the agents a Greenbone Agent Controller reports. Controller state only: this never marks a report received.

    An agent already linked (same agent id on this controller) is updated. A new agent is linked to an asset ONLY when exactly one asset of
    the organization carries a Greenbone component that the NovrAgent supervisor reported locally and not yet linked, AND the controller's
    hostname equals the asset's hostname AND one of the controller's addresses is an active address of that asset. Anything else is left
    unlinked and opens an identity conflict for review: a hostname or an address alone never binds."""
    out = {"updated": 0, "linked": 0, "awaiting_authorization": 0, "unlinked": 0, "conflicts_opened": 0}
    for a in agents:
        status = "awaiting_authorization" if not a["authorized"] else ("enrolled" if a["connected"] else "disconnected")
        out["awaiting_authorization"] += status == "awaiting_authorization"
        row = conn.execute(text("""SELECT id, asset_id, status FROM novrsoc.asset_components WHERE component = 'greenbone_agent' AND controller_id = :c
                                   AND external_id = :e AND status NOT IN ('removed', 'revoked')"""), {"c": controller_id, "e": a["agent_id"]}).first()
        if row is None:
            host = (a.get("hostname") or "").strip().lower()
            ips = [x for x in (_addr(i) for i in a.get("ips", [])) if x]
            cands = conn.execute(text("""SELECT DISTINCT c.id, c.asset_id FROM novrsoc.asset_components c JOIN novrsoc.assets s ON s.id = c.asset_id
                                         WHERE c.component = 'greenbone_agent' AND c.external_id IS NULL AND c.status NOT IN ('removed', 'revoked')
                                           AND s.status <> 'retired' AND lower(s.hostname) = :h AND EXISTS
                                           (SELECT 1 FROM novrsoc.asset_ip_observations o WHERE o.asset_id = c.asset_id AND o.active AND host(o.address) = ANY(:ips))"""),
                                 {"h": host, "ips": ips}).all() if host and ips else []
            if len(cands) == 1:
                row = conn.execute(text("""UPDATE novrsoc.asset_components SET external_id = :e, controller_id = :c, manager_ref = :m, updated_at = now()
                                           WHERE id = :i RETURNING id, asset_id, status"""),
                                   {"e": a["agent_id"], "c": controller_id, "m": str(controller_id), "i": cands[0].id}).first()
                _attach(conn, row.asset_id, "greenbone_agent", a["agent_id"], "greenbone", str(controller_id))
                component_event(conn, row.id, row.asset_id, "registered", status=status, actor="greenbone-controller",
                                details={"link": "single candidate by hostname and active address"})
                out["linked"] += 1
            else:
                out["unlinked"] += 1
                if not conn.execute(text("""SELECT 1 FROM novrsoc.identity_conflicts WHERE status = 'open' AND source = 'greenbone_controller'
                                            AND evidence->>'agent_id' = :a AND evidence->>'controller_id' = :c"""), {"a": a["agent_id"], "c": str(controller_id)}).first():
                    conn.execute(text("""INSERT INTO novrsoc.identity_conflicts (org_id, reason, source, candidate_asset_ids, evidence)
                                         VALUES (novrsoc.app_org(), :r, 'greenbone_controller', CAST(:ids AS uuid[]), CAST(:e AS jsonb))"""),
                                 {"r": "a Greenbone agent matches no single asset" if not cands else "a Greenbone agent matches several assets",
                                  "ids": [str(x.asset_id) for x in cands],
                                  "e": json.dumps({"agent_id": a["agent_id"], "controller_id": str(controller_id), "hostname": host[:120]})})
                    out["conflicts_opened"] += 1
                continue
        conn.execute(text("""UPDATE novrsoc.asset_components SET status = :s, last_seen_at = coalesce(:t, last_seen_at), version = CASE WHEN :v <> '' THEN :v ELSE version END,
                             updated_at = now() WHERE id = :i"""), {"s": status, "t": a.get("last_heartbeat"), "v": (a.get("agent_version") or "")[:80], "i": row.id})
        if row.status != status:
            component_event(conn, row.id, row.asset_id, "authorized" if status == "enrolled" and row.status == "awaiting_authorization" else "health_changed",
                            status=status, actor="greenbone-controller")
        for ip in a.get("ips", []):
            record_address(conn, row.asset_id, ip, source="greenbone")
        out["updated"] += 1
    return out
