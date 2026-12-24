"""Wazuh agent components of an asset (database layer).

Wazuh is the only endpoint agent. An asset's `wazuh` component records what the Wazuh MANAGER itself reports for the agent bound to the
asset (status, keep-alive, version): it is created and kept current by the organization-scoped Wazuh sync (idempotent), never by the
endpoint. Historical records of retired components (the former NovrAgent supervisor and Greenbone agent) stay in the table untouched
and are read-only history; nothing writes them any more.

Runs inside the caller's tenant context (RLS: novrsoc.app_org()).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.engine import Connection

WAZUH_MANAGER = "wazuh-manager"
# The manager's own agent statuses mapped to the component status vocabulary.
_KNOWN = {"active": "enrolled", "disconnected": "disconnected", "never_connected": "enrollment_pending", "pending": "enrollment_pending"}


def component_event(conn: Connection, component_id: uuid.UUID, asset_id: uuid.UUID, kind: str, *, status: str = "", error_code: str = "",
                    actor: str = "", details: dict | None = None) -> None:
    conn.execute(text("""INSERT INTO novrsoc.asset_component_events (org_id, component_id, asset_id, kind, status, error_code, actor_label, details)
                         VALUES (novrsoc.app_org(), :c, :a, :k, :s, :e, :l, CAST(:d AS jsonb))"""),
                 {"c": component_id, "a": asset_id, "k": kind, "s": status, "e": error_code[:60], "l": actor[:200],
                  "d": json.dumps(details or {})})


def apply_wazuh_status(conn: Connection, asset_id: uuid.UUID, agent_id: str, *, api_status: str, last_keepalive: datetime | None,
                       version: str = "", platform: str = "") -> uuid.UUID | None:
    """Record what the Wazuh manager itself reports for this agent, creating the component the first time the sync sees it. Only the
    manager's status makes the component `enrolled`; the endpoint's own claims are never used."""
    status = _KNOWN.get(api_status, "failed")
    err = "" if api_status in _KNOWN else "unknown_manager_status"
    row = conn.execute(text("""SELECT id, status FROM novrsoc.asset_components WHERE org_id = novrsoc.app_org() AND component = 'wazuh'
                               AND external_id = :a AND status NOT IN ('removed', 'revoked')"""), {"a": agent_id}).first()
    if row is None:
        cid = conn.execute(text("""INSERT INTO novrsoc.asset_components (org_id, asset_id, component, external_id, manager_ref, status, version, platform,
                                                                         last_seen_at, last_error_code)
                                   VALUES (novrsoc.app_org(), :asset, 'wazuh', :a, :m, :s, :v, :p, :k, :e)
                                   ON CONFLICT DO NOTHING RETURNING id"""),
                           {"asset": asset_id, "a": agent_id, "m": WAZUH_MANAGER, "s": status, "v": version[:80], "p": platform[:80],
                            "k": last_keepalive, "e": err}).scalar()
        if cid is None:                      # another active wazuh component already holds this asset or agent: leave it as it is
            return conn.execute(text("""SELECT id FROM novrsoc.asset_components WHERE org_id = novrsoc.app_org() AND component = 'wazuh'
                                        AND (external_id = :a OR asset_id = :asset) AND status NOT IN ('removed', 'revoked') LIMIT 1"""),
                                {"a": agent_id, "asset": asset_id}).scalar()
        component_event(conn, cid, asset_id, "registered", status=status, actor=WAZUH_MANAGER)
        return cid
    conn.execute(text("""UPDATE novrsoc.asset_components SET status = :s, last_seen_at = coalesce(:k, last_seen_at),
                         version = CASE WHEN :v <> '' THEN :v ELSE version END, last_error_code = :e, updated_at = now() WHERE id = :i"""),
                 {"s": status, "k": last_keepalive, "v": version[:80], "e": err, "i": row.id})
    if status != row.status:
        component_event(conn, row.id, asset_id, "health_changed", status=status, actor=WAZUH_MANAGER)
    return row.id


def mark_wazuh_missing(conn: Connection, seen_agent_ids: set[str]) -> int:
    """After a SUCCESSFUL manager listing: a Wazuh component of this organization whose agent the manager no longer lists is failed,
    never kept healthy."""
    rows = conn.execute(text("""SELECT id, asset_id, external_id, status FROM novrsoc.asset_components WHERE org_id = novrsoc.app_org()
                                AND component = 'wazuh' AND external_id IS NOT NULL
                                AND status NOT IN ('removed', 'revoked', 'unsupported', 'install_pending')""")).all()
    n = 0
    for r in rows:
        if r.external_id in seen_agent_ids:
            continue
        conn.execute(text("UPDATE novrsoc.asset_components SET status = 'failed', last_error_code = 'manager_record_missing', updated_at = now() WHERE id = :i"),
                     {"i": r.id})
        if r.status != "failed":
            component_event(conn, r.id, r.asset_id, "health_changed", status="failed", error_code="manager_record_missing", actor=WAZUH_MANAGER)
        n += 1
    return n
