"""Discovered-host registration. Discovery never creates authorization.

A discovery engine (Nmap, or Subfinder/dnsx/httpx) reports hosts it saw. The API, not the worker, decides what each one is:

  registered             inside the job's approved, unexpired scope, outside the protected networks, and its address belongs to
                         no other asset: it becomes (or updates) an asset in the shared inventory, and may then be assessed
  protected_network      one of its addresses lies in a protected network of the scan policy: recorded, never registered
  shared_address         an address two assets already report: never guess which device answered
  pending_authorization  seen, but its name or address is outside the approved scope: recorded as a candidate only, so an owner
                         can decide whether to approve a scope for it. It is not an asset and nothing may scan it.

Everything is bounded and idempotent: one row per (organization, host), refreshed on every sighting.
"""
from __future__ import annotations

import ipaddress
import json
import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.assets import reconcile
from app.vms import policy as vpolicy

MAX_ATTR = 20


def _valid_ip(v: str) -> str | None:
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return None


def classify(conn: Connection, *, host: str, addresses: list[str], scope, protected: list[str], in_scope) -> tuple[str, str]:
    """(decision, reason). `scope` is the job's scope row (kind, value, valid_until already checked by the caller)."""
    ips = [a for a in (_valid_ip(x) for x in addresses) if a]
    if _valid_ip(host):
        ips = sorted({*ips, _valid_ip(host)})
    named_in = in_scope(host, scope.kind, scope.value)
    # An address-only observation inside an ip/cidr scope is in scope by address; a name inside a domain scope by name.
    addr_in = bool(ips) and all(in_scope(a, scope.kind, scope.value) for a in ips) if scope.kind in ("ip", "cidr") else False
    if not (named_in or addr_in):
        return "pending_authorization", "Seen, but outside the approved scope: approve a scope to onboard it"
    if any(vpolicy.touches_protected(a, protected) for a in ips):
        return "protected_network", "An address lies in a protected network of the scan policy"
    for a in ips:
        if vpolicy.address_holders(conn, a) > 1:
            return "shared_address", f"{a} is reported by more than one asset: not registered"
    return "registered", "Inside the approved scope"


def record(conn: Connection, *, job_id: uuid.UUID, scope, observations: list, protected: list[str], in_scope) -> dict:
    """Store a batch of discovered hosts and register the ones the scope authorizes. Returns the counts."""
    counts = {"received": len(observations), "registered": 0, "pending_authorization": 0, "protected_network": 0, "shared_address": 0}
    for o in observations:
        host = o.host.strip().lower().rstrip(".")
        if not host:
            continue
        addrs = [a for a in (_valid_ip(x) for x in o.addresses) if a]
        decision, reason = classify(conn, host=host, addresses=addrs, scope=scope, protected=protected, in_scope=in_scope)
        asset_id = None
        if decision == "registered":
            ids = reconcile.host_identifiers(host)
            if ids:
                asset_id = reconcile.upsert(conn, reconcile.Observation(
                    source="vms", kind="host", display_name=host, identifiers=ids,
                    attributes={"primary_ip": addrs[0] if addrs else reconcile.normalize("ip", host),
                                "fqdn": reconcile.normalize("fqdn", host) if not _valid_ip(host) else None},
                    services=[{"port": sv.port, "protocol": sv.protocol, "name": sv.name, "product": sv.product, "version": sv.version}
                              for sv in o.services]),
                    f"vlm discovery job {job_id}").asset_id
        attrs = dict(list(o.attributes.items())[:MAX_ATTR])
        conn.execute(text("""
            INSERT INTO novrsoc.vlm_discovered_hosts (org_id, host, addresses, source, decision, reason, scope_id, asset_id, job_id, attributes)
            VALUES (novrsoc.app_org(), :h, :a, :s, :d, :r, :sc, :as, :j, CAST(:at AS jsonb))
            ON CONFLICT (org_id, host) DO UPDATE SET addresses = EXCLUDED.addresses, source = EXCLUDED.source, decision = EXCLUDED.decision,
              reason = EXCLUDED.reason, scope_id = EXCLUDED.scope_id, asset_id = coalesce(EXCLUDED.asset_id, vlm_discovered_hosts.asset_id),
              job_id = EXCLUDED.job_id, attributes = vlm_discovered_hosts.attributes || EXCLUDED.attributes, last_seen_at = now()"""),
            {"h": host, "a": addrs, "s": o.source, "d": decision, "r": reason, "sc": scope.id if decision != "pending_authorization" else None,
             "as": asset_id, "j": job_id, "at": json.dumps(attrs)})
        counts[decision] += 1
    return counts
