"""Device identity hierarchy for NovrAgent (pure decision logic, no database access).

One canonical asset (`novrsoc.assets.id`) per physical or virtual device. Evidence about a device arrives from independent
sources (Wazuh, Greenbone, NovrAgent, network scans) and is ranked in four levels:

  1. DURABLE   novragent_device, hardware_uuid (SMBIOS), cloud_id, serial
  2. COMPONENT wazuh_agent, greenbone_agent (an installation of a vendor agent: NOT a hardware identity)
  3. NETWORK   mac, ip (time-aware observations, site scoped)
  4. SUPPORT   hostname, fqdn, domain, url

`decide` answers one question for one observation: which existing asset, if any, may it be bound to? The answer is one of
  match      bind to this asset (a durable identifier agrees, or a component identity is proven by an authorised registration)
  create     nothing known: a new asset may be created
  conflict   strong evidence disagrees (needs a person; nothing is merged or created automatically)
  unresolved weak evidence only (IP/hostname) points at one or more assets: keep the observation, attach it to nothing

IP address and hostname never decide on their own. A changed IP, hostname or component ID never creates a duplicate when a
durable identifier matches. This module is the specification the database-backed reconciler (app/assets/reconcile.py) must
satisfy; it holds the rules so they can be tested without a database.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Literal

DURABLE = ("novragent_device", "hardware_uuid", "cloud_id", "serial")
COMPONENT = ("wazuh_agent", "greenbone_agent")
NETWORK = ("mac", "ip")
SUPPORT = ("hostname", "fqdn", "domain", "url")
LEVEL = {**{k: 1 for k in DURABLE}, **{k: 2 for k in COMPONENT}, **{k: 3 for k in NETWORK}, **{k: 4 for k in SUPPORT}}

# SMBIOS/system UUIDs that firmware vendors and hypervisor templates ship on many machines. They are not identities.
PLACEHOLDER_UUIDS = frozenset({
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "03000200-0400-0500-0006-000700080009",     # a widely shipped AMI default
    "12345678-1234-5678-1234-567812345678",
    "11111111-1111-1111-1111-111111111111",
    "00000000-0000-0000-0000-000000000001",
})
PLACEHOLDER_SERIALS = frozenset({"", "0", "none", "n/a", "na", "unknown", "default string", "to be filled by o.e.m.", "system serial number",
                                 "not specified", "not available", "123456789", "0123456789", "serial number"})
_UUID_HEX = re.compile(r"^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$")


def normalize_uuid(value: str | None) -> str | None:
    """Canonical lower-case hyphenated UUID, or None when the text is not a UUID or is a known placeholder."""
    if not value:
        return None
    v = value.strip().strip("{}").lower()
    if not _UUID_HEX.match(v):
        return None
    v = str(uuid.UUID(v))
    return None if v in PLACEHOLDER_UUIDS else v


def normalize_serial(value: str | None) -> str | None:
    v = (value or "").strip()
    return None if v.lower() in PLACEHOLDER_SERIALS or len(v) < 4 else v.upper()


@dataclass(frozen=True)
class Evidence:
    kind: str
    value: str
    source: str                          # wazuh | greenbone | novragent | network_scan | cloud | manual
    scope: str = ""                      # site / manager / controller the value is unique within ('' = global)
    confidence: Literal["high", "medium", "low"] = "medium"
    observed_at: datetime | None = None

    @property
    def level(self) -> int:
        return LEVEL.get(self.kind, 4)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.value, self.scope)


@dataclass(frozen=True)
class Binding:
    """What the database already knows: this identifier belongs to this asset."""
    asset_id: uuid.UUID
    kind: str
    value: str
    scope: str = ""
    revoked: bool = False


@dataclass
class Decision:
    action: Literal["match", "create", "conflict", "unresolved"]
    asset_id: uuid.UUID | None = None
    reason: str = ""
    candidates: tuple[uuid.UUID, ...] = ()
    notes: list[str] = field(default_factory=list)


def usable(ev: Evidence) -> Evidence | None:
    """The evidence with its value normalised, or None when it must not be used as an identity (placeholder, malformed)."""
    if ev.kind == "hardware_uuid" or ev.kind == "novragent_device":
        n = normalize_uuid(ev.value)
        return None if n is None else Evidence(ev.kind, n, ev.source, ev.scope, ev.confidence, ev.observed_at)
    if ev.kind == "serial":
        n = normalize_serial(ev.value)
        return None if n is None else Evidence(ev.kind, n, ev.source, ev.scope, ev.confidence, ev.observed_at)
    v = (ev.value or "").strip()
    return Evidence(ev.kind, v.lower() if ev.kind in ("mac", "hostname", "fqdn", "domain", "cloud_id") else v, ev.source, ev.scope,
                    ev.confidence, ev.observed_at) if v else None


def decide(evidence: Iterable[Evidence], bindings: Iterable[Binding], *, registration_proven: bool = False,
           duplicate_durable_in_flight: bool = False) -> Decision:
    """Decide where one observation may bind.

    registration_proven: the observation carries a NovrAgent registration the server validated (single-use enrollment ticket
      of this organization). Only then may a component ID (Wazuh / Greenbone) be bound to the asset the registration names.
    duplicate_durable_in_flight: another observation presenting the same durable identifier from a different registration is
      being processed concurrently (a cloned image): neither may be merged automatically.
    """
    ev = [e for e in (usable(x) for x in evidence) if e is not None]
    live = [b for b in bindings if not b.revoked]
    by_key: dict[tuple[str, str, str], set[uuid.UUID]] = {}
    for b in live:
        by_key.setdefault((b.kind, b.value, b.scope), set()).add(b.asset_id)

    durable = [e for e in ev if e.level == 1]
    component = [e for e in ev if e.level == 2]
    weak = [e for e in ev if e.level >= 3]

    if duplicate_durable_in_flight and durable:
        return Decision("conflict", reason="the same durable identifier is presented by two registrations (cloned image?)")

    # 1. durable identifiers decide first
    durable_hits: set[uuid.UUID] = set()
    for e in durable:
        durable_hits |= by_key.get(e.key, set())
    if len(durable_hits) > 1:
        return Decision("conflict", reason="durable identifiers point at different assets", candidates=tuple(sorted(durable_hits)))
    if durable_hits:
        asset = next(iter(durable_hits))
        # the asset must not hold a DIFFERENT durable value of a kind this observation also carries
        for e in durable:
            held = {b.value for b in live if b.asset_id == asset and b.kind == e.kind and b.scope == e.scope}
            if held and e.value not in held:
                return Decision("conflict", reason=f"asset already holds a different {e.kind}", candidates=(asset,))
        return Decision("match", asset, "durable identifier", (asset,))

    # 2. component identities: proven registration only
    comp_hits: set[uuid.UUID] = set()
    for e in component:
        comp_hits |= by_key.get(e.key, set())
    if len(comp_hits) > 1:
        return Decision("conflict", reason="component identities point at different assets", candidates=tuple(sorted(comp_hits)))
    if comp_hits:
        asset = next(iter(comp_hits))
        if durable:
            # a durable value that is NEW for an asset that already has one of that kind is a conflict, otherwise it extends the asset
            for e in durable:
                held = {b.value for b in live if b.asset_id == asset and b.kind == e.kind}
                if held and e.value not in held:
                    return Decision("conflict", reason=f"component identity belongs to an asset with a different {e.kind}", candidates=(asset,))
        return Decision("match", asset, "component identity", (asset,), notes=["durable identifier will be attached"] if durable else [])
    if component and registration_proven:
        return Decision("create", reason="proven registration, no asset yet")

    # 3. weak evidence never merges
    weak_hits: set[uuid.UUID] = set()
    for e in weak:
        weak_hits |= by_key.get(e.key, set())
    if weak_hits and not durable and not component:
        return Decision("unresolved", reason="only network or name evidence matches", candidates=tuple(sorted(weak_hits)))
    if weak_hits:
        return Decision("create", reason="strong identifiers are new; weak evidence alone is not a reason to merge", candidates=tuple(sorted(weak_hits)),
                        notes=["weak candidates left for review"])
    return Decision("create", reason="no known identifier")


def clone_suspected(first_seen_hostname: str | None, new_hostname: str | None, held_macs: set[str], new_macs: set[str],
                    durable_kind_matched: str | None) -> bool:
    """A durable hardware identifier matched, but the machine no longer looks like the same one: every MAC differs and
    the hostname differs. A copied VM image keeps its SMBIOS UUID while the NICs are new. The caller raises an identity
    conflict for review rather than moving the asset."""
    if durable_kind_matched not in ("hardware_uuid", "serial") or not held_macs or not new_macs:
        return False
    same_name = (first_seen_hostname or "").lower() == (new_hostname or "").lower() and bool(new_hostname)
    return held_macs.isdisjoint(new_macs) and not same_name
