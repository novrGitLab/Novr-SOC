"""Greenbone Agent Controller integration (read side) for NovrAgent coverage.

Scope of what is implemented, and why:
  * list the agents an OPENVAS SCAN Agent Controller knows (GMP 22.8 `get_agents`) and normalise each `<agent>` element, using only the
    element names the GMP 22.8 reference documents: hostname, agent_id, authorized (1/0), connection_status, last_update,
    last_updater_heartbeat, ip (repeatable), agent_version, updater_version, operating_system, architecture, update_to_latest,
    agent_update_available, scanner;
  * produce the snapshot NovrSOC stores (it never trusts the controller's hostname alone to name an asset: linking is done server side);
  * the controller-side registry/authorisation of an agent is NOT driven from here: the documented path is the OPENVAS SCAN web interface,
    and the GMP request shape for modifying an agent was not verified, so no such call exists in this module.
Not verified against a live controller: every function here is exercised with GMP-shaped fixtures only.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone

# connection_status: the manual gives no enumeration; only "inactive" is shown. Everything except an explicit, documented-looking
# "active" is treated as not connected.
ACTIVE = "active"


@dataclass(frozen=True)
class ControllerAgent:
    controller_agent_uuid: str            # the <agent id="..."> object id on the controller
    agent_id: str                         # <agent_id>, the agent's own identifier
    hostname: str
    authorized: bool
    connection_status: str
    last_update: datetime | None
    last_heartbeat: datetime | None
    ips: tuple[str, ...] = ()
    agent_version: str = ""
    updater_version: str = ""
    operating_system: str = ""
    architecture: str = ""
    update_available: bool = False
    scanner_id: str = ""
    raw_fields: tuple[str, ...] = field(default=(), repr=False)

    @property
    def connected(self) -> bool:
        return self.connection_status.strip().lower() == ACTIVE


def _when(value: str | None) -> datetime | None:
    v = (value or "").strip()
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _flag(value: str | None) -> bool:
    return (value or "").strip() in ("1", "true", "True")


def parse_agents(response: ET.Element) -> list[ControllerAgent]:
    """`<get_agents_response>` -> agents. An element without an id or agent_id is skipped (it cannot be tied to anything)."""
    out: list[ControllerAgent] = []
    for a in response.findall("agent"):
        uuid_, agent_id = a.get("id") or "", (a.findtext("agent_id") or "").strip()
        if not uuid_ or not agent_id:
            continue
        scanner = a.find("scanner")
        out.append(ControllerAgent(
            controller_agent_uuid=uuid_, agent_id=agent_id, hostname=(a.findtext("hostname") or "").strip(),
            authorized=_flag(a.findtext("authorized")), connection_status=(a.findtext("connection_status") or "").strip(),
            last_update=_when(a.findtext("last_update")), last_heartbeat=_when(a.findtext("last_updater_heartbeat")),
            ips=tuple(i.text.strip() for i in a.findall("ip") if i.text and i.text.strip()),
            agent_version=(a.findtext("agent_version") or "").strip(), updater_version=(a.findtext("updater_version") or "").strip(),
            operating_system=(a.findtext("operating_system") or "").strip(), architecture=(a.findtext("architecture") or "").strip(),
            update_available=_flag(a.findtext("agent_update_available")),
            scanner_id=(scanner.get("id") if scanner is not None else "") or "", raw_fields=tuple(sorted({c.tag for c in a}))))
    return out


def snapshot(agents: list[ControllerAgent]) -> list[dict]:
    """The JSON the worker sends to NovrSOC. No secret is ever part of a controller agent record."""
    return [{"controller_agent_uuid": a.controller_agent_uuid, "agent_id": a.agent_id, "hostname": a.hostname, "authorized": a.authorized,
             "connected": a.connected, "connection_status": a.connection_status[:40],
             "last_heartbeat": a.last_heartbeat.isoformat() if a.last_heartbeat else None,
             "ips": list(a.ips)[:16], "agent_version": a.agent_version[:80], "operating_system": a.operating_system[:120],
             "architecture": a.architecture[:40], "update_available": a.update_available} for a in agents[:5000]]


def list_agents(gmp) -> list[dict]:
    """One snapshot of every agent the controller reports (the GMP session must already be authenticated)."""
    return snapshot(parse_agents(gmp.get_agents()))
