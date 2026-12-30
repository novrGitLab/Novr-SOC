"""NovrSOC V2 shared contracts, version 1. Import modules explicitly, e.g.
`from novrsoc_contracts.v1 import platform, collector, soar, vms`."""
from . import (account, administration, ai_gateway, analytics, chat, collector, command, common, continuity, cti, endpoints, governance, insights,  # noqa: F401
               inventory, mssp, networks, nhai, operations, platform, portal, posture, protection, reporting, secops, siem, soar, soc, sources, vlm, vms)
from .common import CONTRACT_VERSION  # noqa: F401

MODULES = {"common": common, "platform": platform, "collector": collector, "soar": soar, "vms": vms,
           "insights": insights, "nhai": nhai, "ai_gateway": ai_gateway, "protection": protection,
           "governance": governance, "operations": operations, "endpoints": endpoints, "soc": soc,
           # consolidation (additive)
           "inventory": inventory, "secops": secops, "posture": posture, "continuity": continuity, "chat": chat,
           "administration": administration, "command": command,
           # organization management (additive)
           "sources": sources,
           # organization portals and onboarding (additive)
           "portal": portal,
           # MSSP operations (additive, migration 0025)
           "mssp": mssp,
           # vulnerability lifecycle management (additive, migration 0042)
           "vlm": vlm,
           # backend completion (additive, migration 0043)
           "analytics": analytics, "reporting": reporting, "account": account, "siem": siem,
           # customer private networks and connectors (additive, migration 0044)
           "networks": networks,
           # cyber threat intelligence (additive, migration 0049)
           "cti": cti}
