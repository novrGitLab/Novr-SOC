"""One pass of the Greenbone Agent Controller sync: ask the organization's controller which agents it knows and tell NovrSOC.

  python agent_sync.py            (run from a timer; one pass, then exit)

Environment (names only; nothing is printed):
  NOVRSOC_API_URL, VMS_WORKER_TOKEN        the same machine identity the VMS worker uses (one organization)
  GVM_SOCKET | GVM_HOST + GVM_PORT + GVM_CA_CERT, GVM_USER, GVM_PASSWORD     the GMP endpoint of the OPENVAS SCAN appliance
  GVM_AGENT_CONTROLLER_ID                  the NovrSOC controller (greenbone_controllers.id) this GMP endpoint belongs to

It reports CONTROLLER STATE only (which agents exist, authorised, connected). It never reports a scan result: assessment evidence comes
from reports, not from a controller listing. If the controller cannot be reached the state says so; the API then marks its agents
disconnected instead of leaving a stale healthy status.
"""
from __future__ import annotations

import logging
import os
import sys

import requests

import agent_controller
import gmp

log = logging.getLogger("novrsoc.vms.agent_sync")


def classify(e: BaseException) -> str:
    name = type(e).__name__
    status = str(getattr(e, "status", "") or "")
    if name == "GvmResponseError" and status in ("400", "401", "403"):
        return "auth_failed"
    if name in ("GvmServerError",) or isinstance(e, (OSError, EOFError)) or name == "GvmError":
        return "unreachable"
    return "error"


def run(env=os.environ, session_factory=None, http=requests) -> int:
    api, token, ctl = env.get("NOVRSOC_API_URL", "").rstrip("/"), env.get("VMS_WORKER_TOKEN", ""), env.get("GVM_AGENT_CONTROLLER_ID", "").strip()
    if not (api and token and ctl):
        log.error("NOVRSOC_API_URL, VMS_WORKER_TOKEN and GVM_AGENT_CONTROLLER_ID are required")
        return 2
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    known = http.get(f"{api}/api/v1/novragent/worker/greenbone/controllers", headers=headers, timeout=30)
    known.raise_for_status()
    if ctl not in {c["id"] for c in known.json()}:
        log.error("controller %s is not registered and enabled for this organization", ctl)
        return 3
    state, agents = "reachable", []
    try:
        with (session_factory(env) if session_factory else gmp.session_from_env(env)) as g:
            g.authenticate(env.get("GVM_USER", ""), env.get("GVM_PASSWORD", ""))
            agents = agent_controller.list_agents(g)
    except Exception as e:                                   # noqa: BLE001 - mapped to a fixed state; the message is never sent
        state = classify(e)
        log.warning("controller sync failed: %s", state)
    r = http.post(f"{api}/api/v1/novragent/worker/greenbone/snapshot", headers=headers, timeout=60,
                  json={"controller_id": ctl, "state": state, "agents": agents})
    r.raise_for_status()
    log.info("controller %s: %s, %s agents, %s", ctl, state, len(agents), r.json())
    return 0 if state == "reachable" else 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    sys.exit(run())
