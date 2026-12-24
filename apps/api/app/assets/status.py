"""Endpoint status model: five DISTINCT facts, never one blended "connected" light.

  endpoint_connectivity  does the endpoint reach its Wazuh manager (the agent's keepalive)?
  wazuh_service          what the Wazuh manager reports for the agent service itself (active, disconnected, pending, never connected)
  indexer_connectivity   can NovrSOC read the Wazuh indexer (the event store)? A platform fact, not the endpoint's
  data_freshness         how recent is the newest data NovrSOC holds from this endpoint (keepalive / inventory sighting)
  assessment_state       when did Wazuh vulnerability detection last assess this endpoint (a source that is not reporting leaves
                         findings untouched and is shown as not assessed)

Each fact carries its own state, value and plain-language detail so a screen never has to infer one from another.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from novrsoc_contracts.v1.endpoints import ConnectorState
from novrsoc_contracts.v1.inventory import StatusFact

FRESH = timedelta(minutes=15)
STALE = timedelta(hours=24)
ASSESSED = timedelta(hours=26)       # the Wazuh sync runs every 15 minutes and assesses at most daily per agent


def _age(ts: datetime | None, now: datetime) -> str:
    if ts is None:
        return "never"
    secs = max(0, int((now - ts).total_seconds()))
    if secs < 90:
        return "just now"
    if secs < 5400:
        return f"{secs // 60} min ago"
    if secs < 172800:
        return f"{secs // 3600} h ago"
    return f"{secs // 86400} d ago"


def _connector(state: ConnectorState, label: str, key: str) -> StatusFact:
    mapping = {"connected": ("ok", "Reachable"), "local_fixture": ("warning", "Development fixture"),
               "unconfigured": ("unknown", "Not configured"), "unavailable": ("critical", "Unreachable")}
    tone, value = mapping.get(state.state, ("unknown", state.state.replace("_", " ")))
    return StatusFact(key=key, label=label, state=tone, value=value, detail=(state.detail or "")[:300], observed_at=state.checked_at)


def build(*, manager: ConnectorState, indexer: ConnectorState, agent_status: str | None, agent_version: str | None,
          last_keepalive_at: datetime | None, last_seen_at: datetime | None, last_assessed_at: datetime | None,
          manager_answered: bool, now: datetime | None = None) -> list[StatusFact]:
    now = now or datetime.now(timezone.utc)
    facts: list[StatusFact] = []

    # 1. The endpoint's own connection to the manager.
    if not manager_answered:
        facts.append(StatusFact(key="endpoint_connectivity", label="Endpoint connectivity", state="unknown", value="Not known",
                                detail="The Wazuh manager did not answer, so the endpoint's connection cannot be stated.", observed_at=None))
    elif agent_status == "active" and last_keepalive_at is not None and now - last_keepalive_at <= timedelta(minutes=10):
        facts.append(StatusFact(key="endpoint_connectivity", label="Endpoint connectivity", state="ok", value="Connected",
                                detail=f"Last keepalive {_age(last_keepalive_at, now)}.", observed_at=last_keepalive_at))
    elif agent_status == "never_connected":
        facts.append(StatusFact(key="endpoint_connectivity", label="Endpoint connectivity", state="warning", value="Never connected",
                                detail="The agent is enrolled but has not reached the manager yet.", observed_at=None))
    else:
        facts.append(StatusFact(key="endpoint_connectivity", label="Endpoint connectivity", state="critical", value="Not reporting",
                                detail=f"Last keepalive {_age(last_keepalive_at, now)}.", observed_at=last_keepalive_at))

    # 2. The Wazuh agent service as the manager sees it.
    svc = {"active": ("ok", "Active"), "pending": ("warning", "Pending"), "disconnected": ("critical", "Disconnected"),
           "never_connected": ("warning", "Never connected")}.get(agent_status or "", ("unknown", (agent_status or "Not known").replace("_", " ")))
    facts.append(StatusFact(key="wazuh_service", label="Wazuh agent service", state=svc[0] if manager_answered else "unknown",
                            value=svc[1] if manager_answered else "Not known",
                            detail=f"Agent version {agent_version}." if agent_version else "Version not reported.", observed_at=None))

    # 3. NovrSOC's own view of the event store (platform-wide).
    facts.append(_connector(indexer, "Indexer connectivity", "indexer_connectivity"))
    # The manager API is the platform's path to agent state; shown only when it is the reason other facts are unknown.
    if manager.state != "connected":
        facts.append(_connector(manager, "Wazuh manager API", "manager_connectivity"))

    # 4. Data freshness: the newest data held for this endpoint.
    newest = max([t for t in (last_keepalive_at, last_seen_at) if t is not None], default=None)
    if newest is None:
        facts.append(StatusFact(key="data_freshness", label="Data freshness", state="unknown", value="No data",
                                detail="NovrSOC holds no keepalive or inventory sighting for this endpoint.", observed_at=None))
    else:
        age = now - newest
        tone, value = ("ok", "Fresh") if age <= FRESH else (("warning", "Stale") if age <= STALE else ("critical", "Outdated"))
        facts.append(StatusFact(key="data_freshness", label="Data freshness", state=tone, value=value,
                                detail=f"Newest data {_age(newest, now)}.", observed_at=newest))

    # 5. Vulnerability assessment by Wazuh.
    if last_assessed_at is None:
        facts.append(StatusFact(key="assessment_state", label="Vulnerability assessment", state="unknown", value="Not assessed",
                                detail="Wazuh has not reported an assessment for this endpoint; existing findings are left as they are.",
                                observed_at=None))
    elif now - last_assessed_at <= ASSESSED:
        facts.append(StatusFact(key="assessment_state", label="Vulnerability assessment", state="ok", value="Assessed",
                                detail=f"Last assessed {_age(last_assessed_at, now)}.", observed_at=last_assessed_at))
    else:
        facts.append(StatusFact(key="assessment_state", label="Vulnerability assessment", state="warning", value="Assessment is old",
                                detail=f"Last assessed {_age(last_assessed_at, now)}; open findings may be out of date.", observed_at=last_assessed_at))
    return facts
