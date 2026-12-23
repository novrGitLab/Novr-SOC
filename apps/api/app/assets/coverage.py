"""Independent coverage states for one asset (pure logic, no database access).

Three dimensions are computed separately and never inferred from each other:

  wazuh      the Wazuh endpoint agent (telemetry, FIM, SCA, inventory, Wazuh vulnerability detection)
  greenbone_agent   the Greenbone endpoint agent (SBOM assessment through the Agent Controller and Skiron)
  network    Greenbone/Nmap network assessment of the asset's addresses, per target

A dimension is `current` only on positive evidence that is recent enough. An identifier, an enrollment, an installer that
returned success, or a scan that covered other targets is never evidence. Overall coverage is `full` only when every
dimension the asset's policy requires is current.

Vendor maturity is recorded, not used as a gate: the Greenbone manual (GOS 25.0.10, updated 2026-12-16) labels agent-based
scanning a technology preview. `vendor_maturity` travels with the state so reports can say so.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Literal

State = Literal["not_installed", "install_pending", "enrollment_pending", "awaiting_authorization", "assessment_pending", "current",
                "stale", "disconnected", "failed", "unsupported", "revoked", "no_controller"]
NetState = Literal["not_in_scope", "awaiting_authorization", "awaiting_route", "scheduled", "running", "current", "overdue", "unreachable",
                   "failed"]
Overall = Literal["full", "partial", "attention", "none"]

WAZUH_KEEPALIVE_STALE = timedelta(minutes=15)           # Wazuh agents_disconnection_time default
GREENBONE_ASSESSMENT_MAX_AGE = timedelta(days=2)        # an agent report older than this is stale (the controller keeps only the latest)
NETWORK_ASSESSMENT_MAX_AGE = timedelta(days=35)
VENDOR_MATURITY = {"greenbone_agent": "technology_preview (vendor manual, GOS 25.0.10)", "wazuh": "generally_available"}


@dataclass(frozen=True)
class Dimension:
    state: str
    reason: str
    last_evidence_at: datetime | None = None
    vendor_maturity: str | None = None

    @property
    def current(self) -> bool:
        return self.state == "current"


def _aware(t: datetime | None) -> datetime | None:
    return None if t is None else (t if t.tzinfo else t.replace(tzinfo=timezone.utc))


def wazuh_state(*, enrolled: bool, supported: bool = True, revoked: bool = False, manager_error: str = "", api_status: str | None = None,
                last_keepalive: datetime | None = None, now: datetime | None = None, install_requested: bool = False) -> Dimension:
    """api_status: the Wazuh manager's own agent status (active | disconnected | never_connected | pending)."""
    now = now or datetime.now(timezone.utc)
    if revoked:
        return Dimension("revoked", "the Wazuh enrollment was revoked")
    if not supported:
        return Dimension("unsupported", "this platform has no supported Wazuh agent")
    if not enrolled:
        return Dimension("enrollment_pending" if install_requested else "not_installed", "no Wazuh agent is enrolled for this asset")
    seen = _aware(last_keepalive)
    if manager_error == "manager_record_missing":
        return Dimension("failed", "the Wazuh manager has no record of this agent (it was removed or moved out of the organization's group)", seen)
    if manager_error == "unknown_manager_status":
        return Dimension("failed", "the Wazuh manager reported a status NovrSOC does not recognise", seen)
    if api_status == "never_connected":
        return Dimension("enrollment_pending", "the agent enrolled but has never connected", seen)
    if api_status == "pending":
        return Dimension("enrollment_pending", "the agent's connection is pending authentication", seen)
    if api_status == "disconnected":
        return Dimension("disconnected", "the Wazuh manager reports the agent disconnected", seen)
    if api_status != "active":
        return Dimension("failed", f"unrecognised Wazuh agent status {api_status!r}", seen)
    if seen is None or now - seen > WAZUH_KEEPALIVE_STALE:
        return Dimension("stale", "the agent reports active but its last keep-alive is too old", seen)
    return Dimension("current", "active with a recent keep-alive", seen)


def greenbone_agent_state(*, controller_configured: bool, supported_platform: bool = True, revoked: bool = False,
                          installed: bool = False, registered: bool = False, authorized: bool = False, heartbeat_active: bool | None = None,
                          last_heartbeat: datetime | None = None, last_report_at: datetime | None = None, last_report_failed: bool = False,
                          now: datetime | None = None) -> Dimension:
    """Greenbone endpoint-agent coverage. `current` needs an authorised, heartbeating agent AND a recent successful report.
    Enrollment alone is never an assessment (the manual: the agent only appears; an administrator authorises it; the controller
    keeps only the most recent report)."""
    now = now or datetime.now(timezone.utc)
    mat = VENDOR_MATURITY["greenbone_agent"]
    if revoked:
        return Dimension("revoked", "the Greenbone agent was revoked or deleted on the controller", vendor_maturity=mat)
    if not supported_platform:
        return Dimension("unsupported", "no supported Greenbone agent for this operating system or architecture", vendor_maturity=mat)
    if not controller_configured:
        return Dimension("no_controller", "no Greenbone Agent Controller is configured for this organization", vendor_maturity=mat)
    if not installed:
        return Dimension("not_installed", "the Greenbone agent is not installed", vendor_maturity=mat)
    if not registered:
        return Dimension("enrollment_pending", "installed, but the controller has not registered the agent", vendor_maturity=mat)
    if not authorized:
        return Dimension("awaiting_authorization", "registered, waiting for an administrator to authorise it on the controller",
                         _aware(last_heartbeat), mat)
    hb = _aware(last_heartbeat)
    if heartbeat_active is False:
        return Dimension("disconnected", "the controller reports the agent inactive (missed heartbeats)", hb, mat)
    rep = _aware(last_report_at)
    if rep is None:
        return Dimension("failed" if last_report_failed else "assessment_pending",
                         "the last assessment failed" if last_report_failed else "authorised and connected, no report received yet", hb, mat)
    if last_report_failed:
        return Dimension("failed", "the latest assessment failed", rep, mat)
    if now - rep > GREENBONE_ASSESSMENT_MAX_AGE:
        return Dimension("stale", "the latest report is older than the freshness limit", rep, mat)
    return Dimension("current", "authorised, connected, with a recent report", rep, mat)


@dataclass(frozen=True)
class TargetOutcome:
    """One target of one network scan. A scan job covers only the targets that answered."""
    target: str
    responded: bool
    completed_at: datetime | None = None
    results: int = 0


def network_state(*, in_scope: bool, authorized: bool = True, route_available: bool = True, outcomes: list[TargetOutcome] | None = None,
                  scheduled: bool = False, running: bool = False, failed: bool = False, now: datetime | None = None) -> Dimension:
    """Network assessment coverage of ONE asset from the per-target outcomes that name its addresses. Zero results from a host
    that never answered is not coverage; a successful scan of other targets is not coverage of this one."""
    now = now or datetime.now(timezone.utc)
    if not in_scope:
        return Dimension("not_in_scope", "no approved scan scope includes this asset")
    if not authorized:
        return Dimension("awaiting_authorization", "the scan scope is awaiting authorisation")
    if not route_available:
        return Dimension("awaiting_route", "no scanner has a route to this asset")
    if running:
        return Dimension("running", "a scan is running")
    answered = [o for o in (outcomes or []) if o.responded and o.completed_at is not None]
    if answered:
        last = max(_aware(o.completed_at) for o in answered)
        return Dimension("current" if now - last <= NETWORK_ASSESSMENT_MAX_AGE else "overdue",
                         "a target of this asset answered" if now - last <= NETWORK_ASSESSMENT_MAX_AGE else "the last successful assessment is too old", last)
    if outcomes:
        return Dimension("unreachable", "the asset's targets did not answer")
    if failed:
        return Dimension("failed", "the last scan failed")
    return Dimension("scheduled" if scheduled else "overdue", "no successful assessment yet")


@dataclass(frozen=True)
class AssetCoverage:
    wazuh: Dimension
    greenbone_agent: Dimension
    network: Dimension
    overall: Overall
    missing: tuple[str, ...] = field(default=())


def combine(wazuh: Dimension, greenbone_agent: Dimension, network: Dimension, *, require_wazuh: bool = True,
            require_greenbone_agent: bool = True, require_network: bool = False) -> AssetCoverage:
    """Overall coverage from the dimensions the asset's policy requires. Wazuh healthy + Greenbone disconnected is `partial`;
    a current network scan never stands in for an endpoint agent."""
    required = {"wazuh": (wazuh, require_wazuh), "greenbone_agent": (greenbone_agent, require_greenbone_agent), "network": (network, require_network)}
    need = [k for k, (_, r) in required.items() if r]
    ok = [k for k in need if required[k][0].current]
    missing = tuple(k for k in need if k not in ok)
    any_current = any(d.current for d, _ in required.values())
    if not need:
        overall: Overall = "full" if any_current else "none"
    elif len(ok) == len(need):
        overall = "full"
    elif not ok and not any_current:
        overall = "none"
    elif any(required[k][0].state in ("failed", "disconnected", "stale", "revoked") for k in missing):
        overall = "attention"
    else:
        overall = "partial"
    return AssetCoverage(wazuh, greenbone_agent, network, overall, missing)
