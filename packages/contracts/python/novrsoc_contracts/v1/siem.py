"""SIEM contracts v1: search over alerts that NovrSOC has already ingested, rule activity, correlation and source health.
These read stored records only. Raw log search over the Wazuh indexer is not part of this API (the indexer is a separate system)."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract, ShortText


class SiemEvent(Contract):
    id: uuid.UUID
    observed_at: datetime
    rule_id: str
    rule_level: int
    rule_description: Annotated[str, Field(max_length=1000)] = ""
    severity: str
    status: str
    agent_name: str = ""
    src_ip: str | None = None
    mitre_techniques: list[str] = []
    log_source_id: uuid.UUID | None = None


class SiemEventDetail(SiemEvent):
    agent_id: str = ""
    agent_groups: list[str] = []
    received_at: datetime
    raw: dict[str, object] = {}


class SiemEventPage(Contract):
    items: list[SiemEvent]
    next_cursor: str | None = Field(default=None, description="Pass back as `cursor` for the next page; absent on the last page")
    scope: ShortText = "Stored alerts in this organization. Raw log search over the Wazuh indexer is not exposed here."


class SiemRule(Contract):
    rule_id: str
    title: str
    classification: str
    incident_group: str
    enabled: bool
    verified: bool
    threshold_count: int | None = None
    threshold_window_minutes: int | None = None
    alerts: int = Field(ge=0, description="Stored alerts for this rule in the window")
    last_seen: datetime | None = None


class SiemRuleList(Contract):
    days: int
    items: list[SiemRule]
    unmanaged: list["UnmanagedRule"] = Field(description="Rules that fired in the window and have no detection policy")
    management: ShortText = "Policies are changed through the SOAR rules routes; this view is read-only."


class UnmanagedRule(Contract):
    rule_id: str
    description: Annotated[str, Field(max_length=300)] = ""
    alerts: int = Field(ge=0)


SiemRuleList.model_rebuild()


class SiemCorrelationGroup(Contract):
    key: ShortText
    label: Annotated[str, Field(max_length=300)] = ""
    alerts: int = Field(ge=0)
    distinct: int = Field(ge=0, description="Distinct hosts, rules or addresses involved")
    first_seen: datetime
    last_seen: datetime
    max_severity: str


class SiemCorrelation(Contract):
    hours: int
    same_rule_many_hosts: list[SiemCorrelationGroup]
    one_host_many_rules: list[SiemCorrelationGroup]
    one_address_many_hosts: list[SiemCorrelationGroup]
    notes: list[ShortText] = []


SourceHealth = Literal["healthy", "stale", "silent", "never_seen", "disabled", "retired"]


class SourceHealthRow(Contract):
    id: uuid.UUID
    name: str
    kind: str
    device_type: str
    health: SourceHealth
    enabled: bool
    event_count: int = Field(ge=0)
    last_event_at: datetime | None = None


class AgentSilence(Contract):
    agent_name: str
    last_alert_at: datetime
    alerts_30d: int = Field(ge=0)


class SiemSourceHealth(Contract):
    sources: list[SourceHealthRow]
    counts: dict[str, int]
    quietest_agents: list[AgentSilence] = Field(description="Hosts with alerts in 30 days whose latest alert is oldest. Silence is not proof of failure: a quiet host may simply have nothing to report.")
    thresholds: ShortText = "healthy: event within 24 hours; stale: within 7 days; silent: older; never_seen: none recorded."


class RetentionRow(Contract):
    dataset: str
    rows: int = Field(ge=0)
    oldest: datetime | None = None
    newest: datetime | None = None
    policy: ShortText


class SiemRetention(Contract):
    datasets: list[RetentionRow]
    storage_bytes: dict[str, int] | None = Field(default=None, description="Whole-table sizes across all organizations. Platform administrators only.")
    notes: list[ShortText] = []
