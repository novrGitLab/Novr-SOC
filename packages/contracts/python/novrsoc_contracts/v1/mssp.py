"""MSSP operations contracts v1 (additive, migration 0025).

  * Verified alert rule catalogue (platform) and tenant suppressions: which NovrSOC-operated Wazuh rules open or update
    a case (class A immediate, B threshold, C alert only). Nothing is pre-loaded.
  * Credential vault: secrets are WRITE-ONLY. No API response ever carries a secret; only an approved scanning worker of
    the same organization receives one, for the job that references it.
  * Integrations: one status view over the three source types (agent, syslog, API).
  * Threat Insights overview: deterministic aggregation of every attributed alert (no model involved).
  * Client overview: the organization portal's reporting summary.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract, MachineOutbound

RuleId = Annotated[str, Field(pattern=r"^[0-9]{1,10}$")]
GroupName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{1,59}$")]
CaseSeverity = Literal["low", "medium", "high", "critical"]
RuleEntity = Literal["endpoint", "endpoint_source_ip", "endpoint_user", "source_ip", "user"]


# ---------------------------------------------------------------- verified rule catalogue
class RulePolicyUpsert(Contract):
    """One NovrSOC-operated Wazuh rule. `verified` needs a verification reference: where the real rule definition was
    read (for example "Server 1 /var/ossec/etc/rules/local_rules.xml sha256:..."). Only verified, enabled rules act."""
    title: Annotated[str, Field(min_length=3, max_length=300)]
    classification: Literal["A", "B", "C"]
    incident_group: GroupName
    entity: RuleEntity = "endpoint"
    threshold_count: Annotated[int, Field(ge=2, le=10000)] | None = None
    threshold_window_minutes: Annotated[int, Field(ge=1, le=10080)] | None = None
    correlation_window_minutes: Annotated[int, Field(ge=5, le=20160)] = 1440
    reopen_window_minutes: Annotated[int, Field(ge=0, le=43200)] = 4320
    case_severity: CaseSeverity | None = Field(default=None, description="Overrides the severity derived from the rule level")
    enabled: bool = False
    verified: bool = False
    verification_reference: Annotated[str, Field(max_length=500)] = ""
    notes: Annotated[str, Field(max_length=2000)] = ""


class RulePolicyView(RulePolicyUpsert):
    rule_id: RuleId
    updated_label: str = ""
    updated_at: datetime
    alerts_30d: int = Field(default=0, description="Alerts of this rule in the active organization over 30 days")


class RuleCatalogue(Contract):
    items: list[RulePolicyView]
    expected_count: int = Field(description="The number of operated rules the owner expects (16)")
    verified_active: int
    state: Literal["empty", "incomplete", "matches", "discrepancy"]
    message: str


class SuppressionCreate(Contract):
    rule_id: Annotated[str, Field(max_length=20)] = ""
    agent_id: Annotated[str, Field(max_length=20)] = ""
    src_cidr: Annotated[str, Field(max_length=64)] = ""
    user_name: Annotated[str, Field(max_length=128)] = ""
    reason: Annotated[str, Field(min_length=10, max_length=1000)]
    expires_in_hours: Annotated[int, Field(ge=1, le=2160)] = 72


class SuppressionView(Contract):
    id: uuid.UUID
    rule_id: str
    agent_id: str
    src_cidr: str | None = None
    user_name: str
    reason: str
    created_label: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    hits: int
    active: bool


class SuppressionList(Contract):
    items: list[SuppressionView]


# ---------------------------------------------------------------- credential vault
CredentialKind = Literal["ssh_password", "ssh_key", "smb", "esxi", "snmp", "snmp_v3", "api_key", "oauth_client"]


class CredentialCreate(Contract):
    purpose: Literal["vms_scan", "connector"] = "vms_scan"
    kind: CredentialKind
    name: Annotated[str, Field(min_length=3, max_length=120)]
    username: Annotated[str, Field(max_length=128)] = ""
    secret: Annotated[str, Field(min_length=1, max_length=16384, description="Write-only: never returned by any API")]


class CredentialRotate(Contract):
    secret: Annotated[str, Field(min_length=1, max_length=16384)]
    username: Annotated[str, Field(max_length=128)] | None = None


class CredentialView(Contract):
    """Metadata only. The fingerprint is the first 16 hex characters of HMAC-SHA256(key, secret): it changes on rotation
    and proves nothing about the secret itself."""
    id: uuid.UUID
    purpose: str
    kind: CredentialKind
    name: str
    username: str
    fingerprint: str
    version: int
    created_label: str
    created_at: datetime
    rotated_at: datetime | None = None
    last_used_at: datetime | None = None
    use_count: int
    revoked_at: datetime | None = None


class CredentialList(Contract):
    items: list[CredentialView]
    vault: Literal["ready", "unconfigured"]
    detail: str = ""


class WorkerCredential(MachineOutbound):
    """Sent only to the VMS worker that holds the claimed job referencing this credential (same organization)."""
    credential_id: uuid.UUID
    kind: CredentialKind
    username: str
    secret: str


# ---------------------------------------------------------------- integrations
IntegrationType = Literal["agent", "syslog", "api"]
IntegrationStatus = Literal["connected", "pending", "error", "disconnected", "not_supported", "unconfigured", "stale"]


class IntegrationItem(Contract):
    id: str
    type: IntegrationType
    provider: str
    name: str
    organization: str
    status: IntegrationStatus
    auth_state: str = ""
    configuration: str = ""
    last_success_at: datetime | None = None
    data_received: int = 0
    error: str = ""
    can_test: bool = False
    can_disconnect: bool = False


class IntegrationProvider(Contract):
    provider: str
    type: IntegrationType
    label: str
    implemented: bool
    detail: str
    setup: list[str] = []


class IntegrationList(Contract):
    items: list[IntegrationItem]
    providers: list[IntegrationProvider]


class ConnectorCreate(Contract):
    provider: Literal["microsoft_graph", "google_workspace", "cisco_umbrella", "cisco_duo", "cisco_meraki", "cisco_secure_endpoint"]
    display_name: Annotated[str, Field(min_length=3, max_length=120)]
    external_tenant_id: Annotated[str, Field(min_length=3, max_length=200,
                                             pattern=r"^[A-Za-z0-9.@_-]+$",
                                             description="Microsoft Entra tenant id or verified domain; for Google Workspace the "
                                                         "admin address the service account acts as")]


class ConnectorTestResult(Contract):
    ok: bool
    status: IntegrationStatus
    detail: str
    tested_at: datetime


# ---------------------------------------------------------------- Threat Insights overview (deterministic)
class CountPoint(Contract):
    key: str
    label: str = ""
    count: int
    previous: int | None = None


class DayPoint(Contract):
    day: str
    total: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class RecurringBehavior(Contract):
    rule_id: str
    description: str
    agent_name: str
    days_seen: int
    count: int


class CorrelatedSource(Contract):
    src_ip: str
    endpoints: int
    rules: int
    count: int
    matched_indicator: bool


class ThreatOverview(Contract):
    period_days: int
    generated_at: datetime
    total: int
    previous_total: int
    trend: Literal["rising", "falling", "stable", "no_data"]
    by_day: list[DayPoint]
    by_severity: list[CountPoint]
    top_rules: list[CountPoint]
    top_endpoints: list[CountPoint]
    top_mitre: list[CountPoint]
    recurring: list[RecurringBehavior]
    correlated_sources: list[CorrelatedSource]
    ti_matches: int
    ti_matches_confirmed: int
    suspicious_indicators: list[CountPoint]
    cases_opened: int
    alerts_in_cases: int
    quarantined: int
    limitations: list[str]


# ---------------------------------------------------------------- organization portal (reporting)
class ClientIncident(Contract):
    id: uuid.UUID
    number: int
    title: str
    severity: str
    status: str
    opened_at: datetime
    updated_at: datetime
    sla_resolution_due_at: datetime | None = None
    alerts: int


class ClientOverview(Contract):
    organization: str
    generated_at: datetime
    alerts_30d: int
    alerts_previous_30d: int
    open_incidents: int
    resolved_incidents_30d: int
    incidents: list[ClientIncident]
    endpoints: int
    endpoints_active: int
    vulnerabilities_open: dict[str, int]
    reports_available: int
    integrations: list[IntegrationItem]
    notifications_unread: int


# ---------------------------------------------------------------- Email Security (live) and Brand audit
class EmailDomainCheck(Contract):
    """SPF, DKIM (known selectors), DMARC and MX of one domain over DNS-over-HTTPS, with the evidence of each finding."""
    domain: str
    checked_at: datetime
    score: int = Field(ge=0, le=100)
    status: Literal["healthy", "warning", "critical"]
    spf: dict
    dmarc: dict
    dkim: list[dict]
    dkim_note: str = ""
    mx: list[str]


class EmailEventView(Contract):
    id: uuid.UUID
    provider: str
    received_at: datetime
    sender: str
    sender_domain: str
    recipient: str
    subject: str
    source_ip: str | None = None
    urls: list[dict]
    categories: list[str]
    action: str
    action_by: str
    risk: Literal["informational", "low", "medium", "high", "critical"]
    risk_signals: list[dict]
    status: Literal["new", "investigating", "confirmed", "dismissed"]
    case_id: uuid.UUID | None = None
    alert_id: uuid.UUID | None = Field(default=None, description="The canonical alert of a promoted high/critical event")


class EmailEventList(Contract):
    items: list[EmailEventView]
    connectors: int
    state: Literal["collecting", "no_connector", "no_events"]


class EmailEventTriage(Contract):
    status: Literal["investigating", "confirmed", "dismissed"]
    note: Annotated[str, Field(min_length=3, max_length=2000)]


class BrandAuditSubject(Contract):
    subject_id: uuid.UUID
    value: str
    findings_total: int
    open_findings: int
    by_severity: dict[str, int]
    by_source: dict[str, int]
    last_run_at: datetime | None = None
    last_outcome: str | None = None
    leads: int = 0
    confirmed_impersonation: int = 0
    status: str = "active"
    owner_label: str = ""


class BrandAuditReport(Contract):
    generated_at: datetime
    resolver: str
    subjects: list[BrandAuditSubject]
    limitations: list[str]
