"""Vulnerability Lifecycle Management (VLM) contracts v1: Discover, Assess, Validate, Prioritize, Remediate, Verify, Close.

The VLM is a layer over the VMS (contracts/v1/vms.py), not a second scanner stack:
  * Scans, findings, remediation tasks and the credential vault stay the VMS tables; these contracts add the guided profiles,
    the discovery registration, per-source evidence, the explained risk, the remediation approvals and the engine matrix.
  * Greenbone is the vulnerability authority. Nmap and the external discovery engines (Subfinder, dnsx, httpx) only DISCOVER;
    Wazuh is endpoint intelligence. Discovery never creates authorization: a host becomes an asset only inside an approved scope.
  * Nothing a human endpoint returns here carries a secret, a ciphertext or a nonce.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract, IdempotencyKey, MachineInbound, ShortText

ProfileKey = Literal["quick_discovery", "network_assessment", "authenticated_assessment", "deep_assessment",
                     "endpoint_intelligence", "full_assessment"]
Engine = Literal["nmap", "subfinder", "dnsx", "httpx", "greenbone", "wazuh", "nuclei"]
Exploitability = Literal["exploited_in_the_wild", "public_exploit", "no_known_exploit", "unknown"]
StageState = Literal["planned", "waiting", "queued", "running", "completed", "failed", "cancelled", "skipped"]


# ---------------------------------------------------------------- profiles and the guided scan flow
class ProfileStage(Contract):
    key: Annotated[str, Field(max_length=40)]
    engine: Engine
    activity: Literal["discovery", "ports", "vuln_openvas", "vuln_nuclei", "wazuh_snapshot"]
    purpose: ShortText


class ScanProfile(Contract):
    key: ProfileKey
    label: ShortText
    summary: Annotated[str, Field(max_length=400)]
    stages: list[ProfileStage]
    needs_credential: bool = False
    sends_network_traffic: bool = True
    available: bool
    unavailable_reason: ShortText = ""


class ScanProfileList(Contract):
    items: list[ScanProfile]


class PlannedStage(Contract):
    key: Annotated[str, Field(max_length=40)]
    engine: Engine
    activity: str
    state: StageState
    reason: ShortText = ""
    job_id: uuid.UUID | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    detail: ShortText = ""


class ScanPlanRequest(Contract):
    profile: ProfileKey
    scope_id: uuid.UUID
    targets: Annotated[list[Annotated[str, Field(min_length=1, max_length=253)]], Field(min_length=1, max_length=256)]
    credential_ids: Annotated[list[uuid.UUID], Field(max_length=4)] = []


class ScanPlan(Contract):
    """What a request would do, resolved and checked, before anything is queued. `blockers` stop the request; `warnings` do not."""
    profile: ProfileKey
    stages: list[PlannedStage]
    targets: list[str]
    blockers: list[ShortText]
    warnings: list[ShortText]
    estimated_targets: int
    runnable: bool


class ScanRunCreate(Contract):
    idempotency_key: IdempotencyKey
    profile: ProfileKey
    scope_id: uuid.UUID
    targets: Annotated[list[Annotated[str, Field(min_length=1, max_length=253)]], Field(min_length=1, max_length=256)]
    credential_ids: Annotated[list[uuid.UUID], Field(max_length=4)] = []


class ScanRunView(Contract):
    run_id: uuid.UUID
    profile: ProfileKey
    state: Literal["queued", "running", "completed", "failed", "cancelled", "partial"]
    scope_id: uuid.UUID
    targets: list[str]
    stages: list[PlannedStage]
    created_at: datetime
    finished_at: datetime | None = None
    requested_label: str = ""
    findings_found: int = 0
    hosts_discovered: int = 0
    authenticated: bool = False


class ScanRunList(Contract):
    items: list[ScanRunView]


# ---------------------------------------------------------------- discovery registration
class DiscoveredHostView(Contract):
    id: uuid.UUID
    host: ShortText
    addresses: list[ShortText]
    source: Literal["nmap", "subfinder", "dnsx", "httpx", "greenbone", "wazuh"]
    decision: Literal["registered", "pending_authorization", "protected_network", "shared_address"]
    reason: ShortText
    asset_id: uuid.UUID | None = None
    scope_id: uuid.UUID | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    attributes: dict[str, str | int | bool | list[str]] = {}


class DiscoveredHostList(Contract):
    items: list[DiscoveredHostView]
    total: int
    by_decision: dict[str, int]


class DiscoveredService(MachineInbound):
    port: Annotated[int, Field(ge=1, le=65535)]
    protocol: Literal["tcp", "udp"] = "tcp"
    name: Annotated[str, Field(max_length=80)] = ""
    product: Annotated[str, Field(max_length=120)] = ""
    version: Annotated[str, Field(max_length=80)] = ""


class DiscoveredHostObservation(MachineInbound):
    host: Annotated[str, Field(min_length=1, max_length=253)]
    addresses: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=16)] = []
    source: Literal["nmap", "subfinder", "dnsx", "httpx"]
    services: Annotated[list[DiscoveredService], Field(max_length=64)] = []
    attributes: dict[str, str | int | bool | list[str]] = {}


class DiscoveredBatch(MachineInbound):
    batch_id: IdempotencyKey
    hosts: Annotated[list[DiscoveredHostObservation], Field(max_length=500)]


class DiscoveredAck(Contract):
    received: int
    registered: int
    pending_authorization: int
    protected_network: int
    shared_address: int
    refused_out_of_scope: int
    replayed: bool = False


# ---------------------------------------------------------------- engines
class EngineLayer(Contract):
    """One verification layer. `unknown` means nothing has reported it: the platform never fills a layer in by assumption."""
    state: Literal["ok", "degraded", "fail", "unknown", "not_applicable"]
    detail: ShortText = ""
    at: datetime | None = None


class EngineRow(Contract):
    engine: Engine
    role: ShortText
    enabled: bool
    version: ShortText = ""
    installed: EngineLayer
    reachable: EngineLayer
    authenticated: EngineLayer
    functional: EngineLayer
    end_to_end: EngineLayer


class EngineReport(MachineInbound):
    """What a worker itself verified about an engine: one layer, with its plain detail (never a secret or a raw response)."""
    engine: Literal["nmap", "subfinder", "dnsx", "httpx", "greenbone", "nuclei"]
    layer: Literal["installed", "reachable", "authenticated", "functional"]
    state: Literal["ok", "degraded", "fail"]
    detail: ShortText = ""
    version: Annotated[str, Field(max_length=80)] = ""


class EngineReportBatch(MachineInbound):
    reports: Annotated[list[EngineReport], Field(min_length=1, max_length=40)]


class EngineMatrix(Contract):
    items: list[EngineRow]
    generated_at: datetime
    note: ShortText = ""


# ---------------------------------------------------------------- findings: two layers, evidence, explained risk
class RiskFactor(Contract):
    key: Annotated[str, Field(max_length=40)]
    label: ShortText
    value: ShortText
    points: Annotated[int, Field(ge=-100, le=100)]
    source: ShortText
    note: Annotated[str, Field(max_length=300)] = ""


class RiskExplanation(Contract):
    score: Annotated[int, Field(ge=0, le=100)]
    priority: Literal["P1", "P2", "P3", "P4"]
    formula_version: str
    base: Annotated[int, Field(ge=0, le=100)]
    factors: list[RiskFactor]
    cvss: float | None = None
    epss: float | None = None
    kev: bool = False
    exploitability: Exploitability = "unknown"
    asset_criticality: str = "medium"
    exposure: str = "unknown"
    missing: list[ShortText] = []
    stored_score: Annotated[int, Field(ge=0, le=100)] = 0
    stored_priority: Literal["P1", "P2", "P3", "P4"] = "P4"
    applied: bool = Field(default=False, description="True when the stored score and priority already come from this formula")


class EvidenceView(Contract):
    id: uuid.UUID
    source: ShortText
    engine: ShortText
    authenticated: bool
    summary: Annotated[str, Field(max_length=2000)]
    detail: Annotated[str, Field(max_length=4000)]
    solution: Annotated[str, Field(max_length=2000)] = ""
    qod: int | None = None
    observed_at: datetime


class HumanLayer(Contract):
    """What a client reader needs: what it is, why it matters here, what to do. Built only from stored evidence."""
    headline: ShortText
    why_it_matters: Annotated[str, Field(max_length=1200)]
    what_to_do: Annotated[str, Field(max_length=1200)]
    affected: ShortText
    urgency: ShortText


class TechnicalLayer(Contract):
    check_ids: list[ShortText]
    cves: list[str]
    port: int | None = None
    protocol: str | None = None
    sources: list[ShortText]
    authenticated_confirmation: bool
    detection_state: str
    first_seen_at: datetime
    last_seen_at: datetime
    occurrences: int


class TimelineEvent(Contract):
    kind: str
    at: datetime
    actor: ShortText = ""
    detail: Annotated[str, Field(max_length=1000)] = ""


class RiskAcceptanceView(Contract):
    id: uuid.UUID
    finding_id: uuid.UUID
    state: Literal["pending", "approved", "rejected", "expired", "revoked"]
    justification: Annotated[str, Field(max_length=2000)]
    compensating_controls: Annotated[str, Field(max_length=2000)] = ""
    requested_label: str = ""
    requested_at: datetime
    expires_at: datetime
    decided_label: str = ""
    decided_at: datetime | None = None
    decision_note: Annotated[str, Field(max_length=1000)] = ""


class VlmFindingDetail(Contract):
    id: uuid.UUID
    title: ShortText
    host: ShortText
    asset_id: uuid.UUID | None = None
    asset_name: ShortText = ""
    severity: str
    status: str
    priority: Literal["P1", "P2", "P3", "P4"]
    human: HumanLayer
    technical: TechnicalLayer
    risk: RiskExplanation
    evidence: list[EvidenceView]
    timeline: list[TimelineEvent]
    acceptance: RiskAcceptanceView | None = None
    task_id: uuid.UUID | None = None
    owner_label: str = ""
    approval_state: str = "not_required"
    due_at: datetime | None = None


class RiskTopRow(Contract):
    finding_id: uuid.UUID
    title: ShortText
    host: ShortText
    asset_id: uuid.UUID | None = None
    score: int
    stored_priority: Literal["P1", "P2", "P3", "P4"]
    explained_priority: Literal["P1", "P2", "P3", "P4"]
    exploitability: Exploitability
    kev: bool
    epss: float | None = None
    factors: list[ShortText]


class RiskRefreshResult(Contract):
    explained: int
    remaining: int


class RiskIntelOverview(Contract):
    """The prioritization picture: stored risk, the explained (formula 2.0) risk of the findings that matter most, and how much of the
    intelligence the explanation needs is actually present."""
    generated_at: datetime
    formula_version: str
    applied: bool
    open_total: int
    by_stored_priority: dict[str, int]
    kev_open: int
    epss_high_open: int
    internet_facing_open: int
    cve_findings_open: int
    cve_findings_with_intel: int
    unexplained: int
    top: list[RiskTopRow]
    caveats: list[ShortText] = []


# ---------------------------------------------------------------- remediation, risk acceptance
class RiskAcceptanceRequest(Contract):
    justification: Annotated[str, Field(min_length=10, max_length=2000)]
    compensating_controls: Annotated[str, Field(max_length=2000)] = ""
    valid_days: Annotated[int, Field(ge=1, le=365)] = 90


class RiskAcceptanceDecision(Contract):
    approve: bool
    note: Annotated[str, Field(min_length=3, max_length=1000)]


class RemediationAssign(Contract):
    assignee_id: uuid.UUID | None = None
    owner_label: Annotated[str, Field(max_length=200)] = ""
    note: Annotated[str, Field(max_length=1000)] = ""


class RemediationApprovalRequest(Contract):
    note: Annotated[str, Field(min_length=3, max_length=1000)]


class RemediationApprovalDecision(Contract):
    approve: bool
    note: Annotated[str, Field(min_length=3, max_length=1000)]


class FixReport(Contract):
    note: Annotated[str, Field(min_length=3, max_length=1000)]


class RemediationBoardRow(Contract):
    task_id: uuid.UUID
    finding_id: uuid.UUID
    title: ShortText
    host: ShortText
    priority: Literal["P1", "P2", "P3", "P4"]
    stage: Literal["open", "assigned", "awaiting_approval", "in_progress", "fix_reported", "awaiting_verification", "verified", "closed", "risk_accepted"]
    owner_label: str = ""
    due_at: datetime
    overdue: bool
    approval_state: str


class RemediationBoard(Contract):
    items: list[RemediationBoardRow]
    by_stage: dict[str, int]
    overdue: int


# ---------------------------------------------------------------- credential vault (metadata and tests only, never secrets)
class CredentialBindingCreate(Contract):
    scope_id: uuid.UUID


class CredentialBindingView(Contract):
    id: uuid.UUID
    credential_id: uuid.UUID
    scope_id: uuid.UUID
    scope_label: ShortText
    last_test_state: Literal["untested", "succeeded", "failed"]
    last_test_detail: ShortText = ""
    last_tested_at: datetime | None = None


class CredentialBindingList(Contract):
    items: list[CredentialBindingView]


# ---------------------------------------------------------------- overview, asset detail, reports
class LifecycleStage(Contract):
    key: Literal["discover", "assess", "validate", "prioritize", "remediate", "verify", "close"]
    label: ShortText
    count: int
    detail: ShortText = ""


class VlmOverview(Contract):
    generated_at: datetime
    scanning: Literal["enabled", "disabled"]
    stages: list[LifecycleStage]
    open_by_priority: dict[str, int]
    exploited: int
    kev_open: int
    overdue: int
    pending_acceptances: int
    pending_approvals: int
    discovered_pending_authorization: int
    engines_ready: int
    engines_total: int
    last_scan_at: datetime | None = None
    caveats: list[ShortText] = []


class AssetServiceRow(Contract):
    port: int
    protocol: str
    name: str = ""
    product: str = ""
    version: str = ""
    source: str = ""
    last_seen_at: datetime | None = None


class AssetVlmDetail(Contract):
    id: uuid.UUID
    display_name: ShortText
    kind: str
    criticality: str
    exposure: str
    addresses: list[ShortText]
    sources: list[ShortText]
    services: list[AssetServiceRow]
    open_findings: int
    by_priority: dict[str, int]
    last_scanned_at: datetime | None = None
    credentialed: bool = False
    enrollment: ShortText = ""
    findings: list[ShortText]


class VlmReportSection(Contract):
    key: ShortText
    title: ShortText
    rows: list[dict[str, str | int | float | None]]


class VlmReport(Contract):
    generated_at: datetime
    window_days: int
    sections: list[VlmReportSection]
    caveats: list[ShortText] = []


class VlmAuditRow(Contract):
    at: datetime
    action: ShortText
    actor: ShortText
    resource_type: ShortText
    resource_id: ShortText
    outcome: ShortText


class VlmAuditList(Contract):
    items: list[VlmAuditRow]
    total: int


# ---------------------------------------------------------------- controlled risk formula 2.0 migration
class RiskRunStart(Contract):
    mode: Literal["dry_run", "apply"]
    batch_size: Annotated[int, Field(ge=50, le=2000)] = 500
    note: Annotated[str, Field(max_length=500)] = ""
    confirm: bool = Field(default=False, description="Required for apply: states that the dry-run comparison was reviewed")


class RiskRunView(Contract):
    id: uuid.UUID
    mode: Literal["dry_run", "apply"]
    formula: str
    state: Literal["running", "completed", "failed", "cancelled", "restored"]
    scanned: int
    changed: int
    batch_size: int
    based_on: uuid.UUID | None = None
    created_label: str = ""
    created_at: datetime
    finished_at: datetime | None = None
    note: str = ""


class RiskTransition(Contract):
    from_priority: str = Field(alias="from")
    to_priority: str = Field(alias="to")
    count: int
    avg_score_change: float


class RiskMover(Contract):
    finding_id: uuid.UUID
    old_score: int
    new_score: int
    from_priority: str = Field(alias="from")
    to_priority: str = Field(alias="to")


class RiskRunSummary(RiskRunView):
    """The before and after comparison of a run: priorities before, priorities after, every transition and the largest movers."""
    before: dict[str, int]
    after: dict[str, int]
    transitions: list[RiskTransition]
    priority_changed: int
    largest_movers: list[RiskMover]
    restored: int | None = None


class RiskRunList(Contract):
    items: list[RiskRunView]
