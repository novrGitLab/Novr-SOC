"""NovrVMS: the endpoint vulnerability assessment agent, package findings and remediation."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract

Ecosystem = Literal["dpkg", "rpm", "apk", "windows", "generic"]
FindingStatus = Literal["open", "confirmed", "prioritised", "remediation_recommended", "awaiting_approval", "approved", "scheduled",
                        "in_progress", "failed", "verification_pending", "remediated", "accepted_risk", "false_positive", "reopened"]
ActionState = Literal["awaiting_approval", "approved", "scheduled", "dispatched", "running", "verification_pending", "verified", "failed",
                      "verification_failed", "rejected", "cancelled", "expired"]
Short = Annotated[str, Field(max_length=200)]


class AgentCapabilities(Contract):
    package_managers: Annotated[list[Annotated[str, Field(max_length=20)]], Field(max_length=8)] = []
    remediation_enabled: bool = False          # the endpoint's local policy; off unless the operator turned it on locally


class AgentRegister(Contract):
    version: Annotated[str, Field(max_length=80)]
    platform: Literal["linux", "windows", "macos"]
    architecture: Annotated[str, Field(max_length=40)]
    capabilities: AgentCapabilities = AgentCapabilities()


class AgentRegisterAck(Contract):
    component_id: uuid.UUID
    assessment_interval_minutes: int
    heartbeat_interval_seconds: int
    assess_now: bool


class AgentHeartbeat(Contract):
    version: Annotated[str, Field(max_length=80)]
    state: Literal["idle", "assessing", "remediating", "degraded"] = "idle"
    queued_results: Annotated[int, Field(ge=0, le=100000)] = 0
    last_assessment_id: Annotated[str | None, Field(default=None, max_length=80)] = None
    capabilities: AgentCapabilities = AgentCapabilities()
    diagnostics: Annotated[dict[str, Annotated[str, Field(max_length=200)]], Field(max_length=20)] = {}


class AgentHeartbeatAck(Contract):
    accepted: bool
    assess_now: bool
    pending_commands: int
    assessment_interval_minutes: int
    server_time: datetime


class OsInfo(Contract):
    family: Annotated[str, Field(max_length=40)]                 # debian, ubuntu, rhel, windows ...
    name: Annotated[str, Field(max_length=120)] = ""
    version: Annotated[str, Field(max_length=80)] = ""
    version_id: Annotated[str, Field(max_length=40)] = ""
    kernel: Annotated[str, Field(max_length=80)] = ""
    architecture: Annotated[str, Field(max_length=40)] = ""


class PackageItem(Contract):
    name: Annotated[str, Field(min_length=1, max_length=300)]
    version: Annotated[str, Field(min_length=1, max_length=200)]
    ecosystem: Ecosystem
    arch: Annotated[str, Field(max_length=40)] = ""
    source: Annotated[str, Field(max_length=300)] = ""
    publisher: Annotated[str, Field(max_length=300)] = ""


class AssessmentSubmit(Contract):
    assessment_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{8,80}$")]
    kind: Literal["full", "incremental"] = "full"
    collected_at: datetime
    agent_version: Annotated[str, Field(max_length=80)] = ""
    os: OsInfo
    packages: Annotated[list[PackageItem], Field(max_length=100000)]
    removed: Annotated[list[Annotated[str, Field(max_length=300)]], Field(max_length=100000)] = []
    command_id: uuid.UUID | None = None


class AssessmentAck(Contract):
    """`state` is the processing state, not receipt: queued means stored and waiting, processed means findings exist."""
    assessment_id: str
    state: Literal["queued", "processing", "processed", "failed", "rejected"]
    duplicate: bool = False
    new_findings: int = 0
    updated_findings: int = 0
    resolved_findings: int = 0
    error: str = ""


class AgentCommand(Contract):
    id: uuid.UUID
    kind: Literal["assess", "remediate"]
    operation: Literal["package_upgrade"] | None = None
    package: Annotated[str | None, Field(default=None, max_length=300)] = None
    ecosystem: Ecosystem | None = None
    target_version: Annotated[str | None, Field(default=None, max_length=200)] = None
    timeout_seconds: int = 900
    expires_at: datetime


class AgentCommandList(Contract):
    commands: list[AgentCommand]


class AgentCommandResult(Contract):
    outcome: Literal["succeeded", "failed", "refused"]
    exit_code: int | None = None
    error_code: Annotated[str, Field(max_length=60, pattern=r"^[a-z0-9_]*$")] = ""
    output_tail: Annotated[str, Field(max_length=4000)] = ""


class AgentCommandAck(Contract):
    state: str


# ----- operator side ------------------------------------------------------------------------------------------

class GuidanceView(Contract):
    fixed_version: str | None = None
    recommendation: str = ""
    reference: str = ""
    verification: str = ""
    automated_supported: bool = False
    automated_unavailable_reason: str = ""
    manual_path: str = ""


class VulnerabilityView(Contract):
    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str = ""
    cve_id: str
    package_name: str
    ecosystem: str
    installed_version: str
    fixed_version: str | None
    severity: str
    cvss: float | None
    epss: float | None
    kev: bool
    priority: Literal["P1", "P2", "P3", "P4"]
    priority_score: int
    priority_factors: list[str]
    confidence: Literal["high", "medium", "low"]
    match_reason: str
    status: FindingStatus
    detection_sources: list[str]
    first_detected_at: datetime
    last_observed_at: datetime
    justification: str = ""


class VulnerabilityList(Contract):
    items: list[VulnerabilityView]
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]


class VulnerabilityEvent(Contract):
    occurred_at: datetime
    kind: str
    from_status: str
    to_status: str
    actor_label: str
    details: dict


class RemediationActionView(Contract):
    id: uuid.UUID
    vulnerability_id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str = ""
    cve_id: str = ""
    operation: str
    package: str
    target_version: str | None
    preview: str
    state: ActionState
    requested_label: str
    decided_label: str
    decided_at: datetime | None
    decision_note: str
    scheduled_for: datetime | None
    timeout_seconds: int
    attempts: int
    max_attempts: int
    started_at: datetime | None
    finished_at: datetime | None
    exit_code: int | None
    error_code: str
    output_tail: str = ""
    created_at: datetime


class VulnerabilityDetail(Contract):
    finding: VulnerabilityView
    guidance: GuidanceView
    events: list[VulnerabilityEvent]
    actions: list[RemediationActionView]


class FindingStatusChange(Contract):
    status: Literal["confirmed", "accepted_risk", "false_positive", "reopened"]
    justification: Annotated[str, Field(max_length=2000)] = ""


class RemediationPropose(Contract):
    note: Annotated[str, Field(max_length=1000)] = ""


class RemediationDecision(Contract):
    approve: bool
    note: Annotated[str, Field(max_length=1000)] = ""
    scheduled_for: datetime | None = None


class RemediationActionList(Contract):
    items: list[RemediationActionView]


class AssessmentView(Contract):
    id: uuid.UUID
    assessment_id: str
    asset_id: uuid.UUID
    kind: str
    state: str
    agent_version: str
    package_count: int
    collected_at: datetime
    received_at: datetime
    processed_at: datetime | None
    new_findings: int
    updated_findings: int
    resolved_findings: int
    uncertain_matches: int
    unsupported_packages: int
    error: str


class AssessmentList(Contract):
    items: list[AssessmentView]


class NovrvmsAssetStatus(Contract):
    installed: bool
    component_status: str = ""
    version: str = ""
    last_seen_at: datetime | None = None
    remediation_enabled: bool = False
    last_assessment: AssessmentView | None = None
    package_count: int = 0
    open_findings: int = 0
    critical_high: int = 0
    pending_assessment: bool = False


class AssessRequest(Contract):
    reason: Annotated[str, Field(max_length=300)] = ""


class AdvisoryItem(Contract):
    cve_id: Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")]
    ecosystem: Literal["dpkg", "rpm", "generic"]
    package_name: Annotated[str, Field(min_length=1, max_length=300)]
    distro: Annotated[str, Field(max_length=80)] = ""
    status: Literal["fixed", "affected", "not_affected"] = "fixed"
    introduced: Annotated[str | None, Field(default=None, max_length=200)] = None
    fixed_version: Annotated[str | None, Field(default=None, max_length=200)] = None
    last_affected: Annotated[str | None, Field(default=None, max_length=200)] = None
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    cvss: Annotated[float | None, Field(default=None, ge=0, le=10)] = None
    reference: Annotated[str, Field(max_length=500)] = ""
    summary: Annotated[str, Field(max_length=1000)] = ""


class AdvisoryImport(Contract):
    source: Annotated[str, Field(min_length=2, max_length=80)]
    items: Annotated[list[AdvisoryItem], Field(min_length=1, max_length=5000)]


class AdvisoryImportResult(Contract):
    imported: int
    updated: int
    rematched_assets: int


class OsvImport(Contract):
    """OSV records (ossf.github.io/osv-schema) for Debian, Ubuntu, Rocky Linux or AlmaLinux; other ecosystems are skipped and counted."""
    source: Annotated[str, Field(min_length=2, max_length=80, pattern=r"^[a-z0-9._-]+$")] = "osv"
    records: Annotated[list[dict], Field(min_length=1, max_length=1000)]


class OsvImportResult(AdvisoryImportResult):
    skipped: int = 0


class CaseVulnerabilityContext(Contract):
    """Read-only investigation context: unresolved package findings on the assets a SOAR case's alerts concern. It changes nothing on either side."""
    asset_ids: list[uuid.UUID]
    items: list[VulnerabilityView]
