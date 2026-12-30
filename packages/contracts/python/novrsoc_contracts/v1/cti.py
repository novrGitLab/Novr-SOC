"""Cyber Threat Intelligence contracts v1 (migration 0049): public vulnerability intelligence, source health, licences and connections.

Public intelligence is global; no model here carries tenant data. Severity is `unscored` when no source scored a record. A known-exploited flag
comes only from a source's KEV fields. Evidence quality, severity and response priority are separate fields (priority arrives with tenant exposure).
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract

Severity = Literal["unscored", "none", "low", "medium", "high", "critical"]
SourceState = Literal["healthy", "stale", "failed", "disabled", "gated"]


class SourceHealthBrief(Contract):
    key: str
    title: str
    state: SourceState
    last_success_at: datetime | None = None


class CtiListMeta(Contract):
    total: int
    next_cursor: str | None = None
    as_of: datetime
    source_health: list[SourceHealthBrief]
    notices: list[str] = Field(default_factory=list, description="Attribution text the page must show (for example the NVD notice)")


class CvssScore(Contract):
    source: str
    version: str
    score: float | None = None
    vector: str = ""
    severity: str = ""
    scorer: str = ""


class CveStatement(Contract):
    source: str
    cvss: list[CvssScore]
    weaknesses: list[str]
    references: list[str]
    published_at: datetime | None = None
    modified_at: datetime | None = None
    revision_observed_at: datetime | None = None


class CveAffected(Contract):
    source: str
    vendor: str
    product: str
    cpe: str = ""
    version_start: str = ""
    version_end: str = ""
    version_exact: str = ""
    status: Literal["affected", "unaffected", "unknown"]
    review: bool = Field(description="True when the version match is incomplete and must stay under review")


class CveItem(Contract):
    cve_id: str
    title: str
    state: Literal["published", "rejected"]
    severity: Severity
    score: float | None = None
    kev: bool
    published_at: datetime | None = None
    modified_at: datetime | None = None
    sources: list[str]


class CveDetail(CveItem):
    description: str
    kev_added: date | None = None
    kev_due: date | None = None
    kev_action: str = ""
    kev_due_label: str = Field(default="", description="Names the owner of the deadline: an external (CISA) date, never an internal target")
    statements: list[CveStatement]
    affected: list[CveAffected]
    attribution: list[str]


class CveList(CtiListMeta):
    items: list[CveItem]


class KevItem(CveItem):
    kev_added: date | None = None
    kev_due: date | None = None
    kev_action: str = ""
    kev_due_label: str = "External deadline (CISA). Not an internal target."
    matching_assets: int | None = Field(default=None, description="Null until an authorised customer finding source is connected")


class KevList(CtiListMeta):
    items: list[KevItem]


class VendorItem(Contract):
    vendor: str
    products: int
    cves: int


class VendorList(CtiListMeta):
    items: list[VendorItem]


class ProductItem(Contract):
    vendor: str
    product: str
    cves: int
    affected_versions: list[str]
    excluded_versions: list[str]
    incomplete_matches: int = Field(description="Matches without a complete version range; they stay under review")


class ProductList(CtiListMeta):
    items: list[ProductItem]


class EvidenceView(Contract):
    publisher: str
    original_url: str
    revision: str | None = None
    observed_at: datetime | None = None


class EntityView(Contract):
    id: str
    type: Literal["cve"]
    label: str
    attributes: dict
    relationships: list[dict]
    evidence: list[EvidenceView]
    as_of: datetime
    freshness: Literal["fresh", "stale", "unknown"]
    allowed_actions: list[str]


class FeedHealthItem(Contract):
    key: str
    title: str
    state: SourceState
    enabled: bool
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    last_upstream_change_at: datetime | None = None
    next_run_at: datetime | None = None
    accepted: int = 0
    rejected: int = 0
    updated: int = 0
    consecutive_failures: int = 0
    last_error_code: str | None = None
    last_error: str = ""


class FeedHealthList(Contract):
    items: list[FeedHealthItem]
    as_of: datetime


class LicenceItem(Contract):
    key: str
    title: str
    url: str
    rights: Literal["denied", "permitted"]
    permitted_fields: list[str]
    display_allowed: bool
    export_allowed: bool
    attribution: str
    agreement_version: str
    next_review_at: date | None = None


class LicenceList(Contract):
    items: list[LicenceItem]
    as_of: datetime


class ConnectionItem(Contract):
    key: str
    title: str
    scope: Literal["global"]
    enabled: bool
    state: SourceState
    can_enable: bool = Field(description="False while the source's rights are denied")
    reason: str = ""


class ConnectionList(Contract):
    items: list[ConnectionItem]
    as_of: datetime


class ConnectionUpdate(Contract):
    enabled: bool
    reason: Annotated[str, Field(max_length=300)] = ""


# ================================================================ Milestone 2: overview, exposure, advisories, watchlists
Priority = Literal["P1", "P2", "P3", "review"]
FindingStatus = Literal["open", "triage", "in_progress", "pending_verification", "resolved", "false_positive", "accepted_risk"]


class DashboardCard(Contract):
    key: str
    label: str
    value: int | None = Field(default=None, description="Null when the card has no source yet")
    state: Literal["ok", "connect_source"] = "ok"
    link: str = Field(description="The filtered list this count opens; the list shows the same count under the same filters")


class DashboardView(Contract):
    window_days: int
    since: datetime
    cards: list[DashboardCard]
    as_of: datetime
    source_health: list[SourceHealthBrief]
    notices: list[str] = Field(default_factory=list)


class CtiTrendPoint(Contract):
    day: date
    additions: int | None = Field(default=None, description="Distinct CVEs published that day; null marks a gap")
    matches: int | None = Field(default=None, description="Tenant matches observed that day; null marks a gap")


class TrendsView(Contract):
    window_days: int
    points: list[CtiTrendPoint]
    previous: list[CtiTrendPoint]
    additions_total: int
    previous_additions_total: int
    as_of: datetime


class ChangeItem(Contract):
    id: int
    source: str
    entity_type: str
    entity_id: str
    kind: Literal["new", "modified", "rejected"]
    changed_fields: list[str]
    at: datetime


class ChangeList(CtiListMeta):
    items: list[ChangeItem]


class FindingView(Contract):
    id: str
    asset_id: str | None = None
    asset_ref: str
    cve_id: str
    confidence: Literal["confirmed", "candidate"]
    status: FindingStatus
    priority: Priority
    priority_rule: str = Field(description="The rule that fired; shown beside every priority badge")
    severity: Severity
    kev: bool
    owner_label: str = ""
    due_at: datetime | None = None
    accepted_until: datetime | None = None
    reason: str = ""
    verification_ref: str = ""
    revision: int
    first_observed_at: datetime
    last_observed_at: datetime
    evidence_sources: list[str]


class FindingList(CtiListMeta):
    items: list[FindingView]
    sources_connected: bool = Field(description="False until an authorised finding source has delivered at least one result (the page then shows Connect a source)")


class FindingUpdate(Contract):
    status: FindingStatus | None = None
    owner_label: Annotated[str, Field(max_length=200)] | None = None
    due_at: datetime | None = None
    accepted_until: datetime | None = None
    reason: Annotated[str, Field(max_length=1000)] = ""
    verification_ref: Annotated[str, Field(max_length=500)] = ""


class ImportRequest(Contract):
    connector: Literal["csv"] = "csv"
    external_batch_id: Annotated[str, Field(min_length=1, max_length=120)]
    content: Annotated[str, Field(max_length=2_000_000, description="The private CSV: asset_ref, finding_ref, cve_id, observed_at, status")]
    preview: bool = Field(default=False, description="Validate the whole file and return the rejected rows without importing")
    skip_invalid: bool = False


class RejectedRow(Contract):
    line: int
    reason: str


class ImportResult(Contract):
    job_id: str | None = None
    status: Literal["preview", "queued", "running", "complete", "failed"]
    accepted: int
    rejected: int
    replayed: bool = False
    rejected_rows: list[RejectedRow] = Field(default_factory=list)


class CtiAdvisoryView(Contract):
    id: str
    subject_id: str
    revision: int
    status: Literal["draft", "published", "retracted"]
    title: str
    impact: str
    action: str
    mitigation: str
    recommended_owner: str
    urgency: Literal["critical", "high", "normal"]
    urgency_reason: str
    evidence_strength: Literal["public_record", "multiple_sources", "analyst_confirmed"]
    external_references: list[str] = Field(description="Vendor and source links; external text is linked, not republished")
    published_at: datetime | None = None
    retracted_at: datetime | None = None
    retraction_reason: str = ""
    created_by: str = ""
    reviewed_by: str = ""
    original_guidance: bool = Field(default=True, description="True for analyst-written guidance, which is distinct from the external references")


class CtiAdvisoryList(CtiListMeta):
    items: list[CtiAdvisoryView]


class AdvisoryCreate(Contract):
    subject_id: Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")]
    evidence_ids: list[str] = Field(default_factory=list)
    impact: Annotated[str, Field(min_length=1, max_length=5000)]
    action: Annotated[str, Field(min_length=1, max_length=5000)]
    title: Annotated[str, Field(max_length=300)] = ""
    urgency: Literal["critical", "high", "normal"] = "normal"
    urgency_reason: Annotated[str, Field(max_length=1000)] = ""
    mitigation: Annotated[str, Field(max_length=3000)] = ""
    recommended_owner: Annotated[str, Field(max_length=200)] = ""


class AdvisoryEdit(Contract):
    title: Annotated[str, Field(max_length=300)] | None = None
    impact: Annotated[str, Field(max_length=5000)] | None = None
    action: Annotated[str, Field(max_length=5000)] | None = None
    mitigation: Annotated[str, Field(max_length=3000)] | None = None
    recommended_owner: Annotated[str, Field(max_length=200)] | None = None
    urgency: Literal["critical", "high", "normal"] | None = None
    urgency_reason: Annotated[str, Field(max_length=1000)] | None = None


class AdvisoryRetract(Contract):
    reason: Annotated[str, Field(min_length=1, max_length=1000)]


class OrgAdvisoryView(Contract):
    advisory: CtiAdvisoryView
    affected_assets: int
    open_findings: int
    verification_status: Literal["none", "pending_verification", "verified"]
    acknowledged_by: str = ""
    acknowledged_at: datetime | None = None
    assignee: str = ""
    due_at: datetime | None = None
    retracted_after_receipt: bool = False


class OrgAdvisoryList(CtiListMeta):
    items: list[OrgAdvisoryView]


class AdvisoryAck(Contract):
    assignee: Annotated[str, Field(max_length=200)] = ""
    due_at: datetime | None = None


class WatchView(Contract):
    id: str
    entity_type: Literal["cve", "vendor", "product", "actor", "campaign", "malware", "technique", "indicator"]
    entity_id: str
    events: list[str]
    min_priority: Literal["any", "medium", "high", "critical"]
    frequency: Literal["instant", "daily"]
    paused: bool


class WatchList(CtiListMeta):
    items: list[WatchView]


class WatchCreate(Contract):
    entity_type: Literal["cve", "vendor", "product"]
    entity_id: Annotated[str, Field(min_length=1, max_length=300)]
    events: list[Literal["new", "kev_added", "modified", "rejected"]] = Field(default_factory=lambda: ["new", "kev_added", "modified", "rejected"], min_length=1)
    min_priority: Literal["any", "medium", "high", "critical"] = "any"
    frequency: Literal["instant", "daily"] = "instant"


class WatchUpdate(Contract):
    events: list[Literal["new", "kev_added", "modified", "rejected"]] | None = Field(default=None, min_length=1)
    min_priority: Literal["any", "medium", "high", "critical"] | None = None
    frequency: Literal["instant", "daily"] | None = None
    paused: bool | None = None


class CtiNotificationView(Contract):
    id: str
    watch_id: str
    entity_type: str
    entity_id: str
    summary: str
    created_at: datetime
    delivery: Literal["delivered", "failed"]
    acknowledged: bool
    muted: bool
    open_link: str


class CtiNotificationList(CtiListMeta):
    items: list[CtiNotificationView]
    recent_failures: int


class CtiNotificationUpdate(Contract):
    acknowledged: bool | None = None
    muted: bool | None = None


class ThreatMatchView(Contract):
    id: str
    indicator_type: Literal["ip", "domain", "hash", "url"]
    indicator_value: str
    event_ref: str
    asset_ref: str
    observed_at: datetime
    freshness: Literal["current", "stale"]
    state: Literal["open", "investigating", "dismissed"]
    reason: str = ""
    priority: Priority
    priority_rule: str


class ThreatMatchList(CtiListMeta):
    items: list[ThreatMatchView]
    sources_connected: bool


class ThreatMatchUpdate(Contract):
    state: Literal["investigating", "dismissed"]
    reason: Annotated[str, Field(max_length=1000)] = ""


class EventImportRequest(Contract):
    external_batch_id: Annotated[str, Field(min_length=1, max_length=120)]
    events: list[dict] = Field(max_length=5000, description="Allowlisted fields only: event_id, asset_ref, timestamp, indicator")


# ---------------------------------------------------------------- milestone 3: investigation (migration 0051)
EntityKind = Literal["actor", "malware", "tool", "campaign", "technique", "tactic", "mitigation"]
IndicatorType = Literal["ip", "domain", "hash", "url"]


class EntityItem(Contract):
    id: str
    kind: EntityKind
    name: str
    code: str = ""
    aliases: list[str] = Field(default_factory=list)
    summary: str = ""
    domain: str = ""
    source: str
    first_seen: date | None = None
    last_seen: date | None = None
    status: Literal["active", "revoked", "deprecated"] = "active"
    modified_at: datetime
    technique_count: int | None = None
    related_count: int | None = None


class EntityList(CtiListMeta):
    items: list[EntityItem]


class RelationItem(Contract):
    id: str
    rel: str
    source: str
    from_id: str
    from_name: str
    from_kind: EntityKind
    to_id: str
    to_name: str
    to_kind: EntityKind


class RelationList(CtiListMeta):
    items: list[RelationItem]


class EntityDetail(Contract):
    entity: EntityItem
    description: str
    attrs: dict = Field(default_factory=dict)
    relationships: list[RelationItem]
    indicators: int
    pending_alias_review: list[str] = Field(default_factory=list, description="Names this entity shares with another group; they are NOT merged")
    attribution: list[str] = Field(default_factory=list)
    as_of: datetime


class IndicatorItem(Contract):
    id: str
    type: IndicatorType
    value: str
    categories: list[str]
    sources: list[str]
    freshness: Literal["current", "context_only"]
    first_observed: datetime | None = None
    last_observed: datetime | None = None
    undated: bool = False
    actors: list[str] = Field(default_factory=list)
    context: list[str] = Field(default_factory=list, description="Source paths and notes. Context only; never an instruction")


class CtiIndicatorList(CtiListMeta):
    items: list[IndicatorItem]


class LookupRequest(Contract):
    values: list[Annotated[str, Field(min_length=1, max_length=2000)]] = Field(min_length=1, max_length=500)


class LookupResult(Contract):
    input: str
    type: IndicatorType | None = None
    normalized: str = ""
    verdict: Literal["listed_current", "listed_context_only", "unknown", "invalid"]
    explanation: str
    sources: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    last_observed: datetime | None = None


class LookupResponse(Contract):
    items: list[LookupResult]
    as_of: datetime


class MatrixTechnique(Contract):
    id: str
    code: str
    name: str
    subtechniques: int = 0
    status: Literal["active", "deprecated", "revoked"] = "active"


class MatrixTactic(Contract):
    id: str
    shortname: str
    name: str
    techniques: list[MatrixTechnique]


class MatrixView(Contract):
    domain: Literal["enterprise", "mobile", "ics"]
    release: str | None = None
    tactics: list[MatrixTactic]
    as_of: datetime
    attribution: list[str] = Field(default_factory=list)


class PhishSubmit(Contract):
    url: Annotated[str, Field(min_length=8, max_length=2000)]
    note: Annotated[str, Field(max_length=1000)] = ""


class PhishSubmission(Contract):
    id: str
    url: str
    host: str
    note: str = ""
    state: Literal["queued", "confirmed_phishing", "benign"]
    submitted_by: str
    created_at: datetime
    visited: bool = False


class PhishSubmissionList(CtiListMeta):
    items: list[PhishSubmission]


# ---------------------------------------------------------------- milestone 4: briefs, reports, exports (migration 0052)
JobStatus = Literal["queued", "running", "complete", "failed", "expired"]


class CtiReportCreate(Contract):
    kind: Literal["brief", "report"] = "brief"
    title: Annotated[str, Field(max_length=200)] = ""
    days: Annotated[int, Field(ge=1, le=366)] = 7
    start: datetime | None = Field(default=None, description="UTC, inclusive. With `end` it replaces `days`")
    end: datetime | None = Field(default=None, description="UTC, exclusive")


class CtiJob(Contract):
    job_id: str
    status: JobStatus


class CtiReportView(Contract):
    id: str
    kind: Literal["brief", "report"]
    title: str
    status: JobStatus
    period_start: datetime
    period_end: datetime
    counts: dict = Field(default_factory=dict)
    credits: list[str] = Field(default_factory=list)
    requested_by: str
    scheduled: bool = False
    error: str = ""
    created_at: datetime
    finished_at: datetime | None = None
    expires_at: datetime
    body: dict | None = None


class CtiReportList(CtiListMeta):
    items: list[CtiReportView]


class CtiExportCreate(Contract):
    dataset: Literal["findings", "watches", "threat_matches"]


class CtiExportView(Contract):
    id: str
    dataset: Literal["findings", "watches", "threat_matches"]
    status: JobStatus
    row_count: int
    credits: list[str] = Field(default_factory=list)
    requested_by: str
    error: str = ""
    created_at: datetime
    finished_at: datetime | None = None
    expires_at: datetime
    downloadable: bool = False


class CtiExportList(CtiListMeta):
    items: list[CtiExportView]


class CtiScheduleCreate(Contract):
    kind: Literal["brief", "report"]
    cadence: Literal["daily", "weekly", "monthly"]


class CtiScheduleUpdate(Contract):
    paused: bool


class CtiScheduleView(Contract):
    id: str
    kind: Literal["brief", "report"]
    cadence: Literal["daily", "weekly", "monthly"]
    paused: bool
    next_run_at: datetime
    delivery: Literal["in_app_link"] = "in_app_link"


class CtiScheduleList(CtiListMeta):
    items: list[CtiScheduleView]
