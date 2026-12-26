"""Threat Insights contracts v1 (contract only; workstream F).

Threat Insights is organisation-relevant intelligence derived from the organisation's OWN telemetry,
assets and findings, plus vetted external indicators. It is not a standalone TI product, has no MISP
service, and never shares one organisation's data with another.

AI (explanations, summaries, drafts) lives in v1/nhai.py (Novr Human-Assisted Intelligence) and the
inference service in v1/ai_gateway.py.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from datetime import date
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from .common import Contract, ResourceRef, Severity, ShortText


class Tlp(str, Enum):
    CLEAR = "clear"
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber_strict"
    RED = "red"


class IndicatorType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"
    CVE = "cve"


class Indicator(Contract):
    type: IndicatorType
    value: Annotated[str, Field(min_length=1, max_length=2048)]
    tlp: Tlp
    source: Annotated[str, Field(pattern=r"^[a-z0-9_.-]{2,60}$")]
    first_seen_at: datetime
    confidence: Annotated[int, Field(ge=0, le=100)]


class InsightMatch(Contract):
    """An indicator matched against THIS organisation's evidence."""
    id: uuid.UUID
    indicator: Indicator
    matched: ResourceRef
    matched_at: datetime
    severity: Severity
    verdict: Literal["unreviewed", "true_positive", "false_positive", "benign"] = "unreviewed"


class BehaviouralSignal(Contract):
    """A deviation from the organisation's own baseline (behavioural analytics, BUILD LATER)."""
    id: uuid.UUID
    entity: ResourceRef
    metric: Annotated[str, Field(pattern=r"^[a-z0-9_.]{2,80}$")]
    baseline: float
    observed: float
    window_start: datetime
    window_end: datetime
    model_version: Annotated[str, Field(max_length=40)]


class InsightFeedback(Contract):
    match_id: uuid.UUID
    verdict: Literal["true_positive", "false_positive", "benign"]
    note: ShortText = ""

    @model_validator(mode="after")
    def _note_for_fp(self):
        if self.verdict == "false_positive" and len(self.note.strip()) < 3:
            raise ValueError("a false-positive verdict needs a note")
        return self


# ---------------------------------------------------------------- Phase 5 (additive): the Threat Insights engine
# Deterministic, organization-scoped: an indicator belongs to ONE organization (shared feeds are imported per
# organization, keeping their provenance). Matching is exact on normalized values; no model is involved.

class IndicatorProvenance(Contract):
    source: Annotated[str, Field(pattern=r"^[a-z0-9_.-]{2,60}$")]
    source_ref: ShortText = Field(default="", description="The source's own id (e.g. a STIX id or feed record)")
    imported_by: ShortText = ""
    imported_at: datetime


class IndicatorRecord(Contract):
    id: uuid.UUID
    type: IndicatorType
    value: Annotated[str, Field(min_length=1, max_length=2048, description="Normalized value used for matching")]
    tlp: Tlp
    confidence: Annotated[int, Field(ge=0, le=100)]
    valid_from: datetime
    valid_until: datetime | None = None
    stix_id: Annotated[str, Field(pattern=r"^indicator--[0-9a-f-]{36}$")]
    provenance: IndicatorProvenance
    verification: Literal["confirmed", "submitted", "rejected"] = "confirmed"
    origin: Literal["feed", "manual", "wazuh_sighting", "enrichment"] = "feed"


class IndicatorImport(Contract):
    """Either plain indicators or a STIX 2.1 bundle (only `indicator` objects with a single-comparison pattern on a
    supported observable are accepted; anything else is reported as skipped, never guessed)."""
    source: Annotated[str, Field(pattern=r"^[a-z0-9_.-]{2,60}$")]
    tlp: Tlp = Tlp.AMBER
    indicators: Annotated[list[Indicator], Field(max_length=5000)] = []
    stix_bundle: dict | None = None


class IndicatorImportResult(Contract):
    imported: int = Field(ge=0)
    unchanged: int = Field(ge=0)
    skipped: list[Annotated[str, Field(max_length=300)]] = []


class IndicatorList(Contract):
    items: list[IndicatorRecord]


class Observable(Contract):
    """A normalized value extracted deterministically from one stored alert."""
    type: IndicatorType
    value: Annotated[str, Field(min_length=1, max_length=2048)]
    source_field: Annotated[str, Field(pattern=r"^[A-Za-z0-9_.\[\]]{1,80}$")]


class MatchConfidence(Contract):
    """How the match confidence was computed (deterministic policy, explained)."""
    score: Annotated[int, Field(ge=0, le=100)]
    band: Literal["low", "medium", "high"]
    reasons: list[Annotated[str, Field(max_length=200)]]


class InsightMatchView(Contract):
    id: uuid.UUID
    indicator: IndicatorRecord
    alert_id: uuid.UUID
    observable: Observable
    matched_at: datetime
    confidence: MatchConfidence
    verdict: Literal["unreviewed", "true_positive", "false_positive", "benign"]


class InsightMatchList(Contract):
    items: list[InsightMatchView]


class MatchRunResult(Contract):
    alerts_scanned: int = Field(ge=0)
    observables: int = Field(ge=0)
    new_matches: int = Field(ge=0)


class CorrelationGroup(Contract):
    """Alerts of ONE organization that share a basis within a window."""
    key: Annotated[str, Field(max_length=300)]
    basis: Literal["shared_observable", "same_agent_and_rule"]
    alert_ids: list[uuid.UUID]
    first_seen_at: datetime
    last_seen_at: datetime
    max_severity: Severity


class CorrelationList(Contract):
    window_hours: int
    items: list[CorrelationGroup]


# ---------------------------------------------------------------- Phase 6 pilot (additive): STIX store, TAXII feed ingest
class StixIngest(Contract):
    """A STIX 2.1 bundle for the organization: uploaded by a user, or delivered by the Server 1 TAXII feeder (its
    organization-bound ti_feeder identity decides the organization; the body has none)."""
    source: Annotated[str, Field(pattern=r"^[a-z0-9_.-]{2,60}$")]
    collection: Annotated[str, Field(max_length=200)] = ""
    bundle: dict


class StixIngestResult(Contract):
    objects_received: int = Field(ge=0)
    objects_stored: int = Field(ge=0)
    indicators_imported: int = Field(ge=0)
    relationships: int = Field(ge=0)
    rejected: list[Annotated[str, Field(max_length=300)]] = []


class RelatedObject(Contract):
    stix_id: str
    type: str
    name: str
    relationship_type: str
    edge: Literal["outgoing", "incoming"]


class CountryEstimate(Contract):
    """A country estimate for a public IP from a LOCAL DB-IP Lite index. No indicator leaves the API to produce it."""
    code: Annotated[str, Field(pattern=r"^[A-Z]{2}$", description="ISO 3166-1 alpha-2 code")]
    edition: Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}$", description="Month of the DB-IP Lite edition used")]


class IpObservation(Contract):
    """One stored public-registry or geolocation record for an IP indicator (the newest per provider).
    The API only READS these; they are written by an analyst-run, per-organization-approved lookup (see CTI_PLATFORM.md)."""
    provider: Literal["ipregistry", "afrinic", "ripestat"]
    fields: dict[str, str]
    captured_at: datetime


class IndicatorContext(Contract):
    indicator: IndicatorRecord
    related: list[RelatedObject]
    country: CountryEstimate | None = None
    ip_observations: list[IpObservation] = Field(default_factory=list)


class FeedRun(Contract):
    id: uuid.UUID
    source: str
    collection: str
    objects_received: int
    objects_stored: int
    indicators_imported: int
    rejected: int
    received_at: datetime
    outcome: Literal["succeeded", "failed", "refused"] = "succeeded"
    error_code: str | None = None


class FeedRunList(Contract):
    items: list[FeedRun]


class RetentionDryRun(Contract):
    """One scheduled, NON-destructive retention dry run: counts of rows that WOULD be eligible. Nothing was deleted."""
    id: uuid.UUID
    ran_at: datetime
    status: Literal["succeeded", "failed"]
    indicators_days: int = Field(ge=0)
    ai_usage_days: int = Field(ge=0)
    indicator_candidates: int = Field(ge=0)
    indicator_with_matches: int = Field(ge=0, description="Eligible indicators that also have matches (a purge would need a decision on these)")
    ai_usage_candidates: int = Field(ge=0)
    duration_ms: int | None = None
    error_code: Annotated[str, Field(pattern=r"^[a-z_]{2,40}$")] | None = None


class RetentionStatus(Contract):
    """`disabled` while every retention period is 0. `destructive_available` is always false in this release: no purge
    exists (DEC-12), whatever NOVRSOC_RETENTION_APPLY_ENABLED says."""
    organization_scope: Literal["active_organization"] = "active_organization"
    state: Literal["disabled", "never_run", "ok", "last_failed"]
    indicators_days: int = Field(ge=0)
    ai_usage_days: int = Field(ge=0)
    interval_hours: int = Field(ge=1)
    apply_requested: bool
    destructive_available: bool = False
    latest: RetentionDryRun | None = None
    last_success_at: datetime | None = None
    history: list[RetentionDryRun] = []


class FeedSourceStatus(Contract):
    """What this organization has actually RECEIVED from one source. The API sees deliveries only: a feeder that fails
    before delivering leaves no record here (its failures are in the feeder's own log on its host). So `state` is
    `receiving` (delivered within 24 h), `stale` (delivered, but not within 24 h) or `never` (indicators exist from
    another route, such as a manual upload, but no feed run was recorded). It is never `failed` or `healthy`."""
    source: str
    state: Literal["receiving", "stale", "never"]
    last_run_id: uuid.UUID | None = None
    last_delivery_at: datetime | None = None
    last_collection: str = ""
    runs_7d: int = Field(ge=0)
    objects_received_7d: int = Field(ge=0)
    objects_stored_7d: int = Field(ge=0)
    indicators_imported_7d: int = Field(ge=0)
    rejected_7d: int = Field(ge=0)
    indicators_total: int = Field(ge=0)
    indicators_active: int = Field(ge=0, description="Not past valid_until")
    last_indicator_imported_at: datetime | None = None
    tlp_counts: dict[str, int] = {}


class FeedStatus(Contract):
    organization_scope: Literal["active_organization"] = "active_organization"
    generated_at: datetime
    sources: list[FeedSourceStatus]
    note: str = ("Status is built from deliveries this organization received. The API cannot see a feeder that is disabled, "
                 "unconfigured or failing before delivery; check the feeder log on its host for that.")


# ---------------------------------------------------------------- consolidation (additive): threat actors
Attribution = Literal["verified", "suspected", "unknown"]


class ActorSource(Contract):
    name: Annotated[str, Field(min_length=2, max_length=200)]
    url: Annotated[str, Field(max_length=500)] = ""
    published: date | None = None


class ThreatActorCreate(Contract):
    """An actor profile. `verified` needs at least one cited source; `unknown` attribution carries confidence 0.
    Nothing is pre-loaded; NovrSOC never names an actor on its own."""
    name: Annotated[str, Field(min_length=2, max_length=120)]
    aliases: Annotated[list[Annotated[str, Field(min_length=1, max_length=120)]], Field(max_length=30)] = []
    attribution: Attribution
    confidence: Annotated[int, Field(ge=0, le=100)] = 0
    description: Annotated[str, Field(max_length=8000)] = ""
    motivations: Annotated[list[Annotated[str, Field(max_length=80)]], Field(max_length=10)] = []
    target_sectors: Annotated[list[Annotated[str, Field(max_length=80)]], Field(max_length=20)] = []
    target_regions: Annotated[list[Annotated[str, Field(max_length=80)]], Field(max_length=20)] = []
    techniques: Annotated[list[Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]], Field(max_length=100)] = []
    first_seen: date | None = None
    last_seen: date | None = None
    sources: Annotated[list[ActorSource], Field(max_length=50)] = []
    shared: bool = Field(default=False, description="MSSP: a profile of the NovrSOC platform organization made readable (never "
                                                    "writable) by every client organization")

    @model_validator(mode="after")
    def _attribution(self):
        if self.attribution == "verified" and not self.sources:
            raise ValueError("a verified attribution cites at least one source")
        if self.attribution == "unknown" and self.confidence != 0:
            raise ValueError("an unknown attribution has confidence 0")
        return self


class ActorLinkCreate(Contract):
    link_type: Literal["indicator", "cve", "case", "alert", "asset"]
    ref_id: Annotated[str, Field(min_length=1, max_length=200)]
    association: Literal["verified", "suspected"]
    rationale: Annotated[str, Field(min_length=3, max_length=2000)]


class ActorLinkView(ActorLinkCreate):
    id: uuid.UUID
    created_label: str
    created_at: datetime
    exists: bool = Field(description="False when the linked record is no longer visible in this organization")


class ThreatActorView(ThreatActorCreate):
    id: uuid.UUID
    created_label: str
    created_at: datetime
    updated_at: datetime
    links: list[ActorLinkView] = []
    observed_in_organization: bool = Field(default=False, description="True only when a VERIFIED link ties the actor to "
                                                                      "this organization's own records")
    central: bool = Field(default=False, description="Maintained centrally by NovrSOC operators (read-only here)")


class ThreatActorList(Contract):
    items: list[ThreatActorView]


# ---------------------------------------------------------------- consolidation (additive): CVE intelligence
class CveRecordIn(Contract):
    cve_id: Annotated[str, Field(pattern=r"^CVE-\d{4}-\d{4,7}$")]
    cvss_v3: Annotated[float, Field(ge=0, le=10)] | None = None
    cvss_vector: Annotated[str, Field(max_length=200)] | None = None
    epss: Annotated[float, Field(ge=0, le=1)] | None = None
    kev: bool = False
    kev_added: date | None = None
    published: date | None = None
    description: Annotated[str, Field(max_length=4000)] = ""


class CveImport(Contract):
    """Import CVE intelligence from a file the analyst obtained (records, or a CISA KEV catalog JSON document).
    NovrSOC does not fetch feeds itself here; the Server 1 feeder can deliver STIX vulnerabilities."""
    source: Annotated[str, Field(min_length=2, max_length=80)]
    records: Annotated[list[CveRecordIn], Field(max_length=5000)] = []
    kev_catalog: dict[str, Any] | None = None


class CveImportResult(Contract):
    imported: int
    skipped: list[str] = []


class CveIntelView(Contract):
    cve_id: str
    cvss_v3: float | None = None
    cvss_vector: str | None = None
    epss: float | None = None
    kev: bool
    kev_added: date | None = None
    published: date | None = None
    description: str
    source: str
    captured_at: datetime
    epss_percentile: float | None = Field(default=None, ge=0, le=1, description="FIRST EPSS percentile (EPSS is not a risk score)")
    epss_date: date | None = None
    kev_due_date: date | None = Field(default=None, description="CISA KEV due date")
    kev_required_action: str | None = None
    snapshots: int = Field(ge=1)
    open_findings: int = Field(ge=0, description="This organization's open VMS findings that name the CVE")
    affected_assets: int = Field(ge=0)
    actors: list[str] = Field(default=[], description="Actors linked to the CVE in this organization, with their association")


class CveIntelList(Contract):
    items: list[CveIntelView]
    finding_cves_without_intel: list[str] = Field(default=[], description="CVEs in open findings with no intelligence record")


class SnapshotCreate(Contract):
    kind: Literal["cvss", "ioc"]
    subject: Annotated[str, Field(min_length=1, max_length=300, description="A CVE id, or an indicator id")]
    reason: Annotated[str, Field(max_length=500)] = ""


class SnapshotView(Contract):
    id: uuid.UUID
    kind: Literal["cvss", "ioc"]
    subject: str
    content: dict[str, Any]
    sha256: str
    reason: str
    captured_label: str
    captured_at: datetime


class SnapshotList(Contract):
    items: list[SnapshotView]


# ---------------------------------------------------------------- CTI platform (0029): source catalogue
SourceName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,59}$")]
ErrorCode = Annotated[str, Field(pattern=r"^[a-z0-9_]{2,40}$")]
SourceProvider = Literal["cisa_kev", "first_epss", "cisa_kev_epss", "abusech_feodo", "abusech_threatfox", "abusech_urlhaus", "nvd",
                         "taxii", "misp", "stix_upload", "manual", "other"]


class SourceUpsert(Contract):
    """An intelligence source of the organization. Credentials are NEVER held here: `auth_ref` names where the runner finds
    them (a credential file name or a vault entry id), and the API refuses a value that looks like a secret.
    `config` holds non-secret settings only (collection id, API root, page size); secret-like keys are refused."""
    name: SourceName
    title: Annotated[str, Field(max_length=200)] = ""
    provider: SourceProvider
    kind: Literal["indicators", "cves", "advisories", "stix", "mixed"]
    runner: Literal["edge_feeder", "jobs_worker", "manual"]
    enabled: bool = False
    auth_mode: Literal["none", "api_key_file", "basic_file", "vault"] = "none"
    auth_ref: Annotated[str, Field(max_length=200)] = ""
    licence_note: Annotated[str, Field(max_length=1000)] = ""
    poll_interval_minutes: Annotated[int, Field(ge=0, le=10080)] = 0
    config: dict[str, Any] = {}

    @model_validator(mode="after")
    def _auth(self):
        if (self.auth_mode == "none") != (self.auth_ref == ""):
            raise ValueError("auth_ref is required with an authentication mode, and empty without one")
        return self


class SourceView(SourceUpsert):
    id: uuid.UUID
    state: Literal["disabled", "configuration_required", "never_run", "healthy", "stale", "failing"]
    state_reason: str
    credential_present: bool | None = Field(default=None, description="Never known to the API: the runner holds credentials")
    cursor: dict[str, Any] = {}
    retry_requested_at: datetime | None = None
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error_code: str | None = None
    last_error: str = ""
    consecutive_failures: int = 0
    indicators_total: int = 0
    indicators_active: int = 0
    advisories_total: int = 0
    registered_by: str = ""
    created_at: datetime
    updated_at: datetime


class SourceList(Contract):
    generated_at: datetime
    items: list[SourceView]


class SourceRunsView(Contract):
    source: SourceView
    runs: list[FeedRun]


class FeederRunReport(Contract):
    """The edge feeder's report of an attempt that did not deliver (the API cannot observe it otherwise)."""
    source: SourceName
    collection: Annotated[str, Field(max_length=200)] = ""
    outcome: Literal["failed"] = "failed"
    error_code: ErrorCode
    error: Annotated[str, Field(max_length=500)] = ""


class FeederSourceState(Contract):
    name: str
    enabled: bool
    poll_interval_minutes: int
    retry_requested: bool


class FeederSourceList(Contract):
    items: list[FeederSourceState]


# ---------------------------------------------------------------- CTI platform (0029): advisories and history
class ExternalReference(Contract):
    source_name: Annotated[str, Field(min_length=1, max_length=200)]
    url: Annotated[str, Field(max_length=1000)] = ""
    external_id: Annotated[str, Field(max_length=200)] = ""


class AdvisoryUpsert(Contract):
    """A threat advisory. Recorded from a cited publication or a STIX 2.1 report; NovrSOC never writes one on its own."""
    reference: Annotated[str, Field(min_length=1, max_length=200)]
    title: Annotated[str, Field(min_length=3, max_length=300)]
    publisher: Annotated[str, Field(min_length=2, max_length=200)]
    source: Annotated[str, Field(min_length=2, max_length=80)] = "manual"
    published_at: datetime | None = None
    modified_at: datetime | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    confidence: Annotated[int, Field(ge=0, le=100)] | None = None
    cves: Annotated[list[Annotated[str, Field(pattern=r"^CVE-\d{4}-\d{4,7}$")]], Field(max_length=500)] = []
    affected_products: Annotated[list[Annotated[str, Field(min_length=1, max_length=200)]], Field(max_length=200)] = []
    description: Annotated[str, Field(max_length=20000)] = ""
    analyst_notes: Annotated[str, Field(max_length=8000)] = ""
    external_references: Annotated[list[ExternalReference], Field(max_length=50)] = []
    tlp: Tlp = Tlp.AMBER
    status: Literal["active", "withdrawn"] = "active"
    shared: bool = Field(default=False, description="Platform organization only: readable by every client organization; "
                                                    "TLP clear or green only")

    @model_validator(mode="after")
    def _shared_tlp(self):
        if self.shared and self.tlp not in (Tlp.CLEAR, Tlp.GREEN):
            raise ValueError("a shared advisory must be TLP clear or green")
        return self


class AdvisoryLinkCreate(Contract):
    link_type: Literal["indicator", "actor"]
    ref_id: uuid.UUID
    rationale: Annotated[str, Field(min_length=3, max_length=2000)]


class AdvisoryLinkView(AdvisoryLinkCreate):
    id: uuid.UUID
    label: str = Field(description="The indicator value or the actor name, when visible here")
    exists: bool
    created_label: str
    created_at: datetime


class AdvisoryCveContext(Contract):
    cve_id: str
    kev: bool = False
    epss: float | None = None
    cvss_v3: float | None = None
    open_findings: int = 0


class AdvisoryView(AdvisoryUpsert):
    id: uuid.UUID
    stix_id: str | None = None
    source_ref: str = ""
    revision: int
    central: bool = False
    created_label: str
    created_at: datetime
    updated_at: datetime
    links: list[AdvisoryLinkView] = []
    cve_context: list[AdvisoryCveContext] = []


class AdvisoryList(Contract):
    items: list[AdvisoryView]


class RevisionView(Contract):
    id: uuid.UUID
    action: Literal["created", "updated", "linked", "unlinked", "imported"]
    sha256: str
    changed_label: str
    changed_at: datetime
    content: dict[str, Any]


class RevisionList(Contract):
    items: list[RevisionView]


class StixDerivedImport(Contract):
    """Derive advisories (STIX `report`) or actor profiles (`intrusion-set`, `threat-actor`) from STIX objects already
    stored for the organization. `preview` changes nothing and returns what would happen."""
    preview: bool = True
    source: Annotated[str, Field(min_length=2, max_length=80)] | None = None


class StixDerivedItem(Contract):
    stix_id: str
    name: str
    action: Literal["create", "update", "unchanged", "skip"]
    reason: str = ""


class StixDerivedResult(Contract):
    preview: bool
    items: list[StixDerivedItem]
    created: int = 0
    updated: int = 0
    skipped: int = 0


class ActorDetail(Contract):
    actor: ThreatActorView
    indicators: list[IndicatorRecord] = []
    advisories: list[AdvisoryView] = []
    revisions: list[RevisionView] = []


# ---------------------------------------------------------------- Phase 6D: submitted indicators and enrichment
class IndicatorSubmit(Contract):
    """An analyst's observation. It is stored UNVERIFIED: it matches alerts at a capped confidence until a manager confirms it."""
    type: IndicatorType
    value: Annotated[str, Field(min_length=1, max_length=2048)]
    tlp: Tlp = Tlp.AMBER
    confidence: Annotated[int, Field(ge=0, le=100)] = 40
    valid_days: Annotated[int, Field(ge=1, le=365)] = 30
    note: Annotated[str, Field(max_length=1000)] = ""


class IndicatorVerificationSet(Contract):
    verification: Literal["confirmed", "rejected"]
    note: Annotated[str, Field(min_length=3, max_length=1000)]


class EnrichmentProviderState(Contract):
    provider: str
    label: str
    types: list[str]
    sends: str
    note: str
    credential_present: bool
    consented: bool
    consent_note: str = ""
    decided_at: datetime | None = None
    state: Literal["ready", "needs_consent", "no_credential", "not_implemented"]


class EnrichmentProviderList(Contract):
    items: list[EnrichmentProviderState]


class EnrichmentConsentSet(Contract):
    enabled: bool
    consent_note: Annotated[str, Field(max_length=1000)] = ""


class EnrichRequest(Contract):
    type: Literal["ipv4", "ipv6", "domain", "url", "sha256"]
    value: Annotated[str, Field(min_length=1, max_length=2048)]
    refresh: bool = False


class EnrichmentResult(Contract):
    provider: str
    label: str
    outcome: Literal["hit", "no_hit", "timeout", "unavailable", "rate_limited", "not_enabled", "not_configured"]
    verdict: Literal["malicious", "suspicious", "benign", "unknown"]
    score: int | None = None
    detail: dict = {}
    cached: bool = False
    observed_at: datetime | None = None


class EnrichmentResponse(Contract):
    type: str
    value: str
    results: list[EnrichmentResult]
    note: str = "No hit is not proof of safety; an unavailable or timed-out provider did not answer."
