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
