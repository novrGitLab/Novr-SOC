"""Analytics contracts v1: aggregations the reporting centre and module pages draw. Every metric is computed from stored records inside the
caller's organization; a metric whose source data does not exist is absent and named in `notes`, never estimated."""
from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract, ShortText

Bucket = Literal["day", "week"]


class TrendBucket(Contract):
    period_start: date
    values: dict[str, int]


class Window(Contract):
    days: int
    bucket: Bucket
    generated_at: datetime
    notes: list[ShortText] = []


class RuleCount(Contract):
    rule_id: str
    description: Annotated[str, Field(max_length=300)] = ""
    count: int


class AlertAnalytics(Window):
    total: int
    trend: list[TrendBucket]
    by_severity: dict[str, int]
    by_status: dict[str, int]
    top_rules: list[RuleCount]
    previous_total: int = Field(description="Alerts in the equally long period before this one")


class CaseAnalytics(Window):
    opened: int
    closed: int
    open_now: int
    trend: list[TrendBucket]
    by_status: dict[str, int]
    by_severity: dict[str, int]
    median_resolution_minutes: float | None = Field(default=None, description="Median of closed_at - created_at over cases closed in the window")
    open_age_buckets: dict[str, int]
    previous_opened: int


class VulnerabilityAnalytics(Window):
    open_total: int
    trend: list[TrendBucket]
    by_status: dict[str, int]
    severity_by_priority: dict[str, dict[str, int]]
    age_buckets: dict[str, int]
    overdue_remediation: int
    median_days_to_fix: float | None = None


class AssetAnalytics(Window):
    total: int
    by_kind: dict[str, int]
    by_exposure: dict[str, int]
    by_criticality: dict[str, int]
    by_classification: dict[str, int]
    seen_last_7_days: int
    never_seen_recently: int
    discovered_trend: list[TrendBucket]


class PlaybookCount(Contract):
    playbook: str
    runs: int
    failed: int


class SoarAnalytics(Window):
    total: int
    trend: list[TrendBucket]
    by_state: dict[str, int]
    by_mode: dict[str, int]
    median_elapsed_minutes: float | None = Field(default=None, description="Median of updated_at - created_at over runs that reached succeeded or failed")
    top_playbooks: list[PlaybookCount]
    awaiting_approval: int


class IntelAnalytics(Window):
    matches: int
    trend: list[TrendBucket]
    by_verdict: dict[str, int]
    by_observable: dict[str, int]
    by_confidence: dict[str, int]


class ReportAnalytics(Window):
    reports: int
    trend: list[TrendBucket]
    by_status: dict[str, int]
    by_type: dict[str, int]
    schedules_enabled: int
    schedules_failing: int
    deliveries_by_status: dict[str, int]


class PosturePoint(Contract):
    taken_on: date
    score: int | None
    state: str
    coverage_percent: int
    gaps: int


class PostureHistory(Window):
    points: list[PosturePoint]
    change: int | None = Field(default=None, description="Latest score minus the earliest score in the window; absent unless both exist")
    latest_measures: list[dict[str, str | int | float | None]] = []


class OverviewSection(Contract):
    key: str
    state: Literal["ok", "not_permitted", "error"]
    detail: ShortText = ""


class AnalyticsOverview(Window):
    """What the caller may see, in one response: each section is present only with its permission; the others say not_permitted."""
    sections: list[OverviewSection]
    alerts: AlertAnalytics | None = None
    cases: CaseAnalytics | None = None
    vulnerabilities: VulnerabilityAnalytics | None = None
    assets: AssetAnalytics | None = None
    soar: SoarAnalytics | None = None
    posture: PostureHistory | None = None


class EmailAnalytics(Window):
    events: int
    trend: list[TrendBucket]
    by_action: dict[str, int]
    authentication_failures: dict[str, int]
    top_sender_domains: dict[str, int]
    investigations_by_status: dict[str, int]
    dmarc_messages: int
    dmarc_failing: int
    domains_by_policy: dict[str, int]


class BrandAnalytics(Window):
    findings: int
    trend: list[TrendBucket]
    by_severity: dict[str, int]
    by_status: dict[str, int]
    by_source: dict[str, int]
    watch_subjects_active: int
    monitoring_runs_by_outcome: dict[str, int]


class CniiAnalytics(Window):
    monitored_assets: int
    assets_by_sector: dict[str, int]
    checks: int
    trend: list[TrendBucket]
    by_outcome: dict[str, int]
    availability_percent: float | None = Field(default=None, description="up divided by up, degraded and down checks; not_run checks are excluded. Absent when no check ran.")
    median_latency_ms: float | None = None
