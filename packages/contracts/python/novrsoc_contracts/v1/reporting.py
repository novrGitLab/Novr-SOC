"""Report scheduling and delivery contracts v1. Recipients are members of the schedule's own organization (the database refuses anyone else),
delivery is by email (a link to the report, never its content) or an in-app notification, and every attempt is recorded."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract, ShortText
from .governance import ReportType

Recurrence = Literal["daily", "weekly", "monthly"]
Channel = Literal["email", "in_app"]


class RecipientIn(Contract):
    user_id: uuid.UUID
    channel: Channel = "in_app"


class ScheduleCreate(Contract):
    name: Annotated[str, Field(min_length=3, max_length=120)]
    type: ReportType
    period_days: Annotated[int, Field(ge=1, le=366)] = 30
    format: Literal["json", "csv"] = "json"
    recurrence: Recurrence
    first_run_at: datetime | None = Field(default=None, description="Defaults to the next whole hour; must not be in the past")
    recipients: Annotated[list[RecipientIn], Field(max_length=25)] = []


class ScheduleUpdate(Contract):
    name: Annotated[str, Field(min_length=3, max_length=120)] | None = None
    enabled: bool | None = None
    recurrence: Recurrence | None = None
    period_days: Annotated[int, Field(ge=1, le=366)] | None = None
    format: Literal["json", "csv"] | None = None


class RecipientView(Contract):
    id: uuid.UUID
    user_id: uuid.UUID
    email: ShortText
    display_name: ShortText = ""
    channel: Channel


class ScheduleView(Contract):
    id: uuid.UUID
    name: ShortText
    type: str
    period_days: int
    format: str
    recurrence: Recurrence
    next_run_at: datetime
    enabled: bool
    created_label: str = ""
    last_run_at: datetime | None = None
    last_report_id: uuid.UUID | None = None
    last_status: Literal["never", "generated", "failed"]
    last_error: str = ""
    consecutive_failures: int = 0
    recipients: list[RecipientView]


class ScheduleList(Contract):
    items: list[ScheduleView]


class RecipientAdd(Contract):
    user_id: uuid.UUID
    channel: Channel = "in_app"


class MemberCandidate(Contract):
    user_id: uuid.UUID
    email: ShortText
    display_name: ShortText = ""
    role: ShortText


class MemberCandidateList(Contract):
    items: list[MemberCandidate]


class DeliveryView(Contract):
    id: uuid.UUID
    schedule_id: uuid.UUID | None = None
    report_id: uuid.UUID
    recipient_label: ShortText
    channel: Channel
    status: Literal["pending", "sent", "failed", "skipped"]
    attempts: int
    last_error: str = ""
    next_attempt_at: datetime
    created_at: datetime
    delivered_at: datetime | None = None


class DeliveryList(Contract):
    items: list[DeliveryView]
    by_status: dict[str, int]


class ChannelState(Contract):
    channel: Channel
    available: bool
    detail: ShortText = ""


class ChannelList(Contract):
    items: list[ChannelState]
