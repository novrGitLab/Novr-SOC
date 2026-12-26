"""Account security contracts v1: a person's own sessions, notification choices and security history. Everything here is scoped to the
signed-in user; nothing exposes another person's data."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import Field

from .common import Contract


class SessionView(Contract):
    id: uuid.UUID
    created_at: datetime
    expires_at: datetime
    current: bool = Field(description="True for the session making this request")


class SessionList(Contract):
    items: list[SessionView]
    note: str = Field(description="What a session record holds. Device and address are not recorded, so none is shown.")


class SessionsRevoked(Contract):
    revoked: int = Field(ge=0)


class NotificationPrefs(Contract):
    email_enabled: bool = True
    in_app_enabled: bool = True
    muted_kinds: Annotated[list[Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")]], Field(max_length=50)] = []


class SecurityEvent(Contract):
    occurred_at: datetime
    action: str
    outcome: str
    ip: str | None = None
    details: dict[str, object] = {}


class SecurityHistory(Contract):
    items: list[SecurityEvent]
    limit: int
