"""NovrAgent: device heartbeat, vendor-agent components, per-dimension coverage, Greenbone controllers and identity conflicts."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract

LocalState = Literal["not_installed", "installed", "running", "stopped", "failed", "unsupported", "removed"]
ComponentName = Literal["novragent", "wazuh", "greenbone_agent", "novrvms"]


class ComponentReport(Contract):
    """What the supervisor observes locally about a vendor agent it manages. It is evidence about the host, not about the manager."""
    component: Literal["wazuh", "greenbone_agent", "novrvms"]
    state: LocalState
    version: Annotated[str, Field(max_length=80)] = ""
    error_code: Annotated[str, Field(max_length=60, pattern=r"^[a-z0-9_]*$")] = ""


class InterfaceReport(Contract):
    name: Annotated[str, Field(max_length=80)] = ""
    mac: Annotated[str | None, Field(default=None, max_length=17)] = None
    addresses: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=16)] = []


class NovragentHeartbeat(Contract):
    """Sent by the NovrAgent supervisor about once a minute, authenticated by its device credential (bearer)."""
    version: Annotated[str, Field(max_length=80)] = ""
    components: Annotated[list[ComponentReport], Field(max_length=6)] = []
    interfaces: Annotated[list[InterfaceReport], Field(max_length=32)] = []


class NovragentHeartbeatAck(Contract):
    accepted: bool
    server_time: datetime


class ComponentView(Contract):
    id: uuid.UUID
    component: ComponentName
    status: str
    external_id: str | None
    manager_ref: str
    version: str
    platform: str
    architecture: str
    last_seen_at: datetime | None
    last_report_at: datetime | None
    last_error_code: str


class AddressView(Contract):
    address: str
    family: int
    interface_name: str
    mac: str | None
    source: str
    first_seen_at: datetime
    last_seen_at: datetime
    active: bool


class DimensionView(Contract):
    state: str
    reason: str
    last_evidence_at: datetime | None
    vendor_maturity: str | None


class AssetCoverageView(Contract):
    asset_id: uuid.UUID
    overall: Literal["full", "partial", "attention", "none"]
    missing: list[str]
    wazuh: DimensionView
    greenbone_agent: DimensionView
    network: DimensionView
    components: list[ComponentView]
    addresses: list[AddressView]
    open_identity_conflicts: int


class ControllerCreate(Contract):
    name: Annotated[str, Field(min_length=1, max_length=120)]
    endpoint_url: Annotated[str, Field(max_length=300, pattern=r"^https://[^/@?# ]+(:[0-9]{1,5})?(/.*)?$")]
    cert_sha256: Annotated[str | None, Field(default=None, pattern=r"^[0-9a-f]{64}$")] = None
    gmp_credential_ref: Annotated[str, Field(max_length=200)] = ""
    product_version: Annotated[str, Field(max_length=80)] = ""


class ControllerView(Contract):
    id: uuid.UUID
    name: str
    endpoint_url: str
    cert_sha256: str | None
    gmp_credential_ref: str
    product_version: str
    enabled: bool
    last_checked_at: datetime | None
    last_state: str


class ControllerEnable(Contract):
    enabled: bool


class IdentityConflictView(Contract):
    id: uuid.UUID
    reason: str
    source: str
    candidate_asset_ids: list[uuid.UUID]
    status: Literal["open", "resolved", "dismissed"]
    created_at: datetime
    resolved_at: datetime | None
    resolution_note: str


class IdentityConflictResolve(Contract):
    status: Literal["resolved", "dismissed"]
    note: Annotated[str, Field(min_length=1, max_length=500)]


class IdentityConflictList(Contract):
    items: list[IdentityConflictView]


class ControllerAgentRecord(Contract):
    """One agent as the Greenbone Agent Controller reports it (GMP get_agents). The worker forwards it; NovrSOC links it to an asset."""
    controller_agent_uuid: Annotated[str, Field(min_length=1, max_length=64)]
    agent_id: Annotated[str, Field(min_length=1, max_length=200)]
    hostname: Annotated[str, Field(max_length=253)] = ""
    authorized: bool
    connected: bool
    connection_status: Annotated[str, Field(max_length=40)] = ""
    last_heartbeat: datetime | None = None
    ips: Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=16)] = []
    agent_version: Annotated[str, Field(max_length=80)] = ""
    operating_system: Annotated[str, Field(max_length=120)] = ""
    architecture: Annotated[str, Field(max_length=40)] = ""
    update_available: bool = False


class GreenboneSnapshot(Contract):
    controller_id: uuid.UUID
    state: Literal["reachable", "unreachable", "auth_failed", "error"]
    agents: Annotated[list[ControllerAgentRecord], Field(max_length=5000)] = []


class GreenboneSnapshotAck(Contract):
    updated: int
    linked: int
    awaiting_authorization: int
    unlinked: int
    conflicts_opened: int


class WorkerController(Contract):
    id: uuid.UUID
    name: str
    endpoint_url: str
    enabled: bool
