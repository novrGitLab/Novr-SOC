"""Private network contracts v1 (migration 0044): customer networks, address ranges, connectors and their activity.

Registering a network authorizes nothing. A range is `pending` until a platform administrator approves it, a connector moves
traffic only for approved ranges, and scanning authorization (VLM) is a separate decision. Machine-inbound models (the connector
enrolling and reporting) never carry an organization id: the API derives it from the ticket or the connector's identity.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field

from .common import Contract, MachineInbound, MachineOutbound

NetworkEnvironment = Literal["office", "data_centre", "cloud_vpc", "laboratory", "other"]
CidrStatus = Literal["pending", "approved", "rejected"]
ConnectorStatus = Literal["pending", "enrolled", "revoked"]
ConnectorState = Literal["pending", "online", "offline", "revoked"]
NetworkConnection = Literal["no_connector", "pending", "connected", "offline", "disabled"]
NetworkState = Literal["registered", "pending_enrollment", "enrolled", "provisioning", "ready", "degraded", "offline", "error", "removed"]
LanState = Literal["none", "passed", "failed"]
Cidr = Annotated[str, Field(min_length=7, max_length=18, description="IPv4 range in CIDR notation, e.g. 192.168.10.0/24")]
Text = Annotated[str, Field(max_length=500)]


class CidrView(Contract):
    id: uuid.UUID
    cidr: str
    status: CidrStatus
    note: str = ""
    decided_label: str = ""
    decided_at: datetime | None = None
    created_at: datetime
    routed: bool = Field(default=False, description="True when the access path for this approved range exists in the private network service")


class ConnectorView(Contract):
    id: uuid.UUID
    network_id: uuid.UUID
    name: str
    status: ConnectorStatus
    state: ConnectorState
    hostname: str = ""
    os: str = ""
    version: str = ""
    last_seen_at: datetime | None = None
    enrolled_at: datetime | None = None
    revoked_at: datetime | None = None
    advertised_routes: list[str] = []
    unapproved_routes: list[str] = Field(default=[], description="Ranges the connector advertises that are NOT approved; they carry no traffic")
    ticket_expires_at: datetime | None = Field(default=None, description="While not yet enrolled: when the enrollment command stops working")
    peer_joined: bool = Field(default=False, description="The connector's peer has joined the private network service")
    peer_connected: bool | None = Field(default=None, description="As last observed in the private network service; None until first observed")
    peer_checked_at: datetime | None = None
    routing_peer: bool = Field(default=False, description="This connector is configured as the routing peer for the network")
    lan_state: LanState = Field(default="none", description="The connector's own check that it can reach the verification host in the LAN")
    lan_detail: str = ""
    lan_checked_at: datetime | None = None


class NetworkSummary(Contract):
    id: uuid.UUID
    name: str
    description: str = ""
    environment: NetworkEnvironment
    status: Literal["active", "disabled"]
    connection: NetworkConnection
    cidrs_approved: int
    cidrs_pending: int
    connectors_online: int
    connectors_total: int
    last_seen_at: datetime | None = None
    created_at: datetime
    state: NetworkState = Field(default="registered", description="Operational state, derived from observations; `ready` needs a connected routing peer, configured access and a passed connectivity check")
    state_reason: str = Field(default="", description="Plain-language explanation of the state")
    routing_model: Literal["current", "legacy"] = "current"
    last_sync_at: datetime | None = None
    last_sync_error: str = ""
    verify_target: str | None = Field(default=None, description="The one LAN host (inside an approved range) the connector probes to prove the range is reachable")
    verify_port: int | None = None


class NetworkTotals(Contract):
    networks: int
    connected: int
    offline: int
    pending: int
    connectors: int
    connectors_online: int


class ServiceState(Contract):
    """Whether the private network service can provision connectors now (never claims more than it has verified)."""
    state: Literal["ready", "unconfigured", "unavailable"]
    detail: str = ""


class NetworkList(Contract):
    items: list[NetworkSummary]
    totals: NetworkTotals
    service: ServiceState


class NetworkDetail(Contract):
    network: NetworkSummary
    cidrs: list[CidrView]
    connectors: list[ConnectorView]
    service: ServiceState


class NetworkVerification(Contract):
    target: Annotated[str, Field(min_length=7, max_length=15, description="IPv4 address of one host inside an approved range of this network")]
    port: Annotated[int, Field(ge=1, le=65535, description="A TCP port that host listens on (the connector opens one connection, nothing more)")]


class NetworkCreate(Contract):
    name: Annotated[str, Field(min_length=3, max_length=120)]
    description: Text = ""
    environment: NetworkEnvironment
    cidrs: Annotated[list[Cidr], Field(min_length=1, max_length=16)]


class NetworkUpdate(Contract):
    name: Annotated[str, Field(min_length=3, max_length=120)] | None = None
    description: Text | None = None
    environment: NetworkEnvironment | None = None
    status: Literal["active", "disabled"] | None = None


class CidrCreate(Contract):
    cidr: Cidr
    note: Annotated[str, Field(max_length=300)] = ""


class CidrDecision(Contract):
    decision: Literal["approve", "reject"]
    note: Annotated[str, Field(max_length=300)] = ""


class NetworkConnectorCreate(Contract):
    name: Annotated[str, Field(min_length=1, max_length=120)]


class ConnectorInstall(Contract):
    """Returned once: the command contains the single-use enrollment ticket, which is never shown again."""
    connector: ConnectorView
    command: str
    expires_at: datetime
    notes: list[str]


class NetworkEventView(Contract):
    id: uuid.UUID
    connector_id: uuid.UUID | None = None
    kind: str
    actor_label: str = ""
    detail: str = ""
    created_at: datetime


class NetworkEventList(Contract):
    items: list[NetworkEventView]


class NetworkAssetView(Contract):
    asset_id: uuid.UUID
    name: str
    address: str
    kind: str = ""
    sources: list[str] = []
    cidr: str


class NetworkAssetList(Contract):
    items: list[NetworkAssetView]


class NetworkScanScope(Contract):
    """Read-only view of scanning authorization for this network. Registering or approving a range never grants it."""
    standing_authorization_active: bool
    scanning_authorized: bool = Field(description="True only when an explicit approved scope covers an approved range of this network")
    scopes: list[str] = Field(default=[], description="Approved scan scopes (as ranges) that overlap this network's approved ranges")
    connector_online: bool
    detail: str = ""


class ConnectorEnrollRequest(MachineInbound):
    """Sent by the installer on the connector host (public; the single-use ticket is the only key)."""
    ticket: Annotated[str, Field(min_length=30, max_length=80, pattern=r"^[A-Za-z0-9_-]+$")]
    hostname: Annotated[str, Field(min_length=1, max_length=64)]
    os: Annotated[str, Field(min_length=1, max_length=80)]
    version: Annotated[str, Field(min_length=1, max_length=40)]


class OverlayEnrollment(MachineOutbound):
    management_url: str
    peer_name: str = Field(description="The name this connector registers under in the private network service")
    setup_key: str = Field(description="One-time key; the installer uses it once and discards it")


class ConnectorEnrollResult(MachineOutbound):
    connector_id: uuid.UUID
    credential: str = Field(description="The connector's machine credential; returned once over TLS and never stored by NovrSOC in the clear")
    heartbeat_seconds: int
    overlay: OverlayEnrollment


class LanCheckReport(MachineInbound):
    """The connector's own TCP connection test to the verification host it was told to use (never any other address)."""
    target: Annotated[str, Field(min_length=7, max_length=15)]
    port: Annotated[int, Field(ge=1, le=65535)]
    ok: bool
    detail: Annotated[str, Field(max_length=120)] = ""


class ConnectorHeartbeat(MachineInbound):
    sequence: int = Field(ge=1, description="Strictly increasing; a repeated or older value is refused (replay protection)")
    version: Annotated[str, Field(min_length=1, max_length=40)]
    state: Literal["starting", "connected", "degraded", "stopping"]
    advertised_routes: Annotated[list[str], Field(max_length=64)] = []
    lan_check: LanCheckReport | None = None


class VerifyHost(MachineOutbound):
    target: str
    port: int


class ConnectorHeartbeatResult(MachineOutbound):
    desired_state: Literal["active", "revoked"]
    interval_seconds: int
    approved_routes: list[str]
    verify: VerifyHost | None = Field(default=None, description="The single LAN host to probe, always inside an approved range")
