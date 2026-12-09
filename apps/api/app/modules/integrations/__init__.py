"""Integrations: one status view over the three source types of an organization, and API connector management.

  * agent:  Wazuh agents (server-controlled enrollment, group mappings, scheduled inventory sync). Reused, not rebuilt.
  * syslog: registered network senders received by the Wazuh manager (verified by NovrSOC). Reused, not rebuilt.
  * api:    vendor API connectors (integration_connectors). Implemented: Microsoft Graph (Defender for Office 365
            alerts) and Google Workspace (Gmail log events). Cisco products are listed as NOT IMPLEMENTED: no Cisco API
            client exists in this release, and none is claimed to work.

Separate execution permissions: syslog is received by the Wazuh manager (Server 1); API collection runs in the
`connector-worker` service (the only process holding provider secrets, egress to the providers only); VMS scanning runs
in the VMS workers. The API process holds no provider secret: test connection asks the connector worker through the
database (status 'pending_consent' -> the worker verifies on its next cycle) unless the API host has the secret too.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, require
from app.connectors import email_providers as ep
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.mssp import (ConnectorCreate, ConnectorTestResult, IntegrationItem, IntegrationList,
                                       IntegrationProvider)

MODULE = ModuleInfo(name="integrations", workstream="A", prefix="/api/v1/integrations",
                    summary="Integrations: agent, syslog and vendor API sources, their status and API connectors")
router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"], responses=ERRORS)

IMPLEMENTED = {"microsoft_graph", "google_workspace"}
LABELS = {"microsoft_graph": "Microsoft 365 (Microsoft Graph: Defender for Office 365 alerts)",
          "google_workspace": "Google Workspace (Gmail log events)",
          "cisco_umbrella": "Cisco Umbrella", "cisco_duo": "Cisco Duo", "cisco_meraki": "Cisco Meraki",
          "cisco_secure_endpoint": "Cisco Secure Endpoint"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def providers(settings: Settings) -> list[IntegrationProvider]:
    out = [
        IntegrationProvider(provider="wazuh_agent", type="agent", label="NovrAgent (Wazuh agent)", implemented=True,
                            detail="Server-controlled enrollment: installer tickets bound to the organization, its own agent group.",
                            setup=["Organization > Integrations > provision the agent group",
                                   "Issue an installer command (expiry, endpoint limit, revocable)",
                                   "Run it on the endpoint; it appears under Endpoints and in the VMS managed-endpoint scope"]),
        IntegrationProvider(provider="syslog", type="syslog", label="Syslog forwarding", implemented=True,
                            detail="Devices send syslog to the NovrSIEM collector; NovrSOC verifies each registered sender.",
                            setup=[f"Send syslog to {settings.syslog_collector_address or '<collector address>'}:"
                                   f"{settings.syslog_collector_port}",
                                   "Register the sender (its address as the collector sees it) with the authorization reference",
                                   "A NovrSOC administrator verifies it; events from unregistered senders are quarantined"]),
    ]
    for prov in ("microsoft_graph", "google_workspace"):
        miss = ep.missing(settings, prov)
        out.append(IntegrationProvider(
            provider=prov, type="api", label=LABELS[prov], implemented=True,
            detail=("Ready: NovrSOC's application credentials are installed." if not miss else
                    f"Implemented, but the platform credentials are not installed ({', '.join(miss)})."),
            setup=(["A Global Administrator of the customer's tenant grants admin consent to the NovrSOC app "
                    "(application permission SecurityAlert.Read.All only; no mailbox access)",
                    "Record the tenant id (or verified domain) here", "Test connection"] if prov == "microsoft_graph" else
                   ["The customer's Workspace super admin authorizes the NovrSOC service account client id for "
                    "https://www.googleapis.com/auth/admin.reports.audit.readonly (domain-wide delegation)",
                    "Record the admin address the service account acts as", "Test connection"])))
    for prov in ("cisco_umbrella", "cisco_duo", "cisco_meraki", "cisco_secure_endpoint"):
        out.append(IntegrationProvider(provider=prov, type="api", label=LABELS[prov], implemented=False,
                                       detail="Not implemented in this release: no Cisco API client exists. Use syslog forwarding "
                                              "from the Cisco product meanwhile (Firepower guide available)."))
    return out


def _state(last: datetime | None, stale_after: timedelta) -> str:
    if last is None:
        return "pending"
    return "connected" if last > _now() - stale_after else "stale"


def integration_items(conn: Connection, settings: Settings, org_id: uuid.UUID, org_name: str) -> list[IntegrationItem]:
    """Every source of the active organization (RLS), with honest states."""
    items: list[IntegrationItem] = []
    groups = conn.execute(text("SELECT count(*) FROM novrsoc.wazuh_group_mappings")).scalar()
    agents = conn.execute(text("""SELECT count(*) AS n, max(a.last_seen_at) AS last FROM novrsoc.assets a
                                  WHERE a.status <> 'retired' AND EXISTS (SELECT 1 FROM novrsoc.asset_identifiers i
                                  WHERE i.asset_id = a.id AND i.kind = 'wazuh_agent')""")).one()
    last_alert = conn.execute(text("""SELECT max(received_at) AS last_at, count(*) FILTER (WHERE received_at > now() - interval '24 hours') AS n
                                      FROM novrsoc.alerts WHERE source = 'wazuh' AND agent_id NOT IN ('000', '')""")).one()
    sync = conn.execute(text("""SELECT outcome, finished_at, detail FROM novrsoc.asset_sync_runs ORDER BY started_at DESC LIMIT 1""")).first()
    status = "unconfigured" if not groups else _state(last_alert.last_at, timedelta(hours=24))
    items.append(IntegrationItem(id="wazuh-agents", type="agent", provider="wazuh_agent", name="NovrAgent endpoints", organization=org_name,
                                 status=status, auth_state="enrollment tickets" if settings.enrollment_mode == "manager_api" else "manual",
                                 configuration=f"{groups} agent group(s) mapped; {agents.n} endpoint(s) in the inventory",
                                 last_success_at=last_alert.last_at, data_received=last_alert.n,
                                 error=(sync.detail[:300] if sync is not None and sync.outcome != "completed" else "")))
    for r in conn.execute(text("""SELECT id, name, kind, vendor, device_type, enabled, verified_at, event_count, last_event_at, retired_at
                                  FROM novrsoc.log_sources WHERE retired_at IS NULL ORDER BY name""")):
        st = ("disconnected" if not r.enabled else "pending" if r.verified_at is None else _state(r.last_event_at, timedelta(hours=24)))
        items.append(IntegrationItem(id=str(r.id), type="syslog", provider=r.vendor or r.device_type, name=r.name, organization=org_name,
                                     status=st, auth_state="verified sender" if r.verified_at else "awaiting NovrSOC verification",
                                     configuration=f"{r.kind}, {r.device_type}", last_success_at=r.last_event_at,
                                     data_received=r.event_count))
    for r in conn.execute(text("SELECT * FROM novrsoc.integration_connectors WHERE disconnected_at IS NULL ORDER BY created_at")):
        st = {"pending_consent": "pending", "connected": "connected", "error": "error", "disconnected": "disconnected",
              "not_supported": "not_supported"}[r.status]
        if st == "connected" and r.last_success_at and r.last_success_at < _now() - timedelta(minutes=settings.connector_interval_minutes * 4):
            st = "stale"
        items.append(IntegrationItem(id=str(r.id), type="api", provider=r.provider, name=r.display_name, organization=org_name, status=st,
                                     auth_state=r.auth_state, configuration=f"tenant {r.external_tenant_id}",
                                     last_success_at=r.last_success_at, data_received=r.records_received, error=r.last_error,
                                     can_test=r.provider in IMPLEMENTED, can_disconnect=True))
    return items


def _org_name(conn: Connection, org_id: uuid.UUID) -> str:
    return conn.execute(text("SELECT coalesce(nullif(brand_display_name, ''), name) FROM novrsoc.organizations WHERE id = :o"),
                        {"o": org_id}).scalar() or ""


@router.get("", response_model=IntegrationList, summary="Every source of the organization: agents, syslog senders, API connectors")
def list_integrations(p: Principal = Depends(require("org:read")), conn: Connection = Depends(request_connection),
                      settings: Settings = Depends(get_settings)) -> IntegrationList:
    return IntegrationList(items=integration_items(conn, settings, p.org_id, _org_name(conn, p.org_id)), providers=providers(settings))


@router.post("/connectors", response_model=IntegrationItem, status_code=201, summary="Add an API connector (NovrSOC operators)")
def create_connector(body: ConnectorCreate, request: Request, p: Principal = Depends(require("endpoints:manage")),
                     conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> IntegrationItem:
    if body.provider not in IMPLEMENTED:
        raise ApiError(422, "not_implemented", f"{LABELS[body.provider]} is not implemented in this release; use syslog forwarding")
    if body.provider == "google_workspace" and "@" not in body.external_tenant_id:
        raise ApiError(422, "validation_error", "Google Workspace needs the admin address the service account acts as")
    try:
        with conn.begin_nested():
            r = conn.execute(text("""INSERT INTO novrsoc.integration_connectors (org_id, provider, display_name, external_tenant_id,
                                                                                 created_by, created_label)
                                     VALUES (:o, :p, :n, :t, :u, :l) RETURNING id"""),
                             {"o": p.org_id, "p": body.provider, "n": body.display_name, "t": body.external_tenant_id.strip().lower(),
                              "u": p.user_id, "l": p.email}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "This connector already exists for the organization") from None
    audit.record("CONNECTOR_CREATED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="connector",
                 resource_id=str(r.id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"provider": body.provider, "tenant": body.external_tenant_id})
    return next(i for i in integration_items(conn, settings, p.org_id, _org_name(conn, p.org_id)) if i.id == str(r.id))


def _connector(conn: Connection, cid: uuid.UUID):
    r = conn.execute(text("SELECT * FROM novrsoc.integration_connectors WHERE id = :i"), {"i": cid}).first()
    if r is None:
        raise not_found("Connector not found")
    return r


def test_connector(conn: Connection, settings: Settings, r) -> ConnectorTestResult:
    """Verify the connector with the provider (where this process holds the platform credentials)."""
    conn.execute(text("UPDATE novrsoc.integration_connectors SET last_attempt_at = now() WHERE id = :i"), {"i": r.id})
    try:
        detail = ep.verify(settings, r.provider, r.external_tenant_id)
        conn.execute(text("""UPDATE novrsoc.integration_connectors SET status = 'connected', auth_state = 'authenticated', last_error = ''
                             WHERE id = :i"""), {"i": r.id})
        return ConnectorTestResult(ok=True, status="connected", detail=detail, tested_at=_now())
    except ep.ConnectorNotConfigured as e:
        return ConnectorTestResult(ok=False, status="unconfigured", detail=str(e), tested_at=_now())
    except (ep.ConnectorAuthError, ep.ConnectorPermissionError) as e:
        conn.execute(text("""UPDATE novrsoc.integration_connectors SET status = 'error', auth_state = 'refused', last_error = :e
                             WHERE id = :i"""), {"i": r.id, "e": str(e)[:500]})
        return ConnectorTestResult(ok=False, status="error", detail=str(e), tested_at=_now())
    except Exception as e:     # network: never a stored success
        conn.execute(text("UPDATE novrsoc.integration_connectors SET last_error = :e WHERE id = :i"),
                     {"i": r.id, "e": f"{type(e).__name__}"[:500]})
        return ConnectorTestResult(ok=False, status="error", detail=f"The provider could not be reached ({type(e).__name__})",
                                   tested_at=_now())


@router.post("/connectors/{cid}/test", response_model=ConnectorTestResult, summary="Test an API connector against the provider")
def test(cid: uuid.UUID, request: Request, p: Principal = Depends(require("endpoints:manage")), conn: Connection = Depends(request_connection),
         settings: Settings = Depends(get_settings)) -> ConnectorTestResult:
    r = _connector(conn, cid)
    if r.disconnected_at is not None:
        raise ApiError(409, "conflict", "The connector is disconnected")
    res = test_connector(conn, settings, r)
    audit.record("CONNECTOR_TESTED", "success" if res.ok else "failure", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="connector", resource_id=str(cid), request_id=request.state.request_id, ip=client_ip(request),
                 details={"status": res.status})
    return res


@router.post("/connectors/{cid}/disconnect", response_model=IntegrationList, summary="Disconnect an API connector (stops collection)")
def disconnect(cid: uuid.UUID, request: Request, p: Principal = Depends(require("endpoints:manage")),
               conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> IntegrationList:
    r = _connector(conn, cid)
    conn.execute(text("""UPDATE novrsoc.integration_connectors SET status = 'disconnected', auth_state = 'revoked',
                         disconnected_at = now() WHERE id = :i"""), {"i": r.id})
    audit.record("CONNECTOR_DISCONNECTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="connector",
                 resource_id=str(cid), request_id=request.state.request_id, ip=client_ip(request), details={"provider": r.provider})
    return list_integrations(p, conn, settings)
