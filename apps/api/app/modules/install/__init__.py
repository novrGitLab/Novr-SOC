"""NovrAgent installation and SERVER-CONTROLLED enrollment (PUBLIC: the endpoint being onboarded has no session).

An organization administrator issues an enrollment ticket in the portal (POST /api/v1/onboarding/installer): bound to
the organization and an operating system, valid for a limited time, admitting a limited number of endpoints, revocable.
  GET  /novragent.{sh,ps1}?t=<ticket>  the installer script. It names the agent address and the ticket; no password.
  POST /enroll                          the installer on the endpoint presents the ticket; NovrSOC registers the agent on
                                        the NovrSIEM manager itself, in the organization's provisioned group (as its only
                                        group), and returns the agent key once. The manager does not accept
                                        self-enrollment, so no shared password or guessed group name can place an agent
                                        in an organization.
Both answer only at the organization's own portal (else the platform address), only while the organization is active,
and are rate limited per client address. Every download and enrollment is audited.
"""
from __future__ import annotations

from pathlib import Path as FilePath

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app import portal as portals
from app.audit import service as audit
from app.auth.deps import client_ip
from app.connectors import registry
from app.connectors.base import ConnectorError
from app.connectors.enrollment import EnrollmentRejected
from app.core.config import Settings, get_settings
from app.core.errors import ApiError
from app.core.ratelimit import limited
from app.core.security import sha256
from app.db.session import request_connection, set_context
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.portal import AgentEnrollmentRequest, AgentEnrollmentResult, DeviceInstallerRequest

MODULE = ModuleInfo(name="install", workstream="C", prefix="/api/v1/install",
                    summary="NovrAgent installer downloads and server-controlled enrollment (organization-bound tickets)")
router = APIRouter(prefix="/api/v1/install", tags=["install"], responses=ERRORS)

_GONE = "This installation link is not valid or has expired. Generate a new one in your portal."


def _ticket(conn: Connection, request: Request, settings: Settings, token: str, *, lock: bool = False):
    """(ticket row, organization row) of a valid ticket presented at the organization's own address; ApiError(404) else."""
    gone = ApiError(404, "not_found", _GONE)
    if not portals.TICKET.match(token):
        raise gone
    org_id = conn.execute(text("SELECT novrsoc.enrollment_ticket_org(:h)"), {"h": sha256(token)}).scalar()
    if org_id is None:
        raise gone
    set_context(conn, org_id=org_id)
    t = conn.execute(text("SELECT * FROM novrsoc.agent_enrollment_tickets WHERE token_hash = :h" + (" FOR UPDATE" if lock else "")),  # nosec B608  # fixed ' FOR UPDATE' suffix toggled by a bool; token hash bound
                     {"h": sha256(token)}).one()
    org = conn.execute(text("SELECT id, slug::text AS slug, name, brand_display_name, portal_subdomain::text AS sub, portal_enabled, "
                            "status, kind FROM novrsoc.organizations WHERE id = :o"), {"o": org_id}).one()
    if t.revoked_at is not None or conn.execute(text("SELECT clock_timestamp() >= :expires"), {"expires": t.expires_at}).scalar():
        raise gone
    if org.status != "active" or org.kind != "client" or t.uses >= t.max_uses:
        raise gone
    here = portals.resolve(conn, request, settings)
    if org.portal_enabled and settings.portal_base_domain:
        if not (here.kind == "tenant" and here.org_id == org.id):
            raise gone
    elif here.kind != "platform":
        raise gone
    return t, org


def _group(conn: Connection) -> str | None:
    return conn.execute(text("SELECT group_name FROM novrsoc.wazuh_group_mappings WHERE provisioned")).scalar()


@router.get("/device", response_class=Response, summary="Device enrollment download page")
def device_page() -> Response:
    return Response(FilePath(__file__).with_name("device.html").read_bytes(), media_type="text/html",
                    headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                             "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
                                                        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})


@router.get("/device.js", response_class=Response, include_in_schema=False)
def device_page_script() -> Response:
    return Response(FilePath(__file__).with_name("device.js").read_bytes(), media_type="text/javascript",
                    headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache"})


@router.post("/device/download", response_class=Response, dependencies=[Depends(limited("installer"))])
def device_download(body: DeviceInstallerRequest, request: Request, conn: Connection = Depends(request_connection),
                    settings: Settings = Depends(get_settings)) -> Response:
    ticket, org = _ticket(conn, request, settings, body.ticket)
    if ticket.os != "any":
        raise ApiError(404, "not_found", _GONE)
    return _installer_response(conn, request, settings, ticket, org, body.ticket, body.os)


_NOVRVMS_DIR = FilePath(__file__).with_name("novrvms")
_NOVRVMS_FILES = {"novrvms_agent.py": "text/x-python", "install-linux.sh": "text/x-shellscript", "uninstall-linux.sh": "text/x-shellscript",
                  "install-windows.ps1": "text/plain", "uninstall-windows.ps1": "text/plain", "novragent-supervisor.sh": "text/x-shellscript",
                  "novragent-supervisor.ps1": "text/plain"}


def _agent_bytes(name: str) -> bytes:
    """The served bytes. Line endings are normalised to LF so a checkout made on Windows cannot hand a Linux endpoint a script with CRLF
    (which `sh` refuses); the manifest hashes exactly these bytes."""
    return (_NOVRVMS_DIR / name).read_bytes().replace(b"\r\n", b"\n")


@router.get("/novrvms/manifest", summary="NovrVMS agent and NovrAgent supervisor package files with their SHA-256 (public, integrity-listed)",
            dependencies=[Depends(limited("installer"))])
def novrvms_manifest() -> JSONResponse:
    import hashlib
    files = {}
    for name in sorted(_NOVRVMS_FILES):
        data = _agent_bytes(name)
        files[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    return JSONResponse({"files": files}, headers={"Cache-Control": "no-store"})


@router.get("/novrvms/{name}", response_class=Response, summary="Download one NovrVMS agent package file (public; verify it against the manifest)",
            dependencies=[Depends(limited("installer"))])
def novrvms_file(name: str = Path(..., pattern=r"^[A-Za-z0-9._-]{3,60}$")) -> Response:
    if name not in _NOVRVMS_FILES:
        raise ApiError(404, "not_found", "No such agent file")
    return Response(_agent_bytes(name), media_type=_NOVRVMS_FILES[name],
                    headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff"})


@router.get("/{script}", summary="Download the organization's NovrAgent installer (link from the portal's onboarding page)",
            response_class=Response, responses={200: {"content": {"text/plain": {}}}}, dependencies=[Depends(limited("installer"))])
def download(request: Request, script: str = Path(..., pattern=r"^novragent\.(sh|ps1)$"),
             t: str = Query(..., min_length=30, max_length=80), conn: Connection = Depends(request_connection),
             settings: Settings = Depends(get_settings)) -> Response:
    ticket, org = _ticket(conn, request, settings, t)
    if ticket.os == "any" or script.rsplit(".", 1)[1] != portals.OS_SCRIPT[ticket.os]:
        raise ApiError(404, "not_found", _GONE)
    return _installer_response(conn, request, settings, ticket, org, t, ticket.os)


def _installer_response(conn, request, settings, ticket, org, token, os_name) -> Response:
    script = f"novragent.{portals.OS_SCRIPT[os_name]}"
    version, why = portals.agent_compatibility(*_versions(settings))
    if _group(conn) is None or not settings.agent_manager_address or version is None or registry.enrollment(settings) is None:
        raise ApiError(409, "installer_unavailable", why or "The NovrAgent installer is not available for this organization now.")
    enroll_url = f"{portals.base_url(settings, org.sub, org.portal_enabled)}/api/v1/install/enroll"
    body = portals.install_script(os_name, org_name=org.brand_display_name or org.name, manager=settings.agent_manager_address,
                                  port=settings.agent_manager_port, version=version, enroll_url=enroll_url, ticket=token,
                                  expires=ticket.expires_at.isoformat(timespec="minutes"))
    audit.record("AGENT_INSTALLER_DOWNLOADED", "success", org_id=org.id, actor_type="system", actor_label="enrollment ticket",
                 resource_type="enrollment_ticket", resource_id=str(ticket.id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"os": os_name, "agent_version": version})
    return Response(body, media_type="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{script}"',
                             "X-Content-Type-Options": "nosniff"})


def _versions(settings: Settings) -> tuple[str | None, str]:
    return registry.manager_version(settings)[0], settings.agent_version


@router.post("/enroll", response_model=AgentEnrollmentResult, status_code=201, dependencies=[Depends(limited("enroll"))],
             summary="The installer registers this endpoint with an enrollment ticket; NovrSOC registers the agent on the manager")
def enroll(body: AgentEnrollmentRequest, request: Request, conn: Connection = Depends(request_connection),
           settings: Settings = Depends(get_settings)):
    ticket, org = _ticket(conn, request, settings, body.ticket, lock=True)
    if ticket.os not in ("any", body.os):
        raise ApiError(404, "not_found", _GONE)
    group, client = _group(conn), registry.enrollment(settings)
    if group is None or client is None:
        raise ApiError(409, "installer_unavailable", "Agent enrollment is not available for this organization now.")
    name = portals.agent_name(org.slug, body.hostname)
    try:
        client.ensure_group(group)
        agent_id = key = None
        for attempt, candidate in enumerate([name] + [f"{name[:120]}-{n}" for n in range(2, 5)]):
            try:
                agent_id, key = client.register(candidate)
                name = candidate
                break
            except EnrollmentRejected:
                if attempt == 3:
                    raise
        try:
            client.assign_only_group(agent_id, group)
        except ConnectorError:
            client.remove(agent_id)              # never leave an agent registered outside its organization's group
            raise
    except ConnectorError as e:
        audit.record("AGENT_ENROLLMENT_FAILED", "failure", org_id=org.id, actor_type="system", actor_label="enrollment ticket",
                     resource_type="enrollment_ticket", resource_id=str(ticket.id), request_id=request.state.request_id,
                     ip=client_ip(request), details={"reason": str(e)[:200]})
        raise ApiError(502, "enrollment_failed", "NovrSOC could not register this endpoint now. Try again later.") from None
    conn.execute(text("UPDATE novrsoc.agent_enrollment_tickets SET uses = uses + 1 WHERE id = :i"), {"i": ticket.id})
    conn.execute(text("""INSERT INTO novrsoc.agent_enrollments (org_id, ticket_id, agent_id, agent_name, group_name, hostname, os, source_ip)
                         VALUES (:o, :t, :a, :n, :g, :h, :os, CAST(:ip AS inet))"""),
                 {"o": org.id, "t": ticket.id, "a": agent_id, "n": name, "g": group, "h": body.hostname[:64], "os": body.os,
                  "ip": _ip(client_ip(request))})
    audit.record("AGENT_ENROLLED", "success", org_id=org.id, actor_type="system", actor_label="enrollment ticket", resource_type="agent",
                 resource_id=agent_id, request_id=request.state.request_id, ip=client_ip(request),
                 details={"name": name, "group": group, "ticket": str(ticket.id), "os": body.os})
    device_id = device_credential = None
    if body.device is not None:
        # NovrAgent: the endpoint's evidence is bound to ONE canonical asset (never to an asset the client names) and the Wazuh agent
        # just registered is recorded as a component of that asset. A failure here must not undo the registration above.
        from app.assets import components as device_registry
        d = body.device
        try:
            with conn.begin_nested():
                reg = device_registry.register_device(conn, hostname=body.hostname, os_name=body.os, source_ip=_ip(client_ip(request)), wazuh_agent_id=agent_id,
                                                      hardware_uuid=d.hardware_uuid, serial=d.serial, macs=d.macs, addresses=d.addresses,
                                                      platform=d.platform or body.os, architecture=d.architecture)
            device_id, device_credential = reg.device_id, reg.credential
            audit.record("NOVRAGENT_DEVICE_REGISTERED", "success", org_id=org.id, actor_type="system", actor_label="enrollment ticket",
                         resource_type="asset", resource_id=str(reg.asset_id), request_id=request.state.request_id, ip=client_ip(request),
                         details={"device_id": reg.device_id, "created_asset": reg.created_asset, "conflict": str(reg.conflict_id) if reg.conflict_id else None})
        except Exception:                                              # noqa: BLE001 - the vendor agent is enrolled; report the gap, never fake a device
            audit.record("NOVRAGENT_DEVICE_REGISTRATION_FAILED", "failure", org_id=org.id, actor_type="system", actor_label="enrollment ticket",
                         resource_type="enrollment_ticket", resource_id=str(ticket.id), request_id=request.state.request_id, ip=client_ip(request))
    return JSONResponse(AgentEnrollmentResult(agent_id=agent_id, name=name, key=key, device_id=device_id,
                                              device_credential=device_credential).model_dump(), status_code=201, headers={"Cache-Control": "no-store"})


def _ip(v: str | None) -> str | None:
    import ipaddress
    try:
        return str(ipaddress.ip_address(v)) if v else None
    except ValueError:
        return None
