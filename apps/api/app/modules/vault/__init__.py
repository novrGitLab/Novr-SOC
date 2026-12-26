"""Credential vault API: create, rotate and revoke tenant-scoped credentials. Secrets are WRITE-ONLY.

Who may manage: a holder of vms:scope (scan credentials) or service_identities:manage (connector credentials), in the
active organization only (RLS). No route returns a secret, a ciphertext or a nonce. Every create, rotation, revocation
and (in the VMS worker route) every use is audited without the secret.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from app import vault
from app.audit import service as audit
from app.auth.deps import Principal, client_ip, current_principal
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, forbidden, not_found
from app.db.session import request_connection
from app.modules import ModuleInfo
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.mssp import CredentialCreate, CredentialList, CredentialRotate, CredentialView

MODULE = ModuleInfo(name="vault", workstream="B", prefix="/api/v1/vault",
                    summary="Credential vault: write-only, tenant-scoped scan and connector credentials")
router = APIRouter(prefix="/api/v1/vault", tags=["vault"], responses=ERRORS)

PERMISSION = {"vms_scan": "vms:scope", "connector": "service_identities:manage"}
KINDS = {"vms_scan": {"ssh_password", "ssh_key", "smb", "esxi", "snmp", "snmp_v3"}, "connector": {"api_key", "oauth_client"}}
SNMP_V3_KEYS = {"auth_password", "auth_algorithm", "privacy_password", "privacy_algorithm"}
_COLS = """id, purpose, kind, name, username, fingerprint, version, created_label, created_at, rotated_at, last_used_at, use_count,
           revoked_at"""


def _view(r) -> CredentialView:
    return CredentialView(id=r.id, purpose=r.purpose, kind=r.kind, name=r.name, username=r.username, fingerprint=r.fingerprint,
                          version=r.version, created_label=r.created_label, created_at=r.created_at, rotated_at=r.rotated_at,
                          last_used_at=r.last_used_at, use_count=r.use_count, revoked_at=r.revoked_at)


def _may(p: Principal, purpose: str) -> None:
    if not p.has(PERMISSION[purpose]):
        raise forbidden("Insufficient permissions", {"required": PERMISSION[purpose]})


def _audit(p: Principal, request: Request, action: str, rid: str, details: dict) -> None:
    audit.record(action, "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vault_credential",
                 resource_id=rid, request_id=request.state.request_id, ip=client_ip(request), details=details)


def _require_vault(settings: Settings) -> None:
    ok, why = vault.ready(settings)
    if not ok:
        raise ApiError(503, "integration_unconfigured", why)


@router.get("/credentials", response_model=CredentialList, summary="Credentials of the organization (metadata only, never secrets)")
def list_credentials(p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection),
                     settings: Settings = Depends(get_settings)) -> CredentialList:
    purposes = [k for k, perm in PERMISSION.items() if p.has(perm)]
    if not purposes:
        raise forbidden("Insufficient permissions", {"required": " or ".join(PERMISSION.values())})
    rows = conn.execute(text(f"SELECT {_COLS} FROM novrsoc.credential_vault WHERE purpose = ANY(:p) ORDER BY revoked_at NULLS FIRST, name"),  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
                        {"p": purposes}).all()
    ok, why = vault.ready(settings)
    return CredentialList(items=[_view(r) for r in rows], vault="ready" if ok else "unconfigured", detail=why)


@router.post("/credentials", response_model=CredentialView, status_code=201, summary="Store a credential (the secret is never returned)")
def create_credential(body: CredentialCreate, request: Request, p: Principal = Depends(current_principal),
                      conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> CredentialView:
    _may(p, body.purpose)
    _require_vault(settings)
    if body.kind not in KINDS[body.purpose]:
        raise ApiError(422, "validation_error", f"A {body.purpose} credential is one of: {', '.join(sorted(KINDS[body.purpose]))}")
    if body.kind in ("ssh_password", "ssh_key", "smb", "esxi", "snmp_v3") and not body.username.strip():
        raise ApiError(422, "validation_error", "This credential kind needs a username (use a least-privilege scan account)")
    if body.kind == "snmp_v3":
        _check_snmp_v3(body.secret)
    cid = uuid.uuid4()
    sealed = vault.seal(settings, p.org_id, cid, body.purpose, 1, body.secret)
    try:
        with conn.begin_nested():
            r = conn.execute(text(f"""INSERT INTO novrsoc.credential_vault (id, org_id, purpose, kind, name, username, key_id, nonce, ciphertext,
                                                                           envelope, wrapped_dek, dek_nonce, fingerprint, created_by, created_label)
                                      VALUES (:i, :o, :p, :k, :n, :u, :kid, :nonce, :ct, true, :wd, :dn, :fp, :by, :lbl) RETURNING {_COLS}"""),  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
                             {"i": cid, "o": p.org_id, "p": body.purpose, "k": body.kind, "n": body.name, "u": body.username.strip(),
                              "kid": settings.vault_key_id, "nonce": sealed["nonce"], "ct": sealed["ciphertext"], "wd": sealed["wrapped_dek"],
                              "dn": sealed["dek_nonce"], "fp": vault.fingerprint(settings, body.secret), "by": p.user_id, "lbl": p.email}).one()
    except IntegrityError:
        raise ApiError(409, "conflict", "A credential with this name already exists") from None
    _audit(p, request, "VAULT_CREDENTIAL_CREATED", str(cid), {"purpose": body.purpose, "kind": body.kind, "name": body.name})
    return _view(r)


def _check_snmp_v3(secret: str) -> None:
    """SNMPv3 secrets are one JSON object: auth_password, auth_algorithm (md5|sha1), privacy_password, privacy_algorithm (aes|des)."""
    import json
    try:
        d = json.loads(secret)
    except ValueError:
        d = None
    if not isinstance(d, dict) or set(d) != SNMP_V3_KEYS or not all(isinstance(v, str) and v for v in d.values()) \
            or d["auth_algorithm"] not in ("md5", "sha1") or d["privacy_algorithm"] not in ("aes", "des"):
        raise ApiError(422, "validation_error", "An SNMPv3 secret is a JSON object with auth_password, auth_algorithm (md5|sha1), "
                                                "privacy_password and privacy_algorithm (aes|des)")


def _get(conn: Connection, cred_id: uuid.UUID):
    r = conn.execute(text("SELECT * FROM novrsoc.credential_vault WHERE id = :i"), {"i": cred_id}).first()
    if r is None:
        raise not_found("Credential not found")
    return r


@router.post("/credentials/{cred_id}/rotate", response_model=CredentialView, summary="Replace the secret (new version)")
def rotate_credential(cred_id: uuid.UUID, body: CredentialRotate, request: Request, p: Principal = Depends(current_principal),
                      conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> CredentialView:
    cur = _get(conn, cred_id)
    _may(p, cur.purpose)
    _require_vault(settings)
    if cur.revoked_at is not None:
        raise ApiError(409, "conflict", "A revoked credential cannot be rotated; create a new one")
    version = cur.version + 1
    if cur.kind == "snmp_v3":
        _check_snmp_v3(body.secret)
    sealed = vault.seal(settings, p.org_id, cur.id, cur.purpose, version, body.secret)
    r = conn.execute(text(f"""UPDATE novrsoc.credential_vault SET nonce = :nonce, ciphertext = :ct, envelope = true, wrapped_dek = :wd, dek_nonce = :dn,
                                version = :v, key_id = :kid, fingerprint = :fp, rotated_at = now(), username = coalesce(:u, username)
                              WHERE id = :i RETURNING {_COLS}"""),  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
                     {"nonce": sealed["nonce"], "ct": sealed["ciphertext"], "wd": sealed["wrapped_dek"], "dn": sealed["dek_nonce"], "v": version,
                      "kid": settings.vault_key_id, "fp": vault.fingerprint(settings, body.secret),
                      "u": body.username.strip() if body.username is not None else None, "i": cur.id}).one()
    _audit(p, request, "VAULT_CREDENTIAL_ROTATED", str(cur.id), {"version": version})
    return _view(r)


@router.post("/credentials/{cred_id}/revoke", response_model=CredentialView, summary="Revoke a credential (it can no longer be used)")
def revoke_credential(cred_id: uuid.UUID, request: Request, p: Principal = Depends(current_principal),
                      conn: Connection = Depends(request_connection)) -> CredentialView:
    cur = _get(conn, cred_id)
    _may(p, cur.purpose)
    if cur.revoked_at is not None:
        raise ApiError(409, "conflict", "The credential is already revoked")
    queued = conn.execute(text("SELECT count(*) FROM novrsoc.vms_scan_jobs WHERE credential_id = :i AND state IN ('queued', 'running')"),
                          {"i": cur.id}).scalar()
    if queued:
        raise ApiError(409, "conflict", f"{queued} queued or running scan(s) use this credential; cancel them first")
    # The ciphertext is overwritten: a revoked credential is unrecoverable, its metadata stays for the audit trail.
    r = conn.execute(text(f"""UPDATE novrsoc.credential_vault SET revoked_at = now(), ciphertext = '\\x00'::bytea, nonce = '\\x00'::bytea
                              WHERE id = :i RETURNING {_COLS}"""), {"i": cur.id}).one()  # nosec B608  # interpolates the module constant(s) _COLS only; values bound
    _audit(p, request, "VAULT_CREDENTIAL_REVOKED", str(cur.id), {"purpose": cur.purpose})
    return _view(r)
