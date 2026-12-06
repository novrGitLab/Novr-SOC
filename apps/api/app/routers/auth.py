"""Authentication: login, logout, session info, accessible organizations."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app import portal as portals
from app.audit import service as audit
from app.auth import mfa
from app.auth.deps import Principal, client_ip, current_principal
from app.core import totp
from app.authz.org_resolution import Membership
from app.core.config import Settings, get_settings
from app.core.errors import ApiError
from app.core.ratelimit import limited
from app.core.security import hash_password, new_token, sha256, verify_password
from app.db.session import request_connection, set_context, transaction
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.platform import (LoginRequest, LoginResponse, MembershipSummary, MfaCodeRequest,
                                           MfaChallengeResponse, MfaDisableRequest, MfaEnrolmentStart, MfaRecoveryCodes,
                                           MfaStatus, MfaVerifyRequest, OrgList, OrgSummary, PasswordChangeRequest, SessionInfo,
                                           UserSummary)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"], responses=ERRORS)
orgs_router = APIRouter(prefix="/api/v1/orgs", tags=["organizations"], responses=ERRORS)

_INVALID = ApiError(401, "invalid_credentials", "Invalid email or password")


def _org(m: Membership) -> OrgSummary:
    return OrgSummary(id=m.org_id, slug=m.org_slug, name=m.org_name)


def session_info(p: Principal, conn: Connection) -> SessionInfo:
    active = next((m for m in p.memberships if m.org_id == p.org_id), None)
    if active is not None:
        active_org = _org(active)
    else:  # super_admin acting on an organization without a membership
        r = conn.execute(text("SELECT id, slug, name FROM novrsoc.organizations WHERE id = :id"), {"id": p.org_id}).one()
        active_org = OrgSummary(id=r.id, slug=str(r.slug), name=r.name)
    return SessionInfo(
        user=UserSummary(id=p.user_id, email=p.email, display_name=p.display_name), role=p.role,  # type: ignore[arg-type]
        home_org=_org(p.home), active_org=active_org, cross_org=p.cross_org, permissions=sorted(p.permissions),
        memberships=[MembershipSummary(org=_org(m), role=m.role, access_scope=m.access_scope)  # type: ignore[arg-type]
                     for m in p.memberships], password_change_required=p.password_change_required)


def _issue_session(conn: Connection, request: Request, response: Response, settings: Settings, user_id,
                   here) -> LoginResponse:
    """The ONLY place a session is created. Called after password sign-in (no MFA) or after a verified second factor."""
    from app.authz.org_resolution import load_memberships
    from app.authz.catalog import permissions_for
    set_context(conn, user_id=user_id)
    ms = load_memberships(conn)
    home = next((m for m in ms if m.access_scope == "home"), None)
    if home is None:
        raise ApiError(403, "no_home_org", "This account has no home organization")
    conn.execute(text("SELECT novrsoc.auth_record_login(:u, true, :m, :l)"),
                 {"u": user_id, "m": settings.login_max_failures, "l": settings.login_lockout_minutes})
    token, csrf = new_token(), new_token()
    conn.execute(text("SELECT novrsoc.auth_create_portal_session(:u, :t, :c, :ttl, :p)"),
                 {"u": user_id, "t": sha256(token), "c": sha256(csrf), "ttl": settings.session_ttl_minutes,
                  "p": here.org_id if here.kind == "tenant" else None})
    u = conn.execute(text("SELECT email, display_name, password_change_required FROM novrsoc.users WHERE id = :id"),
                     {"id": user_id}).one()
    p = Principal(user_id=user_id, email=str(u.email), display_name=u.display_name, role=home.role, home=home,
                  memberships=ms, org_id=home.org_id, cross_org=False, permissions=permissions_for(home.role),
                  password_change_required=bool(u.password_change_required))
    secure, max_age = settings.session_cookie_secure, settings.session_ttl_minutes * 60
    response.set_cookie(settings.session_cookie_name, token, max_age=max_age, httponly=True, secure=secure,
                        samesite="lax", path="/")
    response.set_cookie(settings.csrf_cookie_name, csrf, max_age=max_age, httponly=False, secure=secure,
                        samesite="strict", path="/")
    audit.record("LOGIN_SUCCEEDED", "success", org_id=home.org_id, actor_id=user_id, actor_label=str(u.email),
                 resource_type="session", request_id=request.state.request_id, ip=client_ip(request))
    return LoginResponse(session=session_info(p, conn), csrf_token=csrf)


def _start_mfa_challenge(conn: Connection, request: Request, settings: Settings, user_id, here, label: str) -> MfaChallengeResponse:
    """Password was correct and a second factor is enrolled: issue a single-use challenge. NO session is created here."""
    token, digest = mfa.new_challenge()
    conn.execute(text("SELECT novrsoc.auth_mfa_challenge_start(:u, :h, :p, now() + make_interval(secs => :s))"),
                 {"u": user_id, "h": digest, "p": here.org_id if here.kind == "tenant" else None,
                  "s": mfa.CHALLENGE_TTL_SECONDS})
    audit.record("LOGIN_MFA_CHALLENGED", "success", actor_id=user_id, actor_label=label, resource_type="session",
                 request_id=request.state.request_id, ip=client_ip(request))
    return MfaChallengeResponse(mfa_challenge_token=token)


@router.post("/login", response_model=LoginResponse | MfaChallengeResponse,
             summary="Sign in (sets an httpOnly session cookie, or returns a second-factor challenge and no session)",
             dependencies=[Depends(limited("login"))])
def login(body: LoginRequest, request: Request, response: Response, conn: Connection = Depends(request_connection),
          settings: Settings = Depends(get_settings)) -> LoginResponse | MfaChallengeResponse:
    email = body.email.strip().lower()
    here = portals.resolve(conn, request, settings)
    if here.kind == "unknown":
        audit.record("LOGIN_FAILED", "denied", actor_label=email, resource_type="session", request_id=request.state.request_id,
                     ip=client_ip(request), details={"reason": "unknown_portal", "host": here.host[:253]})
        raise ApiError(404, "portal_not_found", "There is no NovrSOC sign-in at this address")
    row = conn.execute(text("SELECT * FROM novrsoc.auth_user_for_login(:e)"), {"e": email}).first()
    ok = verify_password(body.password, row.password_hash if row else None)
    locked = bool(row and row.locked_until is not None and row.locked_until > datetime.now(timezone.utc))
    if not row or not ok or locked or row.status != "active":
        reason = "unknown_account" if not row else "locked" if locked else "disabled" if row.status != "active" else "bad_password"
        if row and not locked and row.status == "active":
            with transaction() as own:  # its own transaction: the failure counts even though this request fails
                own.execute(text("SELECT novrsoc.auth_record_login(:u, false, :m, :l)"),
                            {"u": row.user_id, "m": settings.login_max_failures, "l": settings.login_lockout_minutes})
        audit.record("LOGIN_FAILED", "denied", actor_id=row.user_id if row else None, actor_label=email,
                     resource_type="session", request_id=request.state.request_id, ip=client_ip(request),
                     details={"reason": reason})
        raise _INVALID
    # Which accounts may sign in at this address: an organization portal admits only its own home members; the platform
    # host admits everyone except members of an organization whose own portal is enabled (they sign in there).
    set_context(conn, user_id=row.user_id)
    from app.authz.org_resolution import load_memberships
    ms = load_memberships(conn)
    home = next((m for m in ms if m.access_scope == "home"), None)
    if home is None:
        raise ApiError(403, "no_home_org", "This account has no home organization")
    if here.kind == "tenant" and home.org_id != here.org_id:
        audit.record("LOGIN_FAILED", "denied", actor_id=row.user_id, actor_label=email, resource_type="session",
                     request_id=request.state.request_id, ip=client_ip(request),
                     details={"reason": "wrong_portal", "portal": here.slug})
        raise _INVALID                                        # same answer as a wrong password: no account enumeration
    if here.kind == "platform":
        set_context(conn, org_id=home.org_id)                 # its own organization row is visible under RLS
        own = conn.execute(text("""SELECT 1 FROM novrsoc.organizations WHERE id = :o AND kind = 'client' AND status = 'active'
                                   AND portal_enabled"""), {"o": home.org_id}).first()
        if own is not None:
            audit.record("LOGIN_FAILED", "denied", actor_id=row.user_id, actor_label=email, resource_type="session",
                         request_id=request.state.request_id, ip=client_ip(request), details={"reason": "use_organization_portal"})
            raise ApiError(409, "use_organization_portal", "Sign in at your organization's NovrSOC portal")
    # Password is correct. A second factor, when enrolled, must succeed BEFORE any session is created or any success is
    # recorded. An enrolled account never receives a session from this route.
    if mfa.state(conn, row.user_id).enabled:
        return _start_mfa_challenge(conn, request, settings, row.user_id, here, email)
    if mfa.requires_mfa_for_role(settings, home.role):  # fail closed: a required role without a second factor
        audit.record("LOGIN_FAILED", "denied", actor_id=row.user_id, actor_label=email, resource_type="session",
                     request_id=request.state.request_id, ip=client_ip(request), details={"reason": "mfa_enrolment_required"})
        raise ApiError(403, "mfa_enrolment_required", "Your role requires two-factor sign-in, and no authenticator app is "
                       "enrolled on this account. Ask an administrator to help you enrol.")
    return _issue_session(conn, request, response, settings, row.user_id, here)


@router.post("/mfa/verify", response_model=LoginResponse, dependencies=[Depends(limited("mfa"))],
             summary="Complete sign-in with an authenticator code or a recovery code")
def mfa_verify(body: MfaVerifyRequest, request: Request, response: Response,
               conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> LoginResponse:
    here = portals.resolve(conn, request, settings)
    if here.kind == "unknown":
        raise ApiError(404, "portal_not_found", "There is no NovrSOC sign-in at this address")
    if bool(body.code) == bool(body.recovery_code):
        raise ApiError(422, "mfa_code_required", "Send exactly one of code or recovery_code")
    digest = sha256(body.challenge_token)
    ch = conn.execute(text("SELECT * FROM novrsoc.auth_mfa_challenge_lookup(:h)"), {"h": digest}).first()
    expected_portal = here.org_id if here.kind == "tenant" else None
    if (ch is None or ch.expires_at is None or ch.expires_at <= datetime.now(timezone.utc)
            or ch.portal_org_id != expected_portal):
        raise ApiError(401, "mfa_challenge_invalid", "The sign-in challenge has expired. Sign in again.")
    user_id = ch.user_id
    set_context(conn, user_id=user_id)
    account = conn.execute(text("SELECT email FROM novrsoc.users WHERE id = :u"), {"u": user_id}).one()
    live = conn.execute(text("SELECT * FROM novrsoc.auth_user_for_login(:e)"), {"e": account.email}).first()
    if live is None or live.status != "active" or (live.locked_until is not None and live.locked_until > datetime.now(timezone.utc)):
        raise ApiError(401, "mfa_challenge_invalid", "The sign-in challenge has expired. Sign in again.")
    st = mfa.state(conn, user_id)
    ok = False
    method = "recovery" if body.recovery_code else "totp"
    if st.enabled:
        if body.code:
            org = mfa.home_org_id(conn, user_id)
            secret = mfa.decrypt_secret(settings, org, user_id, st)
            ok = mfa.accept_totp(conn, user_id, secret, body.code, st.last_counter)
        else:
            remaining = totp.consume_recovery_code(body.recovery_code, st.recovery_digests)
            if remaining is not None:
                ok = bool(conn.execute(text("SELECT novrsoc.auth_mfa_swap_recovery(:u, :o, :n)"),
                                       {"u": user_id, "o": st.recovery_digests, "n": remaining}).scalar())
    if not ok:  # counted in its own transaction, so the failure survives the refusal
        with transaction() as own:
            own.execute(text("SELECT novrsoc.auth_mfa_challenge_fail(:h)"), {"h": digest})
            own.execute(text("SELECT novrsoc.auth_record_login(:u, false, :m, :l)"),
                        {"u": user_id, "m": settings.login_max_failures, "l": settings.login_lockout_minutes})
        audit.record("MFA_FAILED", "denied", actor_id=user_id, actor_label=str(account.email), resource_type="session",
                     request_id=request.state.request_id, ip=client_ip(request), details={"method": method})
        raise ApiError(401, "mfa_invalid", "The code is not correct")
    conn.execute(text("SELECT novrsoc.auth_mfa_challenge_clear(:u)"), {"u": user_id})
    audit.record("MFA_VERIFIED", "success", actor_id=user_id, actor_label=str(account.email), resource_type="session",
                 request_id=request.state.request_id, ip=client_ip(request), details={"method": method})
    return _issue_session(conn, request, response, settings, user_id, here)


@router.get("/mfa", response_model=MfaStatus, summary="Your two-factor sign-in status")
def mfa_status(p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection)) -> MfaStatus:
    set_context(conn, user_id=p.user_id)
    st = mfa.state(conn, p.user_id)
    return MfaStatus(enabled=st.enabled, enrolment_pending=st.pending,
                     recovery_codes_remaining=len(st.recovery_digests) if st.enabled else 0)


@router.post("/mfa/enrol", response_model=MfaEnrolmentStart, status_code=201, dependencies=[Depends(limited("mfa"))],
             summary="Start authenticator enrolment (returns the secret once; it stays pending until confirmed)")
def mfa_enrol_start(request: Request, p: Principal = Depends(current_principal),
                    conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> MfaEnrolmentStart:
    set_context(conn, user_id=p.user_id)
    if mfa.state(conn, p.user_id).enabled:
        raise ApiError(409, "mfa_already_enabled", "Two-factor sign-in is already on. Turn it off first to enrol again.")
    secret = totp.new_secret()
    ct, nonce, key_id = mfa.encrypt_secret(settings, mfa.home_org_id(conn, p.user_id), p.user_id, secret)
    ok = conn.execute(text("SELECT novrsoc.auth_mfa_begin_enrolment(:u, :c, :n, :k)"),
                      {"u": p.user_id, "c": ct, "n": nonce, "k": key_id}).scalar()
    if not ok:
        raise ApiError(409, "mfa_already_enabled", "Two-factor sign-in is already on. Turn it off first to enrol again.")
    audit.record("MFA_ENROLMENT_STARTED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id, ip=client_ip(request))
    return MfaEnrolmentStart(secret=secret, otpauth_uri=totp.provisioning_uri(secret, p.email, settings.mfa_issuer))


@router.post("/mfa/enrol/confirm", response_model=MfaRecoveryCodes, status_code=201,
             dependencies=[Depends(limited("mfa"))],
             summary="Confirm enrolment with a code from the app; returns the recovery codes once")
def mfa_enrol_confirm(body: MfaCodeRequest, request: Request, p: Principal = Depends(current_principal),
                      conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> MfaRecoveryCodes:
    set_context(conn, user_id=p.user_id)
    st = mfa.state(conn, p.user_id)
    if st.enabled or not st.pending:
        raise ApiError(409, "mfa_not_pending", "There is no pending authenticator enrolment. Start enrolment again.")
    secret = mfa.decrypt_secret(settings, mfa.home_org_id(conn, p.user_id), p.user_id, st)
    if not mfa.accept_totp(conn, p.user_id, secret, body.code, st.last_counter):
        audit.record("MFA_FAILED", "denied", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                     resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id,
                     ip=client_ip(request), details={"step": "enrolment"})
        raise ApiError(422, "mfa_invalid", "The code is not correct")
    codes, digests = totp.new_recovery_codes()
    if not conn.execute(text("SELECT novrsoc.auth_mfa_confirm_enrolment(:u, :d)"), {"u": p.user_id, "d": digests}).scalar():
        raise ApiError(409, "mfa_not_pending", "There is no pending authenticator enrolment. Start enrolment again.")
    audit.record("MFA_ENABLED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id, ip=client_ip(request))
    return MfaRecoveryCodes(recovery_codes=codes)


@router.post("/mfa/recovery-codes", response_model=MfaRecoveryCodes, status_code=201,
             dependencies=[Depends(limited("mfa"))],
             summary="Replace all recovery codes (needs a current authenticator code); returns them once")
def mfa_regenerate_recovery(body: MfaCodeRequest, request: Request, p: Principal = Depends(current_principal),
                            conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> MfaRecoveryCodes:
    set_context(conn, user_id=p.user_id)
    st = mfa.state(conn, p.user_id)
    if not st.enabled:
        raise ApiError(409, "mfa_not_enabled", "Two-factor sign-in is not on")
    secret = mfa.decrypt_secret(settings, mfa.home_org_id(conn, p.user_id), p.user_id, st)
    if not mfa.accept_totp(conn, p.user_id, secret, body.code, st.last_counter):
        audit.record("MFA_FAILED", "denied", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                     resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id,
                     ip=client_ip(request), details={"step": "recovery_regeneration"})
        raise ApiError(422, "mfa_invalid", "The code is not correct")
    codes, digests = totp.new_recovery_codes()
    if not conn.execute(text("SELECT novrsoc.auth_mfa_swap_recovery(:u, :o, :n)"),
                        {"u": p.user_id, "o": st.recovery_digests, "n": digests}).scalar():
        raise ApiError(409, "conflict", "The recovery codes changed while you were working. Try again.")
    audit.record("MFA_RECOVERY_CODES_REGENERATED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id, ip=client_ip(request))
    return MfaRecoveryCodes(recovery_codes=codes)


@router.post("/mfa/disable", status_code=204, dependencies=[Depends(limited("mfa"))],
             summary="Turn off two-factor sign-in (needs your password and a current authenticator code)")
def mfa_disable(body: MfaDisableRequest, request: Request, p: Principal = Depends(current_principal),
                conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> Response:
    row = conn.execute(text("SELECT * FROM novrsoc.auth_user_for_login(:e)"), {"e": p.email}).first()
    if row is None or not verify_password(body.password, row.password_hash):
        if row is not None:
            with transaction() as own:
                own.execute(text("SELECT novrsoc.auth_record_login(:u, false, :m, :l)"),
                            {"u": row.user_id, "m": settings.login_max_failures, "l": settings.login_lockout_minutes})
        audit.record("MFA_DISABLE_FAILED", "denied", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                     resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id,
                     ip=client_ip(request), details={"reason": "bad_password"})
        raise ApiError(400, "invalid_password", "The password is not correct")
    set_context(conn, user_id=p.user_id)
    st = mfa.state(conn, p.user_id)
    if not st.enabled:
        raise ApiError(409, "mfa_not_enabled", "Two-factor sign-in is not on")
    secret = mfa.decrypt_secret(settings, mfa.home_org_id(conn, p.user_id), p.user_id, st)
    if not mfa.accept_totp(conn, p.user_id, secret, body.code, st.last_counter):
        audit.record("MFA_DISABLE_FAILED", "denied", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                     resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id,
                     ip=client_ip(request), details={"reason": "bad_code"})
        raise ApiError(422, "mfa_invalid", "The code is not correct")
    # One database call clears the factor and revokes every session of this user, so it cannot half-complete. The caller
    # must sign in again (password only, since MFA is now off). Other devices and any stolen session stop working.
    revoked = conn.execute(text("SELECT novrsoc.auth_mfa_disable(:u)"), {"u": p.user_id}).scalar() or 0
    audit.record("MFA_DISABLED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"sessions_revoked": int(revoked)})
    response = Response(status_code=204)
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie(settings.csrf_cookie_name, path="/")
    return response


@router.post("/logout", status_code=204, summary="Revoke the current session")
def logout(request: Request, response: Response, p: Principal = Depends(current_principal),
           conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> Response:
    token = request.cookies.get(settings.session_cookie_name, "")
    conn.execute(text("SELECT novrsoc.auth_revoke_session(:h)"), {"h": sha256(token)})
    audit.record("LOGOUT", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="session", request_id=request.state.request_id, ip=client_ip(request))
    response = Response(status_code=204)
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie(settings.csrf_cookie_name, path="/")
    return response


@router.post("/password", status_code=204, summary="Change your password (other sessions are revoked)")
def change_password(body: PasswordChangeRequest, request: Request, p: Principal = Depends(current_principal),
                    conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> Response:
    row = conn.execute(text("SELECT * FROM novrsoc.auth_user_for_login(:e)"), {"e": p.email}).first()
    if row is None or not verify_password(body.current_password, row.password_hash):
        if row is not None:
            with transaction() as own:  # a wrong current password counts towards the lockout like a failed sign-in
                own.execute(text("SELECT novrsoc.auth_record_login(:u, false, :m, :l)"),
                            {"u": row.user_id, "m": settings.login_max_failures, "l": settings.login_lockout_minutes})
        audit.record("PASSWORD_CHANGE_FAILED", "denied", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                     resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id,
                     ip=client_ip(request), details={"reason": "bad_current_password"})
        raise ApiError(400, "invalid_current_password", "The current password is not correct")
    if len(body.new_password.encode()) > 72:
        raise ApiError(422, "password_too_long", "Use at most 72 bytes (a long passphrase of plain words fits)")
    if body.new_password == body.current_password or body.new_password.strip().lower() == p.email.lower():
        raise ApiError(422, "password_not_changed", "Choose a new password that differs from the current one and the email")
    token = request.cookies.get(settings.session_cookie_name, "")
    conn.execute(text("SELECT novrsoc.auth_change_password(:h, :k)"),
                 {"h": hash_password(body.new_password), "k": sha256(token)})
    audit.record("PASSWORD_CHANGED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id,
                 ip=client_ip(request), details={"was_temporary": p.password_change_required})
    return Response(status_code=204)


@router.get("/me", response_model=SessionInfo, summary="The signed-in user, role, active organization and permissions")
def me(p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection)) -> SessionInfo:
    return session_info(p, conn)


@orgs_router.get("", response_model=OrgList, summary="Organizations the caller may act on (X-Org-Id values)")
def list_orgs(p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection)) -> OrgList:
    if p.role == "super_admin":
        rows = conn.execute(text("SELECT id, slug, name FROM novrsoc.organizations WHERE status = 'active' ORDER BY name")).all()
        return OrgList(items=[OrgSummary(id=r.id, slug=str(r.slug), name=r.name) for r in rows], all_organizations=True)
    allowed = {"home"} | ({"operations"} if p.role in ("soc_manager", "analyst") else set()) | (
        {"reporting"} if p.role == "executive" else set())
    return OrgList(items=[_org(m) for m in p.memberships if m.access_scope in allowed], all_organizations=False)
