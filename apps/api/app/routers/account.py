"""Account security: the signed-in person's own sessions, notification choices and security history. MFA lives under /auth/mfa."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, client_ip, current_principal
from app.core.config import Settings, get_settings
from app.core.errors import ApiError
from app.core.security import sha256
from app.db.session import request_connection
from app.routers._responses import ERRORS
from novrsoc_contracts.v1.account import (NotificationPrefs, SecurityEvent, SecurityHistory, SessionList, SessionsRevoked,
                                          SessionView)

router = APIRouter(prefix="/api/v1/account", tags=["account"], responses=ERRORS)

# Actions that describe the security of a person's own account. The history never shows other people's actions.
SECURITY_ACTIONS = ("LOGIN_SUCCEEDED", "LOGIN_FAILED", "LOGIN_MFA_CHALLENGED", "LOGOUT", "PASSWORD_CHANGED", "PASSWORD_CHANGE_FAILED", "SESSION_HOST_MISMATCH",
                    "MFA_ENROLMENT_STARTED", "MFA_ENABLED", "MFA_DISABLED", "MFA_RECOVERY_CODES_REGENERATED", "MFA_FAILED", "MFA_VERIFIED", "MFA_DISABLE_FAILED",
                    "ACCOUNT_SESSION_REVOKED", "ACCOUNT_SESSIONS_REVOKED", "ACCOUNT_NOTIFICATION_PREFS_CHANGED")


def _current(request: Request, settings: Settings) -> bytes:
    return sha256(request.cookies.get(settings.session_cookie_name, ""))


@router.get("/sessions", response_model=SessionList, summary="Your active sessions")
def sessions(request: Request, p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection),
             settings: Settings = Depends(get_settings)) -> SessionList:
    rows = conn.execute(text("SELECT * FROM novrsoc.my_sessions(:c)"), {"c": _current(request, settings)}).all()
    return SessionList(items=[SessionView(id=r.id, created_at=r.created_at, expires_at=r.expires_at, current=bool(r.is_current)) for r in rows],
                       note="Sessions record when they started and when they expire. The device and address are not recorded.")


@router.delete("/sessions/{session_id}", response_model=SessionsRevoked, summary="Sign out one of your other sessions")
def revoke_one(session_id: uuid.UUID, request: Request, p: Principal = Depends(current_principal),
               conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> SessionsRevoked:
    n = conn.execute(text("SELECT novrsoc.revoke_my_session(:i, :c)"), {"i": session_id, "c": _current(request, settings)}).scalar() or 0
    if not n:
        # Unknown, already ended, someone else's, or the current session (sign out with /auth/logout): all indistinguishable on purpose.
        raise ApiError(404, "session_not_found", "No other active session with that id")
    audit.record("ACCOUNT_SESSION_REVOKED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="session", resource_id=str(session_id), request_id=request.state.request_id, ip=client_ip(request))
    return SessionsRevoked(revoked=int(n))


@router.post("/sessions/revoke-others", response_model=SessionsRevoked, summary="Sign out every session except this one")
def revoke_others(request: Request, p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection),
                  settings: Settings = Depends(get_settings)) -> SessionsRevoked:
    n = int(conn.execute(text("SELECT novrsoc.revoke_my_other_sessions(:c)"), {"c": _current(request, settings)}).scalar() or 0)
    audit.record("ACCOUNT_SESSIONS_REVOKED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="session", request_id=request.state.request_id, ip=client_ip(request), details={"revoked": n})
    return SessionsRevoked(revoked=n)


@router.get("/notification-preferences", response_model=NotificationPrefs, summary="Your notification choices")
def get_prefs(p: Principal = Depends(current_principal), conn: Connection = Depends(request_connection)) -> NotificationPrefs:
    r = conn.execute(text("SELECT email_enabled, in_app_enabled, muted_kinds FROM novrsoc.user_notification_prefs WHERE user_id = :u"),
                     {"u": p.user_id}).first()
    return NotificationPrefs() if r is None else NotificationPrefs(email_enabled=r.email_enabled, in_app_enabled=r.in_app_enabled,
                                                                   muted_kinds=list(r.muted_kinds or []))


@router.put("/notification-preferences", response_model=NotificationPrefs, summary="Change your notification choices")
def put_prefs(body: NotificationPrefs, request: Request, p: Principal = Depends(current_principal),
              conn: Connection = Depends(request_connection)) -> NotificationPrefs:
    kinds = sorted(set(body.muted_kinds))
    conn.execute(text("""
        INSERT INTO novrsoc.user_notification_prefs (user_id, email_enabled, in_app_enabled, muted_kinds, updated_at)
        VALUES (:u, :e, :i, :k, now())
        ON CONFLICT (user_id) DO UPDATE SET email_enabled = EXCLUDED.email_enabled, in_app_enabled = EXCLUDED.in_app_enabled,
                                            muted_kinds = EXCLUDED.muted_kinds, updated_at = now()"""),
                 {"u": p.user_id, "e": body.email_enabled, "i": body.in_app_enabled, "k": kinds})
    audit.record("ACCOUNT_NOTIFICATION_PREFS_CHANGED", "success", org_id=p.home.org_id, actor_id=p.user_id, actor_label=p.email,
                 resource_type="user", resource_id=str(p.user_id), request_id=request.state.request_id, ip=client_ip(request),
                 details={"email": body.email_enabled, "in_app": body.in_app_enabled, "muted": kinds})
    return NotificationPrefs(email_enabled=body.email_enabled, in_app_enabled=body.in_app_enabled, muted_kinds=kinds)


@router.get("/security-history", response_model=SecurityHistory, summary="Security events on your own account")
def history(limit: int = Query(50, ge=1, le=200), p: Principal = Depends(current_principal),
            conn: Connection = Depends(request_connection)) -> SecurityHistory:
    rows = conn.execute(text("""
        SELECT occurred_at, action, outcome, host(ip) AS ip, details FROM novrsoc.audit_events
         WHERE org_id = :o AND actor_id = :u AND action = ANY(:a) ORDER BY occurred_at DESC LIMIT :l"""),
                        {"o": p.home.org_id, "u": p.user_id, "a": list(SECURITY_ACTIONS), "l": limit}).all()
    return SecurityHistory(limit=limit, items=[SecurityEvent(occurred_at=r.occurred_at, action=r.action, outcome=r.outcome, ip=r.ip,
                                                              details=dict(r.details or {})) for r in rows])
