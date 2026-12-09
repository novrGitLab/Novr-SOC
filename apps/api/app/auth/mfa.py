"""TOTP multi-factor authentication: vault-protected secrets, policy and verification helpers.

The HTTP surface is in app/routers/auth.py. This module holds the security logic so that the router cannot skip it:

  * The TOTP secret is encrypted with the existing credential vault (app/vault.py), purpose "mfa_totp", version 1, bound
    to the user's home organization and user id. A copied ciphertext does not decrypt for another user.
  * A TOTP code is accepted once: the time-step counter is committed by auth_mfa_accept_totp before the session is
    issued, so a replayed code (even concurrently) is refused.
  * A recovery code is accepted once: the digest set is replaced by compare-and-swap.
  * Policy: roles named in NOVRSOC_MFA_REQUIRED_ROLES must enrol before a session is issued. Enforcement is OFF while
    that setting is empty (the default), because enabling it without an enrolment path that works before sign-in
    would lock privileged users out. See docs/public/NOVR_INTELLIGENCE.md and the MFA section of the security notes.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from types import SimpleNamespace

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app import vault
from app.core import totp
from app.core.config import Settings
from app.core.errors import ApiError
from app.core.security import new_token, sha256

MFA_PURPOSE = "mfa_totp"
MFA_VERSION = 1
CHALLENGE_TTL_SECONDS = 300
CHALLENGE_MAX_FAILURES = 5


@dataclass(frozen=True)
class MfaState:
    enabled: bool
    pending: bool
    recovery_digests: list[str]
    secret_ct: bytes | None
    secret_nonce: bytes | None
    key_id: str | None
    last_counter: int | None


def _state_row(conn: Connection, user_id: uuid.UUID) -> MfaState:
    row = conn.execute(text("""SELECT mfa_enabled_at IS NOT NULL AS enabled,
                                      mfa_enabled_at IS NULL AND mfa_secret_ct IS NOT NULL AS pending,
                                      mfa_recovery_hashes, mfa_secret_ct, mfa_secret_nonce, mfa_key_id, mfa_last_counter
                               FROM novrsoc.users WHERE id = :u"""), {"u": user_id}).one()
    return MfaState(enabled=bool(row.enabled), pending=bool(row.pending), recovery_digests=list(row.mfa_recovery_hashes or []),
                    secret_ct=bytes(row.mfa_secret_ct) if row.mfa_secret_ct is not None else None,
                    secret_nonce=bytes(row.mfa_secret_nonce) if row.mfa_secret_nonce is not None else None,
                    key_id=row.mfa_key_id, last_counter=row.mfa_last_counter)


def state(conn: Connection, user_id: uuid.UUID) -> MfaState:
    """The caller must have set the user context (set_context(user_id=...))."""
    return _state_row(conn, user_id)


def home_org_id(conn: Connection, user_id: uuid.UUID) -> uuid.UUID:
    """The user's home organization, from the same membership resolution sign-in uses. Requires the user context."""
    from app.authz.org_resolution import load_memberships
    home = next((m for m in load_memberships(conn) if m.access_scope == "home"), None)
    if home is None:
        raise ApiError(403, "no_home_org", "This account has no home organization")
    return home.org_id


def _aad_row(org_id: uuid.UUID, user_id: uuid.UUID, key_id: str, nonce: bytes, ciphertext: bytes) -> SimpleNamespace:
    return SimpleNamespace(key_id=key_id, nonce=nonce, ciphertext=ciphertext, org_id=org_id, id=user_id,
                           purpose=MFA_PURPOSE, version=MFA_VERSION)


def encrypt_secret(settings: Settings, org_id: uuid.UUID, user_id: uuid.UUID, secret: str) -> tuple[bytes, bytes, str]:
    try:
        nonce, ciphertext = vault.encrypt(settings, org_id, user_id, MFA_PURPOSE, MFA_VERSION, secret)
    except Exception as exc:  # VaultUnconfigured or an unreadable key: refuse enrolment cleanly; nothing is stored
        raise ApiError(503, "mfa_unavailable", "Two-factor sign-in is temporarily unavailable. Try again later.") from exc
    return ciphertext, nonce, settings.vault_key_id


def decrypt_secret(settings: Settings, org_id: uuid.UUID, user_id: uuid.UUID, st: MfaState) -> str:
    """Decrypt the TOTP secret. A missing or wrong vault key refuses the check (503); it never yields a session."""
    if st.secret_ct is None or st.secret_nonce is None or st.key_id is None:
        raise ApiError(401, "mfa_invalid", "The code is not correct")
    try:
        return vault.decrypt(settings, _aad_row(org_id, user_id, st.key_id, st.secret_nonce, st.secret_ct))
    except Exception as exc:  # VaultUnconfigured, key mismatch, or authentication-tag failure: all fail closed
        raise ApiError(503, "mfa_unavailable", "Two-factor sign-in is temporarily unavailable. Try again later.") from exc


def accept_totp(conn: Connection, user_id: uuid.UUID, secret: str, code: str, last_counter: int | None) -> bool:
    """Verify a TOTP code and commit its counter. False for a wrong code, an old code, or a replay."""
    counter = totp.verify(secret, code, last_counter=last_counter)
    if counter is None:
        return False
    return bool(conn.execute(text("SELECT novrsoc.auth_mfa_accept_totp(:u, :c)"), {"u": user_id, "c": counter}).scalar())


def requires_mfa_for_role(settings: Settings, role: str) -> bool:
    required = {r.strip() for r in (settings.mfa_required_roles or "").split(",") if r.strip()}
    return role in required


def new_challenge() -> tuple[str, bytes]:
    """(token shown to the client, digest stored). The token is single-use and expires after CHALLENGE_TTL_SECONDS."""
    token = new_token()
    return token, sha256(token)
