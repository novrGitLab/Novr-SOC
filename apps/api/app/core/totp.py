"""TOTP (RFC 6238) and recovery codes for privileged sign-in. Standard library only.

  * The shared secret is 20 random bytes, base32 encoded for authenticator apps. It is never stored in plain text:
    the caller encrypts it with the existing credential vault (app/vault.py) before persisting it.
  * Codes: 6 digits, 30-second step, HMAC-SHA1 (the algorithm every authenticator app supports), accepting one step of
    clock drift either side. verify() returns the matched time-step counter, so the caller can refuse a replay by
    storing the last accepted counter (users.mfa_last_counter).
  * Recovery codes: 10 single-use codes, shown once at enrolment. Only SHA-256 digests are stored. Their entropy
    (50 random bits each) makes a salted or slow hash unnecessary.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
DRIFT_STEPS = 1
RECOVERY_CODE_COUNT = 10
_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O/1/I ambiguity


def new_secret() -> str:
    """A fresh base32 secret (no padding) for an authenticator app."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret_b32: str) -> bytes:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    return base64.b32decode(padded, casefold=True)


def _hotp(key: bytes, counter: int) -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** DIGITS)).zfill(DIGITS)


def code_at(secret_b32: str, counter: int) -> str:
    return _hotp(_key(secret_b32), counter)


def current_counter(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP_SECONDS)


def verify(secret_b32: str, code: str, last_counter: int | None = None, now: float | None = None) -> int | None:
    """The accepted time-step counter, or None. A counter at or below `last_counter` is a replay and is refused."""
    candidate = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(candidate) != DIGITS:
        return None
    key = _key(secret_b32)
    now_counter = current_counter(now)
    floor = -1 if last_counter is None else last_counter
    matched: int | None = None
    for counter in range(now_counter - DRIFT_STEPS, now_counter + DRIFT_STEPS + 1):
        if counter <= floor or counter < 0:
            continue
        if hmac.compare_digest(_hotp(key, counter), candidate):
            matched = counter  # keep scanning the window so timing does not reveal the position
    return matched


def provisioning_uri(secret_b32: str, account: str, issuer: str) -> str:
    label = quote(f"{issuer}:{account}")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}")


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def new_recovery_codes() -> tuple[list[str], list[str]]:
    """(codes to show the user once, digests to store)."""
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes, [_digest(c) for c in codes]


def consume_recovery_code(code: str, stored_digests: list[str]) -> list[str] | None:
    """The remaining digests when `code` matches one of them (that one is spent), otherwise None."""
    normalised = (code or "").strip().upper().replace(" ", "")
    if "-" not in normalised and len(normalised) == 10:
        normalised = f"{normalised[:5]}-{normalised[5:]}"
    digest = _digest(normalised)
    for i, stored in enumerate(stored_digests):
        if hmac.compare_digest(stored, digest):
            return stored_digests[:i] + stored_digests[i + 1:]
    return None
