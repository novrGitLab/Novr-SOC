"""Tenant-scoped credential vault (migration 0025, table credential_vault).

  * AES-256-GCM (the `cryptography` package already used by app/backup.py). A 96-bit random nonce per encryption.
  * The key is 32 random bytes, base64, in a FILE outside the database (NOVRSOC_VAULT_KEY_FILE, mode 0400,
    readable by the API's uid only), identified by NOVRSOC_VAULT_KEY_ID. The database holds ciphertext only.
  * Associated data binds each ciphertext to its organization, row, purpose and version: a ciphertext copied to
    another organization's row (or replayed after a rotation) does not decrypt.
  * Secrets are write-only. Nothing returns a secret except decrypt_for_worker(), called only by the VMS worker
    route for the job that references the credential, and the connector worker for its own connector.

Key rotation: add the new key under a new id and re-encrypt (CLI), never edit ciphertext by hand.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import Settings


class VaultUnconfigured(RuntimeError):
    pass


def _key(settings: Settings) -> bytes:
    path = settings.vault_key_file
    if not path or not Path(path).is_file():
        raise VaultUnconfigured("NOVRSOC_VAULT_KEY_FILE is not set or not readable: the credential vault is unconfigured")
    try:
        key = base64.b64decode(Path(path).read_text(encoding="ascii").strip(), validate=True)
    except (ValueError, OSError):
        raise VaultUnconfigured("NOVRSOC_VAULT_KEY_FILE does not hold a base64 key") from None
    if len(key) != 32:
        raise VaultUnconfigured("NOVRSOC_VAULT_KEY_FILE must hold exactly 32 bytes (base64)")
    return key


def ready(settings: Settings) -> tuple[bool, str]:
    try:
        _key(settings)
        return True, ""
    except VaultUnconfigured as e:
        return False, str(e)


def _aad(org_id: uuid.UUID, cred_id: uuid.UUID, purpose: str, version: int) -> bytes:
    return f"novrsoc-vault|{org_id}|{cred_id}|{purpose}|v{version}".encode()


def fingerprint(settings: Settings, secret: str) -> str:
    return hmac.new(_key(settings), b"fingerprint|" + secret.encode(), hashlib.sha256).hexdigest()[:16]


def encrypt(settings: Settings, org_id: uuid.UUID, cred_id: uuid.UUID, purpose: str, version: int, secret: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(_key(settings)).encrypt(nonce, secret.encode(), _aad(org_id, cred_id, purpose, version))


def decrypt(settings: Settings, row) -> str:
    """Decrypt one credential_vault row (its own org_id, id, purpose and version are the associated data)."""
    if row.key_id != settings.vault_key_id:
        raise VaultUnconfigured(f"credential encrypted under key {row.key_id!r}, which this installation does not hold")
    return AESGCM(_key(settings)).decrypt(bytes(row.nonce), bytes(row.ciphertext),
                                          _aad(row.org_id, row.id, row.purpose, row.version)).decode()
