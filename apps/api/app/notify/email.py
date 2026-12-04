"""Transactional email through Brevo (ported from the legacy backend/src/services/email.ts Brevo path).

Configuration (names only; the key is read from a FILE, mode 0400):
  NOVRSOC_MAIL_PROVIDER=brevo        disabled (default): nothing is sent, callers report "not configured"
  NOVRSOC_BREVO_API_KEY_FILE         path to the Brevo API key
  NOVRSOC_MAIL_FROM                  a NovrSOC sender address verified at Brevo (no Cybernovr default)
  NOVRSOC_MAIL_FROM_NAME             display name (default NovrSOC)
  NOVRSOC_SOC_NOTIFY_EMAIL           optional operations mailbox copied on SOC notifications

Never raises into the caller's transaction: a delivery failure is reported as a short state string and logged without
the recipient list or content. Bodies are plain text rendered into a minimal, escaped HTML template.
"""
from __future__ import annotations

import html
import logging
from collections.abc import Iterable
from pathlib import Path

import httpx

from app.core.config import Settings

log = logging.getLogger("novrsoc.notify.email")
BREVO_URL = "https://api.brevo.com/v3/smtp/email"
MAX_RECIPIENTS = 50

# Tests replace this to capture messages instead of calling Brevo.
transport: httpx.BaseTransport | None = None


def configured(settings: Settings) -> tuple[bool, str]:
    if settings.mail_provider != "brevo":
        return False, "not configured"
    if not settings.mail_from:
        return False, "not configured (NOVRSOC_MAIL_FROM is empty)"
    if not settings.brevo_api_key_file or not Path(settings.brevo_api_key_file).is_file():
        return False, "not configured (NOVRSOC_BREVO_API_KEY_FILE is missing)"
    return True, "configured"


def _key(settings: Settings) -> str:
    return Path(settings.brevo_api_key_file).read_text(encoding="utf-8").strip()


def public_link(settings: Settings, path: str) -> str:
    if not path or not settings.public_platform_host:
        return ""
    port = f":{settings.public_port}" if settings.public_port else ""
    return f"{settings.public_scheme}://{settings.public_platform_host}{port}{path}"


def _html(title: str, body: str, link: str) -> str:
    button = (f'<p><a href="{html.escape(link)}" style="background:#0f766e;color:#fff;padding:10px 16px;border-radius:6px;'
              f'text-decoration:none">Open in NovrSOC</a></p>') if link else ""
    paras = "".join(f"<p>{html.escape(p)}</p>" for p in body.split("\n") if p.strip())
    return (f'<div style="font-family:Arial,sans-serif;max-width:600px;margin:auto;color:#111">'
            f"<h2 style=\"font-size:18px\">{html.escape(title)}</h2>{paras}{button}"
            f'<p style="color:#666;font-size:12px">NovrSOC managed security service. This message was sent automatically.</p></div>')


def send(settings: Settings, to: Iterable[str], subject: str, body: str, *, link_path: str = "") -> str:
    """Send one message. Returns 'sent', 'not configured (...)', 'no recipient' or 'failed (<reason>)'."""
    ok, why = configured(settings)
    if not ok:
        return why
    recipients = sorted({t.strip().lower() for t in to if t and "@" in t})[:MAX_RECIPIENTS]
    if not recipients:
        return "no recipient"
    payload = {"sender": {"name": settings.mail_from_name, "email": settings.mail_from},
               "to": [{"email": r} for r in recipients], "subject": subject[:200],
               "htmlContent": _html(subject, body, public_link(settings, link_path)), "textContent": body}
    try:
        with httpx.Client(timeout=15.0, transport=transport) as c:
            r = c.post(BREVO_URL, json=payload, headers={"api-key": _key(settings), "Accept": "application/json"})
        if r.status_code in (200, 201, 202):
            return "sent"
        log.warning("brevo refused the message: http %s", r.status_code)
        return f"failed (http {r.status_code})"
    except (httpx.HTTPError, OSError) as e:
        log.warning("brevo delivery failed: %s", type(e).__name__)
        return f"failed ({type(e).__name__})"


def send_operational(settings: Settings, to: Iterable[str], subject: str, body: str, *, link: str = "") -> str:
    """A SOC notification: the given analysts plus the operations mailbox (NOVRSOC_SOC_NOTIFY_EMAIL)."""
    rcpt = list(to) + ([settings.soc_notify_email] if settings.soc_notify_email else [])
    return send(settings, rcpt, subject, body, link_path=link)


def provider_status(settings: Settings) -> dict:
    """Brevo authentication and sender verification WITHOUT sending anything: GET /v3/account, /v3/senders and
    /v3/senders/domains with the installed key. Never returns the key; returns states only."""
    ok, why = configured(settings)
    out: dict = {"provider": settings.mail_provider, "configured": ok, "detail": why, "sender": settings.mail_from}
    if settings.mail_provider != "brevo" or not settings.brevo_api_key_file or not Path(settings.brevo_api_key_file).is_file():
        return out
    h = {"api-key": _key(settings), "Accept": "application/json"}
    try:
        with httpx.Client(timeout=15.0, transport=transport) as c:
            a = c.get("https://api.brevo.com/v3/account", headers=h)
            out["authenticated"] = a.status_code == 200
            if a.status_code != 200:
                out["auth_detail"] = f"http {a.status_code}"
                return out
            out["plans"] = [p.get("type") for p in (a.json().get("plan") or [])]
            sd = c.get("https://api.brevo.com/v3/senders", headers=h).json().get("senders") or []
            me = next((x for x in sd if str(x.get("email", "")).lower() == settings.mail_from.lower()), None)
            out["sender_registered"] = me is not None
            out["sender_active"] = bool(me and me.get("active"))
            dom = settings.mail_from.rsplit("@", 1)[-1].lower()
            dd = c.get("https://api.brevo.com/v3/senders/domains", headers=h).json().get("domains") or []
            d = next((x for x in dd if str(x.get("domain_name", "")).lower() == dom), None)
            out["domain_registered"] = d is not None
            out["domain_authenticated"] = bool(d and d.get("authenticated"))
            out["domain_verified"] = bool(d and d.get("verified"))
    except (httpx.HTTPError, OSError, ValueError) as e:
        out["error"] = type(e).__name__
    return out
