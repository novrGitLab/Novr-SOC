"""Email Security API connectors (ported from legacy backend/src/services/emailsec/connectors/microsoft365.ts,
googleWorkspace.ts and eventModel.ts).

Microsoft 365 (provider microsoft_graph): ONE multi-tenant Entra app registration owned by NovrSOC. The customer's
Global Administrator grants admin consent in their tenant; NovrSOC stores only the tenant id. Least privilege: the
application permission SecurityAlert.Read.All (Defender for Office 365 alerts and their message evidence: sender,
recipient, subject, delivery action, URLs). It never requests Mail.Read: NovrSOC cannot open a mailbox.
  NOVRSOC_M365_CLIENT_ID, NOVRSOC_M365_CLIENT_SECRET_FILE (connector worker only)

Google Workspace (provider google_workspace): a NovrSOC service account with domain-wide delegation of ONE read-only
scope, admin.reports.audit.readonly (Gmail log events, metadata only). The customer's Workspace admin authorizes the
service account's client id; NovrSOC records the admin address to act as (external_tenant_id).
  NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE (connector worker only)

Both normalize into email_events (metadata only, no bodies, no attachments) with an explainable risk.
"""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

from app.core.config import Settings

GRAPH = "https://graph.microsoft.com/v1.0"
GOOGLE_SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly"
GOOGLE_REPORTS = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/gmail"
MAX_PAGES = 10

transport: httpx.BaseTransport | None = None   # tests replace this


class ConnectorAuthError(RuntimeError):
    """Credentials refused, consent missing or revoked."""


class ConnectorPermissionError(RuntimeError):
    """Authenticated, but the required permission is not granted."""


class ConnectorNotConfigured(RuntimeError):
    """The platform-side application credentials are not installed."""


def _client() -> httpx.Client:
    return httpx.Client(timeout=20.0, transport=transport, follow_redirects=False)


def _secret(path: str, name: str) -> str:
    if not path or not Path(path).is_file():
        raise ConnectorNotConfigured(f"{name} is not installed on the connector worker")
    return Path(path).read_text(encoding="utf-8").strip()


def missing(settings: Settings, provider: str) -> list[str]:
    if provider == "microsoft_graph":
        return [n for n, v in (("NOVRSOC_M365_CLIENT_ID", settings.m365_client_id),
                               ("NOVRSOC_M365_CLIENT_SECRET_FILE", settings.m365_client_secret_file)) if not v]
    if provider == "google_workspace":
        return [] if settings.google_workspace_sa_key_file else ["NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE"]
    return ["not implemented"]


# ---------------------------------------------------------------- Microsoft Graph
_tokens: dict[str, tuple[str, float]] = {}


def _m365_token(settings: Settings, tenant: str) -> str:
    cached = _tokens.get(f"m365:{tenant}")
    if cached and cached[1] - 60 > time.time():
        return cached[0]
    if not settings.m365_client_id:
        raise ConnectorNotConfigured("NOVRSOC_M365_CLIENT_ID is not set")
    secret = _secret(settings.m365_client_secret_file, "NOVRSOC_M365_CLIENT_SECRET_FILE")
    with _client() as c:
        r = c.post(f"https://login.microsoftonline.com/{quote(tenant, safe='')}/oauth2/v2.0/token",
                   data={"client_id": settings.m365_client_id, "client_secret": secret, "grant_type": "client_credentials",
                         "scope": "https://graph.microsoft.com/.default"})
    if r.status_code != 200:
        code = (r.json().get("error_codes") or [""])[0] if r.headers.get("content-type", "").startswith("application/json") else ""
        raise ConnectorAuthError(f"Microsoft Entra refused the token request (HTTP {r.status_code}{f', AADSTS{code}' if code else ''}): "
                                 "admin consent may be missing or revoked")
    body = r.json()
    _tokens[f"m365:{tenant}"] = (body["access_token"], time.time() + int(body.get("expires_in", 3600)))
    return body["access_token"]


def _roles(token: str) -> list[str]:
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("roles") or []
    except (IndexError, ValueError):
        return []


def m365_verify(settings: Settings, tenant: str) -> str:
    token = _m365_token(settings, tenant)
    if "SecurityAlert.Read.All" not in _roles(token):
        raise ConnectorPermissionError("Consent was given, but SecurityAlert.Read.All is not among the granted permissions")
    with _client() as c:
        r = c.get(f"{GRAPH}/security/alerts_v2", params={"$top": "1"}, headers={"Authorization": f"Bearer {token}"})
    if r.status_code in (401, 403):
        raise ConnectorPermissionError(f"Graph refused security alerts (HTTP {r.status_code})")
    if r.status_code != 200:
        raise ConnectorAuthError(f"Graph security alerts answered HTTP {r.status_code}")
    return "Token issued and Defender for Office 365 alerts are readable."


_M365_CAT = {"phish": "phishing", "phishing": "phishing", "malware": "malware", "spam": "spam", "credentialphish": "phishing",
             "businessemailcompromise": "bec", "impersonation": "impersonation", "initialaccess": "phishing"}


def _lc(v) -> str:
    return str(v).strip().lower() if v else ""


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[1] if "@" in addr else ""


def _host(url: str) -> str:
    try:
        return httpx.URL(url).host.lower()
    except Exception:
        return ""


def normalize_m365(alert: dict) -> list[dict]:
    evidence = alert.get("evidence") or []
    msgs = [e for e in evidence if str(e.get("@odata.type", "")).endswith("analyzedMessageEvidence")]
    urls = [str(e.get("url")) for e in evidence if str(e.get("@odata.type", "")).endswith("urlEvidence") and e.get("url")]
    out = []
    for i, m in enumerate(msgs):
        cats = sorted({_M365_CAT[k] for t in list(m.get("threats") or []) + [alert.get("category") or ""]
                       for k in [str(t).lower().replace(" ", "").replace("_", "").replace("-", "")] if k in _M365_CAT}) or ["phishing"]
        loc, delivery = _lc(m.get("deliveryLocation")), _lc(m.get("deliveryAction"))
        action = ("quarantine" if loc == "quarantine" else "block" if delivery == "blocked" or loc in ("dropped", "failed")
                  else "flag")
        sender = _lc((m.get("p1Sender") or {}).get("emailAddress") or (m.get("p2Sender") or {}).get("emailAddress"))
        all_urls = [u for u in list(m.get("urls") or []) + urls if u][:50]
        out.append({"provider_event_id": f"{alert.get('id')}:{m.get('networkMessageId') or i}"[:400],
                    "message_id": str(m.get("internetMessageId") or "")[:998], "sender": sender[:320], "sender_domain": _domain(sender),
                    "recipient": _lc(m.get("recipientEmailAddress"))[:320], "subject": str(m.get("subject") or "")[:1000],
                    "received_at": m.get("receivedDateTime") or alert.get("createdDateTime"), "source_ip": m.get("senderIp"),
                    "spf": "", "dkim": "", "dmarc": "",
                    "urls": [{"url": u[:2000], "domain": _host(u)} for u in all_urls], "categories": cats, "action": action,
                    "action_by": "Microsoft 365 (Defender for Office 365)" if action in ("quarantine", "block") else "none"})
    return out


def m365_sync(settings: Settings, tenant: str, since: str | None) -> tuple[list[dict], str | None, int]:
    token = _m365_token(settings, tenant)
    since = since or (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    flt = f"serviceSource eq 'microsoftDefenderForOffice365' and createdDateTime gt {since}"
    url: str | None = f"{GRAPH}/security/alerts_v2?$filter={quote(flt)}&$top=50"
    alerts: list[dict] = []
    with _client() as c:
        for _ in range(MAX_PAGES):
            if not url:
                break
            r = c.get(url, headers={"Authorization": f"Bearer {token}"})
            if r.status_code in (401, 403):
                raise ConnectorPermissionError(f"Graph refused security alerts (HTTP {r.status_code})")
            if r.status_code != 200:
                raise ConnectorAuthError(f"Graph security alerts answered HTTP {r.status_code}")
            body = r.json()
            alerts.extend(body.get("value") or [])
            url = body.get("@odata.nextLink")
            if url and not url.startswith(GRAPH + "/"):
                url = None       # never follow a link outside Graph
    latest = max((a.get("createdDateTime") or "" for a in alerts), default="") or since
    return [e for a in alerts for e in normalize_m365(a)], latest, len(alerts)


# ---------------------------------------------------------------- Google Workspace
def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _google_token(settings: Settings, admin_email: str) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    cached = _tokens.get(f"gws:{admin_email}")
    if cached and cached[1] - 60 > time.time():
        return cached[0]
    try:
        sa = json.loads(_secret(settings.google_workspace_sa_key_file, "NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE"))
        key = serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
    except (ValueError, KeyError):
        raise ConnectorNotConfigured("NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE is not a service-account JSON key") from None
    now = int(time.time())
    aud = sa.get("token_uri") or "https://oauth2.googleapis.com/token"
    unsigned = (_b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + "." +
                _b64url(json.dumps({"iss": sa["client_email"], "scope": GOOGLE_SCOPE, "aud": aud, "sub": admin_email,
                                    "iat": now, "exp": now + 3600}).encode()))
    sig = key.sign(unsigned.encode(), padding.PKCS1v15(), hashes.SHA256())   # type: ignore[union-attr]
    with _client() as c:
        r = c.post(aud, data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": f"{unsigned}.{_b64url(sig)}"})
    if r.status_code != 200:
        if "unauthorized_client" in r.text:
            raise ConnectorPermissionError(f"Domain-wide delegation of {GOOGLE_SCOPE} is not authorized for the NovrSOC service account")
        raise ConnectorAuthError(f"Google refused the token request (HTTP {r.status_code})")
    body = r.json()
    _tokens[f"gws:{admin_email}"] = (body["access_token"], time.time() + int(body.get("expires_in", 3600)))
    return body["access_token"]


def google_verify(settings: Settings, admin_email: str) -> str:
    token = _google_token(settings, admin_email)
    with _client() as c:
        r = c.get(GOOGLE_REPORTS, params={"maxResults": "1"}, headers={"Authorization": f"Bearer {token}"})
    if r.status_code in (401, 403):
        raise ConnectorPermissionError(f"The Reports API refused Gmail log events (HTTP {r.status_code})")
    if r.status_code != 200:
        raise ConnectorAuthError(f"The Reports API answered HTTP {r.status_code}")
    return "Delegated token issued and Gmail log events are readable."


def _params(ev: dict) -> dict:
    out = {}
    for p in ev.get("parameters") or []:
        if p.get("name") == "message_info":
            for mp in p.get("messageValue", {}).get("parameter") or []:
                out[mp.get("name")] = mp.get("value") or mp.get("multiValue") or mp.get("intValue") or mp.get("boolValue") \
                    or mp.get("multiMessageValue")
    return out


def normalize_google(item: dict) -> list[dict]:
    out = []
    for ev in item.get("events") or []:
        info = _params(ev)
        is_spam = str(info.get("is_spam") or "").lower() == "true"
        spam_cls = str(info.get("spam_classification") or "")
        cats = []
        if "phish" in spam_cls.lower():
            cats.append("phishing")
        elif "malware" in spam_cls.lower():
            cats.append("malware")
        elif is_spam:
            cats.append("spam")
        if not cats:
            continue          # only detections become Email Security events
        sender = _lc(info.get("source", {}).get("address") if isinstance(info.get("source"), dict) else info.get("from"))
        rid = (item.get("id") or {}).get("uniqueQualifier") or ""
        out.append({"provider_event_id": f"{rid}:{info.get('rfc2822_message_id', '')}"[:400],
                    "message_id": str(info.get("rfc2822_message_id") or "")[:998], "sender": sender[:320],
                    "sender_domain": _domain(sender), "recipient": "", "subject": str(info.get("subject") or "")[:1000],
                    "received_at": (item.get("id") or {}).get("time"), "source_ip": info.get("connection_info", {}).get("client_ip")
                    if isinstance(info.get("connection_info"), dict) else None,
                    "spf": "", "dkim": "", "dmarc": "", "urls": [], "categories": cats,
                    "action": "flag" if not is_spam else "quarantine", "action_by": "Google Workspace (Gmail)" if is_spam else "none"})
    return out


def google_sync(settings: Settings, admin_email: str, since: str | None) -> tuple[list[dict], str | None, int]:
    token = _google_token(settings, admin_email)
    since = since or (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    items, page = [], None
    with _client() as c:
        for _ in range(MAX_PAGES):
            params = {"startTime": since, "maxResults": "500", **({"pageToken": page} if page else {})}
            r = c.get(GOOGLE_REPORTS, params=params, headers={"Authorization": f"Bearer {token}"})
            if r.status_code in (401, 403):
                raise ConnectorPermissionError(f"The Reports API refused Gmail log events (HTTP {r.status_code})")
            if r.status_code != 200:
                raise ConnectorAuthError(f"The Reports API answered HTTP {r.status_code}")
            body = r.json()
            items.extend(body.get("items") or [])
            page = body.get("nextPageToken")
            if not page:
                break
    latest = max(((i.get("id") or {}).get("time") or "" for i in items), default="") or since
    return [e for i in items for e in normalize_google(i)], latest, len(items)


def verify(settings: Settings, provider: str, external_id: str) -> str:
    if provider == "microsoft_graph":
        return m365_verify(settings, external_id)
    if provider == "google_workspace":
        return google_verify(settings, external_id)
    raise ConnectorNotConfigured(f"{provider} is not implemented in this release")


def sync(settings: Settings, provider: str, external_id: str, since: str | None):
    if provider == "microsoft_graph":
        return m365_sync(settings, external_id, since)
    if provider == "google_workspace":
        return google_sync(settings, external_id, since)
    raise ConnectorNotConfigured(f"{provider} is not implemented in this release")
