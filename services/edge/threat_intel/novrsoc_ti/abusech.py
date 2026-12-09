"""abuse.ch community feeds (ThreatFox, URLhaus) as STIX 2.1 indicators for the organization-scoped feeder.

Each source fetches the provider's RECENT list (nothing about the organization is sent: only the query), with the
abuse.ch Auth-Key in the `Auth-Key` HTTP header (read from a 0400 file; never in a URL, never logged). Answers are
bounded in size and time. Every record becomes a STIX 2.1 indicator (pattern on the IOC, confidence, first/last seen,
provider reference, licence note) and then passes the shared validator (novrsoc_contracts.stix21) like TAXII objects.
IOC values are DATA: URLs are never fetched, hosts never contacted. A match is an intelligence signal, never an action.

Licensing: the community APIs are free under abuse.ch fair-use principles; commercial (for-profit) use may need the paid
abuse.ch/Spamhaus commercial API. A source is used only when enabled in config.json (disabled by default).
"""
from __future__ import annotations

import ipaddress
import json
import ssl
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from .taxii import TaxiiError

MAX_BYTES = 32 * 1024 * 1024
NS = uuid.UUID("6f1f3a66-1c3b-4c2e-9a8e-0b6d7f5d2c11")   # deterministic indicator ids: the same IOC is the same object
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"     # a static file: no Auth-Key
LICENCE = "abuse.ch community data under its fair-use terms; commercial use may require the abuse.ch/Spamhaus commercial API"


def _ts(v: Optional[str]) -> str:
    """abuse.ch timestamps ('2026-11-20 10:01:02 UTC') as STIX timestamps; now when missing or unreadable."""
    try:
        d = datetime.strptime((v or "").replace(" UTC", "").strip(), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        d = datetime.now(timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _until(seen: Optional[str], valid_from: str, ttl_days: int) -> str:
    base = datetime.strptime(_ts(seen), "%Y-%m-%dT%H:%M:%S.000Z").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    until = max(base, now) + timedelta(days=max(1, min(365, ttl_days)))
    vf = datetime.strptime(valid_from, "%Y-%m-%dT%H:%M:%S.000Z").replace(tzinfo=timezone.utc)
    return max(until, vf + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _q(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def pattern_for(ioc_type: str, value: str) -> Optional[str]:
    """A STIX pattern for one IOC, or None for an unsupported or malformed one."""
    v = (value or "").strip()
    if not v or len(v) > 2048:
        return None
    if ioc_type in ("ip:port", "ip"):
        host = v.rsplit(":", 1)[0] if ioc_type == "ip:port" else v
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return None
        return f"[{'ipv4-addr' if ip.version == 4 else 'ipv6-addr'}:value = '{ip}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{_q(v.lower())}']"
    if ioc_type == "url":
        return f"[url:value = '{_q(v)}']"
    hashes = {"md5_hash": ("MD5", 32), "sha1_hash": ("SHA-1", 40), "sha256_hash": ("SHA-256", 64)}
    if ioc_type in hashes:
        name, n = hashes[ioc_type]
        if len(v) == n and all(c in "0123456789abcdefABCDEF" for c in v):
            return f"[file:hashes.'{name}' = '{v.lower()}']"
    return None


def indicator(source: str, ioc_type: str, value: str, *, name: str, confidence: Optional[int], first_seen: Optional[str],
              last_seen: Optional[str], reference: str, labels: list, ttl_days: int = 30) -> Optional[dict]:
    """valid_until = last seen (or first seen) + ttl_days: an IOC the provider keeps listing is extended on every poll
    (the API keeps the later expiry); one it stops listing expires."""
    pat = pattern_for(ioc_type, value)
    if pat is None:
        return None
    created = _ts(first_seen)
    obj = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(NS, f'{source}|{pat}')}",
           "created": created, "modified": _ts(last_seen) if last_seen else created, "name": name[:200],
           "pattern": pat, "pattern_type": "stix", "valid_from": created,
           "valid_until": _until(last_seen or first_seen, created, ttl_days),
           "labels": [str(x)[:64] for x in labels if x][:10],
           "external_references": [{"source_name": source, "url": reference, "description": LICENCE}] if reference
           else [{"source_name": source, "description": LICENCE}]}
    if confidence is not None:
        obj["confidence"] = max(0, min(100, int(confidence)))
    return obj


def _post(url: str, auth_key: Optional[str], body: Optional[bytes], ca: Optional[str], opener=None) -> dict:
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    op = opener or urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    # ThreatFox takes a JSON POST; URLhaus "recent" is a GET (a POST is answered 405); Feodo is a keyless GET
    headers = {"Content-Type": "application/json", "User-Agent": "novrsoc-ti"}
    if auth_key:
        headers["Auth-Key"] = auth_key
    req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET", headers=headers)
    try:
        with op.open(req, timeout=60) as r:
            raw = r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise TaxiiError(f"provider answered {e.code}" + (" (Auth-Key refused)" if e.code in (401, 403) else ""), e.code) from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise TaxiiError(f"provider not reachable: {type(e).__name__}") from None
    if len(raw) > MAX_BYTES:
        raise TaxiiError(f"provider answer exceeds {MAX_BYTES} bytes")
    try:
        return json.loads(raw)
    except ValueError:
        raise TaxiiError("provider answer is not JSON") from None


def threatfox(auth_key: str, days: int = 1, ca: Optional[str] = None, opener=None, ttl_days: int = 30) -> list:
    d = _post(THREATFOX_URL, auth_key, json.dumps({"query": "get_iocs", "days": max(1, min(7, days))}).encode(), ca, opener)
    if d.get("query_status") not in ("ok", "no_result"):
        raise TaxiiError(f"ThreatFox query_status {d.get('query_status')}")
    out = []
    for r in d.get("data") or []:
        o = indicator("ThreatFox", r.get("ioc_type", ""), r.get("ioc", ""), confidence=r.get("confidence_level"),
                      name=f"ThreatFox {r.get('threat_type', 'ioc')}: {r.get('malware_printable') or r.get('malware') or 'unknown'}",
                      first_seen=r.get("first_seen"), last_seen=r.get("last_seen"),
                      reference=f"https://threatfox.abuse.ch/ioc/{r.get('id')}/" if r.get("id") else "",
                      labels=[r.get("threat_type"), r.get("malware")] + list(r.get("tags") or []), ttl_days=ttl_days)
        if o:
            out.append(o)
    return out


def urlhaus(auth_key: str, limit: int = 1000, ca: Optional[str] = None, opener=None, ttl_days: int = 14) -> list:
    d = _post(URLHAUS_URL.format(limit=max(1, min(1000, limit))), auth_key, None, ca, opener)
    if d.get("query_status") not in ("ok", "no_results"):
        raise TaxiiError(f"URLhaus query_status {d.get('query_status')}")
    out = []
    for r in d.get("urls") or []:
        o = indicator("URLhaus", "url", r.get("url", ""), confidence=None, first_seen=r.get("date_added"), last_seen=None,
                      name=f"URLhaus {r.get('threat') or 'malware_download'} ({r.get('url_status') or 'unknown'})",
                      reference=r.get("urlhaus_reference") or "", labels=[r.get("threat")] + list(r.get("tags") or []), ttl_days=ttl_days)
        if o:
            out.append(o)
    return out


def feodo(ca: Optional[str] = None, opener=None, ttl_days: int = 14) -> list:
    """Feodo Tracker: abuse.ch's botnet command-and-control blocklist (a short list of currently known C2 servers). Keyless.
    An online C2 is high confidence; an offline one is kept at low confidence until it expires."""
    d = _post(FEODO_URL, None, None, ca, opener)
    if not isinstance(d, list):
        raise TaxiiError("Feodo Tracker answer is not a list")
    out = []
    for r in d[:5000]:
        if not isinstance(r, dict):
            continue
        ip = str(r.get("ip_address") or "")
        online = str(r.get("status") or "").lower() == "online"
        last = r.get("last_online")
        last = f"{last} 00:00:00" if isinstance(last, str) and len(last) == 10 else last
        o = indicator("FeodoTracker", "ip", ip, confidence=90 if online else 40,
                      name=f"Feodo Tracker C2 ({r.get('malware') or 'unknown'}, {'online' if online else 'offline'})",
                      first_seen=r.get("first_seen"), last_seen=last,
                      reference=f"https://feodotracker.abuse.ch/browse/host/{ip}/" if ip else "",
                      labels=["botnet_cc", r.get("malware")], ttl_days=ttl_days)
        if o:
            out.append(o)
    return out
