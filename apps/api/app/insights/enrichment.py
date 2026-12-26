"""Threat-intelligence enrichment: reputation of one observable from external providers, under explicit control.

A lookup SENDS the observable to a third party, so it happens only when ALL hold: the provider is implemented here, the
host has its credential file (Settings.ti_enrichment_key_dir/<provider>.key, 0400), the organization has recorded consent for
that provider (ti_enrichment_consent), and a person asked for the lookup. Nothing enriches automatically. A private, loopback or
otherwise non-routable address, and a name that is not a public domain, is never sent. Fixed provider hosts only; no redirect
is followed; lookups are read-only (no sample or URL is submitted for scanning).

Every outcome is distinct and stored: `hit`, `no_hit` (the provider answered: nothing known, NOT proof of safety), `timeout`,
`unavailable` (provider error or no answer), `rate_limited`. A repeated lookup inside the cache window is served from the
stored result and calls nobody.

Not implemented on purpose (see the legacy capability map in the engineering documents): LeakIX (asset reconnaissance) and MISP (read through the
STIX/TAXII path from the owner's MISP, never a direct adapter that sends customer data). VirusTotal is available but its terms
(retention of looked-up observables) need the owner's licence review; consent text must say so.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.config import Settings

# Tests replace this with a mock transport.
transport: httpx.BaseTransport | None = None

TYPES = ("ipv4", "ipv6", "domain", "url", "sha256")
_DOMAIN = re.compile(r"^([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,63}$")


@dataclass(frozen=True)
class Provider:
    key: str
    label: str
    types: tuple[str, ...]
    sends: str                      # what leaves the platform
    note: str


PROVIDERS: dict[str, Provider] = {p.key: p for p in (
    Provider("abuseipdb", "AbuseIPDB", ("ipv4", "ipv6"), "the IP address", "Community abuse reports; free tier is rate limited."),
    Provider("virustotal", "VirusTotal", ("ipv4", "ipv6", "domain", "url", "sha256"), "the IP, domain, URL or hash",
             "Looked-up observables may be retained and visible to VirusTotal's customers; the licence terms need owner review."),
    Provider("greynoise", "GreyNoise (community)", ("ipv4",), "the IP address", "Internet-noise classification; community API is rate limited."),
    Provider("urlhaus", "abuse.ch URLhaus", ("url", "domain"), "the URL or domain", "Malware distribution URLs; needs an abuse.ch Auth-Key."),
    Provider("threatfox", "abuse.ch ThreatFox", ("ipv4", "domain", "url", "sha256"), "the observable", "Indicators of compromise; needs an abuse.ch Auth-Key."),
    Provider("ripestat", "RIPEstat (ASN context)", ("ipv4", "ipv6"), "the IP address", "Network and ASN context only; no verdict. No key."),
)}
NOT_IMPLEMENTED = {"leakix": "Asset reconnaissance, not alert enrichment; parked.",
                   "misp": "Read through STIX/TAXII from the owner's MISP; no direct adapter that sends customer data."}
KEYLESS = {"ripestat"}


class NotExternal(ValueError):
    pass


def check_external(kind: str, value: str) -> str:
    """The normalized observable, or NotExternal when it must never leave the platform."""
    v = value.strip()
    if kind in ("ipv4", "ipv6"):
        ip = ipaddress.ip_address(v)
        if not ip.is_global or ip.is_multicast:
            raise NotExternal("Private, loopback, link-local and reserved addresses are never sent to a provider")
        return str(ip)
    if kind == "domain":
        v = v.lower().rstrip(".")
        if not _DOMAIN.match(v) or v.endswith((".local", ".internal", ".lan", ".corp", ".home", ".test", ".invalid", ".example", ".localhost")):
            raise NotExternal("Not a public domain name")
        return v
    if kind == "url":
        u = httpx.URL(v)
        if u.scheme not in ("http", "https") or not u.host:
            raise NotExternal("Not an http(s) URL")
        try:
            check_external("ipv4" if "." in u.host and u.host.replace(".", "").isdigit() else "domain", u.host)
        except (ValueError, NotExternal):
            raise NotExternal("The URL's host is not a public name or address")
        return v[:2048]
    if kind == "sha256":
        if not re.fullmatch(r"[0-9a-fA-F]{64}", v):
            raise NotExternal("Not a SHA-256 hash")
        return v.lower()
    raise NotExternal("Unsupported observable type")


def credential(settings: Settings, provider: str) -> str | None:
    if provider in KEYLESS:
        return ""
    d = settings.ti_enrichment_key_dir.strip()
    if not d:
        return None
    f = Path(d) / f"{provider}.key"            # provider is a registry key: never user input
    try:
        k = f.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return k or None


def _client(settings: Settings) -> httpx.Client:
    return httpx.Client(timeout=float(settings.ti_enrichment_timeout_seconds), follow_redirects=False, transport=transport,  # nosec B113 -- timeout is set
                        headers={"User-Agent": "NovrSOC-enrichment/2", "Accept": "application/json"})


Result = tuple[str, str, int | None, dict]       # outcome, verdict, score, bounded detail


def _verdict(score: int | None, hit: bool) -> str:
    if not hit or score is None:
        return "unknown"
    return "malicious" if score >= 75 else "suspicious" if score >= 25 else "benign"


def _abuseipdb(c: httpx.Client, key: str, kind: str, v: str) -> Result:
    r = c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": v, "maxAgeInDays": 90}, headers={"Key": key})
    d = (r.json().get("data") or {}) if r.status_code == 200 else {}
    if r.status_code == 200:
        score = int(d.get("abuseConfidenceScore") or 0)
        reports = int(d.get("totalReports") or 0)
        return ("hit" if reports else "no_hit", _verdict(score, bool(reports)) if reports else "unknown", score if reports else None,
                {"total_reports": reports, "country": str(d.get("countryCode") or "")[:2], "isp": str(d.get("isp") or "")[:120]})
    return _http_fail(r)


def _virustotal(c: httpx.Client, key: str, kind: str, v: str) -> Result:
    path = {"ipv4": f"ip_addresses/{v}", "ipv6": f"ip_addresses/{v}", "domain": f"domains/{v}", "sha256": f"files/{v}",
            "url": "urls/" + base64.urlsafe_b64encode(v.encode()).decode().rstrip("=")}[kind]
    r = c.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    if r.status_code == 404:
        return "no_hit", "unknown", None, {}
    if r.status_code != 200:
        return _http_fail(r)
    stats = ((r.json().get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    total = sum(int(x) for x in stats.values() if isinstance(x, int)) or 1
    score = min(100, round(100 * (mal + sus / 2) / total * 4))       # engines agreeing; a handful of detections is already notable
    verdict = "malicious" if mal >= 5 else "suspicious" if mal + sus >= 1 else "benign"
    return "hit", verdict, score, {"malicious": mal, "suspicious": sus, "engines": total}


def _greynoise(c: httpx.Client, key: str, kind: str, v: str) -> Result:
    r = c.get(f"https://api.greynoise.io/v3/community/{v}", headers={"key": key})
    if r.status_code == 404:
        return "no_hit", "unknown", None, {}
    if r.status_code != 200:
        return _http_fail(r)
    d = r.json()
    cls = str(d.get("classification") or "unknown")
    return "hit", {"malicious": "malicious", "benign": "benign"}.get(cls, "unknown"), None, {
        "classification": cls[:20], "noise": bool(d.get("noise")), "riot": bool(d.get("riot")), "name": str(d.get("name") or "")[:120]}


def _urlhaus(c: httpx.Client, key: str, kind: str, v: str) -> Result:
    ep, field = ("url", "url") if kind == "url" else ("host", "host")
    r = c.post(f"https://urlhaus-api.abuse.ch/v1/{ep}/", data={field: v}, headers={"Auth-Key": key})
    if r.status_code != 200:
        return _http_fail(r)
    d = r.json()
    if d.get("query_status") != "ok":
        return "no_hit", "unknown", None, {}
    return "hit", "malicious", 90, {"url_count": int(d.get("url_count") or 1), "threat": str(d.get("threat") or "")[:60],
                                    "status": str(d.get("url_status") or "")[:20]}


def _threatfox(c: httpx.Client, key: str, kind: str, v: str) -> Result:
    r = c.post("https://threatfox-api.abuse.ch/api/v1/", content=json.dumps({"query": "search_ioc", "search_term": v}),
               headers={"Auth-Key": key, "Content-Type": "application/json"})
    if r.status_code != 200:
        return _http_fail(r)
    d = r.json()
    rows = d.get("data") if d.get("query_status") == "ok" and isinstance(d.get("data"), list) else []
    if not rows:
        return "no_hit", "unknown", None, {}
    top = rows[0]
    return "hit", "malicious", int(top.get("confidence_level") or 50), {"malware": str(top.get("malware_printable") or "")[:80],
                                                                       "threat_type": str(top.get("threat_type") or "")[:60], "matches": len(rows)}


def _ripestat(c: httpx.Client, key: str, kind: str, v: str) -> Result:
    r = c.get("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": v})
    if r.status_code != 200:
        return _http_fail(r)
    d = r.json().get("data") or {}
    asns = [{"asn": a.get("asn"), "holder": str(a.get("holder") or "")[:120]} for a in (d.get("asns") or [])[:5]]
    return ("hit" if asns else "no_hit"), "unknown", None, {"prefix": str(d.get("resource") or "")[:64], "asns": asns}


def _http_fail(r: httpx.Response) -> Result:
    if r.status_code == 429:
        return "rate_limited", "unknown", None, {}
    return "unavailable", "unknown", None, {"http_status": r.status_code}


_ADAPTERS = {"abuseipdb": _abuseipdb, "virustotal": _virustotal, "greynoise": _greynoise, "urlhaus": _urlhaus, "threatfox": _threatfox,
             "ripestat": _ripestat}


def provider_state(conn: Connection, settings: Settings, org_id: uuid.UUID) -> list[dict]:
    consent = {r.provider: r for r in conn.execute(text("SELECT * FROM novrsoc.ti_enrichment_consent WHERE org_id = :o"), {"o": org_id})}
    out = []
    for p in PROVIDERS.values():
        c = consent.get(p.key)
        has_key = credential(settings, p.key) is not None
        enabled = bool(c and c.enabled)
        out.append({"provider": p.key, "label": p.label, "types": list(p.types), "sends": p.sends, "note": p.note, "credential_present": has_key,
                    "consented": enabled, "consent_note": c.consent_note if c else "", "decided_at": c.decided_at if c else None,
                    "state": "ready" if has_key and enabled else "needs_consent" if has_key else "no_credential"})
    for k, why in NOT_IMPLEMENTED.items():
        out.append({"provider": k, "label": k, "types": [], "sends": "", "note": why, "credential_present": False, "consented": False,
                    "consent_note": "", "decided_at": None, "state": "not_implemented"})
    return out


def enrich(conn: Connection, settings: Settings, org_id: uuid.UUID, user_id: uuid.UUID | None, kind: str, value: str, *,
           refresh: bool = False) -> list[dict]:
    """Look the observable up with every ready provider that supports its type. Raises NotExternal for a value that must stay local."""
    value = check_external(kind, value)
    consent = {r.provider for r in conn.execute(text("SELECT provider FROM novrsoc.ti_enrichment_consent WHERE org_id = :o AND enabled"), {"o": org_id})}
    results: list[dict] = []
    for p in PROVIDERS.values():
        if kind not in p.types:
            continue
        base = {"provider": p.key, "label": p.label}
        if p.key not in consent:
            results.append({**base, "outcome": "not_enabled", "verdict": "unknown", "score": None, "detail": {"reason": "No consent recorded for this organization"}, "cached": False})
            continue
        key = credential(settings, p.key)
        if key is None:
            results.append({**base, "outcome": "not_configured", "verdict": "unknown", "score": None, "detail": {"reason": "No credential on this installation"}, "cached": False})
            continue
        if not refresh:
            c = conn.execute(text("""SELECT * FROM novrsoc.ti_enrichment_results WHERE org_id = :o AND observable_type = :t AND observable_value = :v
                                     AND provider = :p AND expires_at > now() AND outcome IN ('hit', 'no_hit') ORDER BY observed_at DESC LIMIT 1"""),
                             {"o": org_id, "t": kind, "v": value, "p": p.key}).first()
            if c:
                results.append({**base, "outcome": c.outcome, "verdict": c.verdict, "score": c.score, "detail": c.detail, "cached": True, "observed_at": c.observed_at})
                continue
        try:
            with _client(settings) as http:
                outcome, verdict, score, detail = _ADAPTERS[p.key](http, key, kind, value)
        except httpx.TimeoutException:
            outcome, verdict, score, detail = "timeout", "unknown", None, {}
        except Exception as e:                      # network error, bad JSON: the provider gave no usable answer
            outcome, verdict, score, detail = "unavailable", "unknown", None, {"error": type(e).__name__}
        ttl = f"{settings.ti_enrichment_cache_hours} hours" if outcome in ("hit", "no_hit") else "10 minutes"
        row = conn.execute(text("""INSERT INTO novrsoc.ti_enrichment_results (org_id, observable_type, observable_value, provider, outcome, verdict,
                                     score, detail, requested_by, expires_at)
                                   VALUES (:o, :t, :v, :p, :out, :ver, :s, CAST(:d AS jsonb), :u, now() + CAST(:ttl AS interval))
                                   RETURNING observed_at"""),
                           {"o": org_id, "t": kind, "v": value, "p": p.key, "out": outcome, "ver": verdict, "s": score,
                            "d": json.dumps(detail), "u": user_id, "ttl": ttl}).one()
        results.append({**base, "outcome": outcome, "verdict": verdict, "score": score, "detail": detail, "cached": False, "observed_at": row.observed_at})
    return results
