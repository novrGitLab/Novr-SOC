"""Analyst-requested enrichment for a single public, TLP-clear indicator."""
from __future__ import annotations

import argparse
import hashlib
from ipaddress import ip_address, ip_network
from pathlib import Path
from uuid import UUID
import json
import re

import httpx

from app.core.errors import ApiError


def public_ip(value):
    ip = ip_address(value)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "scope_id", None):
        raise ValueError("A globally routable unicast IP is required")
    if ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo):
        raise ValueError("A native IPv6 address is required")
    return ip


def read_json(url, *, headers=None, params=None):
    try:
        with httpx.stream("GET", url, params=params, headers=headers, timeout=8, follow_redirects=False) as response:
            if response.status_code == 404 or (url.startswith("https://rdap.afrinic.net/") and response.is_redirect):
                return None
            if response.status_code == 429:
                raise ApiError(429, "provider_quota", "The provider's lookup quota has been reached.")
            response.raise_for_status()
            buf = bytearray()
            for part in response.iter_bytes():
                buf.extend(part)
                if len(buf) > 1_000_000:
                    raise ValueError("response too large")
            return json.loads(buf)
    except (httpx.HTTPError, ValueError):
        raise ApiError(502, "provider_unavailable", "The provider could not return a valid response.") from None


def country(code):
    return code if isinstance(code, str) and re.fullmatch("[A-Z]{2}", code) else None


def lookup(provider, value, key="", *, fetch=read_json):
    ip = public_ip(value)
    try:
        if provider == "ripestat":
            payload = fetch("https://stat.ripe.net/data/network-info/data.json", params={"resource": str(ip)})
            if payload is None:
                return {}
            if payload["status"] != "ok":
                raise ValueError("invalid response")
            data = payload["data"]
            prefix = data.get("prefix")
            if not prefix:
                return {}
            if ip not in ip_network(prefix):
                raise ValueError("mismatched response")
            return {"Routing prefix": prefix, "Origin ASNs": ", ".join(str(int(n)) for n in data.get("asns", []))}

        if provider == "afrinic":
            data = fetch(f"https://rdap.afrinic.net/rdap/ip/{ip}")
            if not data:
                return {}
            start, end = ip_address(data["startAddress"]), ip_address(data["endAddress"])
            if not start <= ip <= end or data["objectClassName"] != "ip network":
                raise ValueError("mismatched response")
            result = {"Registered range": f"{start} – {end}", "Registration country": country(data.get("country"))}
            return {k: v for k, v in result.items() if v}

        if provider == "ipregistry":
            if not key:
                raise ApiError(503, "provider_unconfigured", "Ipregistry credentials are not configured.")
            data = fetch(f"https://api.ipregistry.co/{ip}", headers={"Authorization": f"ApiKey {key}"},
                         params={"fields": "ip,location.country.code,location.city"})
            if data is None:
                return {}
            if ip_address(data["ip"]) != ip:
                raise ValueError("mismatched response")
            location = data["location"]
            result = {"Estimated country": country((location.get("country") or {}).get("code")),
                      "Estimated city": (location.get("city") or "")[:100]}
            return {k: v for k, v in result.items() if v}
        raise ValueError("unknown provider")
    except (KeyError, TypeError, ValueError):
        raise ApiError(502, "provider_data_invalid", "The provider returned an unexpected record.") from None


def enrich_indicator(conn, org, indicator, provider, key, *, fetch=read_json):
    from sqlalchemy import text
    from app.db.session import set_context

    set_context(conn, org_id=org)
    row = conn.execute(text("""SELECT type,value,tlp FROM novrsoc.ti_indicators
                               WHERE id=:i AND org_id=:o FOR SHARE"""), {"i": indicator, "o": org}).first()
    if row is None or row.type not in ("ipv4", "ipv6") or row.tlp != "clear":
        raise ValueError("An IP indicator marked TLP:CLEAR in the approved organization is required")
    public_ip(row.value)
    subject = str(indicator)
    conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k,0))"), {"k": f"ip-context:{org}:{subject}:{provider}"})
    cached = conn.scalar(text("""SELECT id FROM novrsoc.ti_snapshots WHERE kind='ioc' AND subject=:s
        AND captured_by IS NULL AND content->>'provider'=:p AND content->>'format'='ip-context.v1'
        AND captured_at > now() - interval '1 day' LIMIT 1"""), {"s": subject, "p": provider})
    if cached:
        return "cached"
    data = lookup(provider, row.value, key, fetch=fetch)
    content = json.dumps({"format": "ip-context.v1", "provider": provider, "fields": data}, sort_keys=True)
    conn.execute(text("""INSERT INTO novrsoc.ti_snapshots(org_id,kind,subject,content,sha256,reason,captured_label)
        VALUES (:o,'ioc',:s,CAST(:c AS jsonb),:h,:reason,'CTI connector')"""),
        {"o": org, "s": subject, "c": content, "h": hashlib.sha256(content.encode()).hexdigest(),
         "reason": f"{provider} public IP enrichment"})
    return "stored" if data else "no record"


def main():
    parser = argparse.ArgumentParser(description="Look up one approved public indicator, or run a public reference test.")
    parser.add_argument("provider", choices=("afrinic", "ripestat", "ipregistry"))
    subjects = parser.add_mutually_exclusive_group(required=True)
    subjects.add_argument("--sample", choices=("196.1.0.1", "1.1.1.1", "8.8.8.8"))
    subjects.add_argument("--indicator", type=UUID)
    parser.add_argument("--org", type=UUID)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--approvals", type=Path, default=Path("/run/novrsoc-connectors/ip-context-approvals.json"))
    args = parser.parse_args()
    key = args.key_file.read_text().strip() if args.key_file else ""
    if args.sample:
        print(json.dumps(lookup(args.provider, args.sample, key), ensure_ascii=True))
        return
    if not args.org or not args.approvals.is_file():
        parser.error("A tenant and its explicit provider approval are required")
    allowed = json.loads(args.approvals.read_text()).get(str(args.org), [])
    if not isinstance(allowed, list) or args.provider not in allowed:
        parser.error("This provider is not approved for this organization")
    from app.core.config import Settings
    from app.db.session import init_engine
    engine = init_engine(Settings().database_url.get_secret_value())
    try:
        with engine.begin() as conn:
            result = enrich_indicator(conn, args.org, args.indicator, args.provider, key)
        print(result)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
