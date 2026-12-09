"""Live Email Security and Brand Protection lookups (ported from legacy backend/src/services/emailsec/authRecords.ts,
phishRisk.ts, rdap.ts and crtsh.ts).

  * DNS over HTTPS (NOVRSOC_DOH_URL, JSON API, e.g. https://cloudflare-dns.com/dns-query): SPF, DMARC, DKIM (common
    selectors) and MX of an organization's registered email domains. Every finding names the record it came from.
  * RDAP (rdap.org bootstrap): whether a lookalike candidate is REGISTERED, with its registration date and registrar.
    404 = not registered. Any other failure is reported as unknown, never as "safe".
  * Certificate transparency (crt.sh): certificates naming the brand label on domains the organization does not own.
  * Risk: every point comes from a named signal with its evidence. Similarity alone never exceeds "low".

Each call is bounded (timeout, result caps) and never follows a link the lookup returned.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

import httpx

TIMEOUT = 10.0
UA = {"User-Agent": "NovrSOC-protection/2 (+managed security service)", "Accept": "application/json"}
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp", "mxvault")

# Tests replace this with a mock transport.
transport: httpx.BaseTransport | None = None


class LookupFailed(RuntimeError):
    pass


def _client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, headers=UA, transport=transport, follow_redirects=False)


# ---------------------------------------------------------------- DNS over HTTPS
def txt(doh_url: str, name: str) -> list[str]:
    return [r.strip('"').replace('" "', "") for r in _doh(doh_url, name, "TXT")]


def _doh(doh_url: str, name: str, rtype: str) -> list[str]:
    try:
        with _client() as c:
            r = c.get(doh_url, params={"name": name, "type": rtype}, headers={"Accept": "application/dns-json"})
    except httpx.HTTPError as e:
        raise LookupFailed(f"DNS lookup of {name} failed ({type(e).__name__})") from None
    if r.status_code != 200:
        raise LookupFailed(f"DNS lookup of {name} answered HTTP {r.status_code}")
    body = r.json()
    if body.get("Status") not in (0, 3):    # 3 = NXDOMAIN: the record does not exist
        raise LookupFailed(f"DNS lookup of {name} failed (rcode {body.get('Status')})")
    return [a.get("data", "") for a in body.get("Answer") or [] if a.get("data")]


def parse_spf(records: list[str]) -> dict:
    spf = [t for t in records if re.match(r"^v=spf1(\s|$)", t.strip(), re.I)]
    out = {"present": bool(spf), "record": spf[0] if spf else None, "all": None, "errors": [], "warnings": [], "recommendations": []}
    if not spf:
        out["errors"].append("No SPF record is published.")
        out["recommendations"].append('Publish a TXT record starting "v=spf1" listing every service allowed to send, ending in "~all" or "-all".')
        return out
    if len(spf) > 1:
        out["errors"].append("More than one SPF record is published: receivers treat that as a permanent error.")
    rec = spf[0].lower()
    m = re.search(r"([+\-~?]?)all\b", rec)
    out["all"] = (m.group(1) or "+") if m else None
    lookups = len(re.findall(r"\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", rec))
    if lookups > 10:
        out["errors"].append(f"{lookups} DNS-querying mechanisms: SPF allows at most 10.")
    if out["all"] == "+":
        out["errors"].append('"+all" authorises every server on the internet: SPF gives no protection.')
    elif out["all"] == "?":
        out["warnings"].append('"?all" is neutral: unlisted senders are not failed.')
    elif out["all"] is None:
        out["warnings"].append('The record has no "all" mechanism.')
        out["recommendations"].append('End the record with "~all" or "-all".')
    return out


def parse_dmarc(records: list[str]) -> dict:
    recs = [t for t in records if re.match(r"^v=DMARC1", t.strip(), re.I)]
    out = {"present": bool(recs), "record": recs[0] if recs else None, "policy": None, "subdomain_policy": None, "rua": None,
           "pct": 100, "errors": [], "warnings": [], "recommendations": []}
    if not recs:
        out["errors"].append("No DMARC record is published at _dmarc.<domain>.")
        out["recommendations"].append('Start with "v=DMARC1; p=none; rua=mailto:<reports address>", then move to quarantine and reject.')
        return out
    tags = {}
    for part in recs[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    p = tags.get("p", "").lower()
    out["policy"] = p if p in ("none", "quarantine", "reject") else None
    out["subdomain_policy"] = tags.get("sp", "").lower() or None
    out["rua"] = tags.get("rua")
    try:
        out["pct"] = int(tags.get("pct", "100"))
    except ValueError:
        out["errors"].append("pct is not a number.")
    if out["policy"] is None:
        out["errors"].append("The record has no valid p= policy (none, quarantine or reject).")
    elif out["policy"] == "none":
        out["warnings"].append("p=none only monitors: messages that fail DMARC are still delivered.")
        out["recommendations"].append("Once reports show every legitimate sender passing, move to p=quarantine, then p=reject.")
    if not out["rua"]:
        out["warnings"].append("No rua= address: no aggregate reports are received.")
    if out["pct"] < 100:
        out["warnings"].append(f"pct={out['pct']}: the policy applies to only part of the mail.")
    return out


def parse_dkim(selector: str, records: list[str]) -> dict | None:
    recs = [t for t in records if "p=" in t]
    if not recs:
        return None
    key = re.search(r"\bp=([^;]*)", recs[0])
    pub = (key.group(1).strip() if key else "")
    bits = int(len(pub) * 6 / 8 * 8 / 1.13) if pub else 0     # rough: RSA modulus from base64 SPKI length
    out = {"selector": selector, "revoked": pub == "", "testing": bool(re.search(r"\bt=y", recs[0])), "approx_bits": bits,
           "warnings": []}
    if out["revoked"]:
        out["warnings"].append("The key is revoked (empty p=).")
    elif bits and bits < 1800:
        out["warnings"].append("The key is shorter than 2048 bits; rotate it.")
    if out["testing"]:
        out["warnings"].append("t=y: the domain is in DKIM testing mode.")
    return out


def check_domain(doh_url: str, domain: str) -> dict:
    """SPF, DMARC, DKIM (common selectors) and MX of one domain, with a 0..100 authentication score."""
    spf = parse_spf(txt(doh_url, domain))
    dmarc = parse_dmarc(txt(doh_url, f"_dmarc.{domain}"))
    dkim = [d for d in (parse_dkim(s, txt(doh_url, f"{s}._domainkey.{domain}")) for s in DKIM_SELECTORS) if d]
    mx = _doh(doh_url, domain, "MX")
    score = 0
    score += 20 if spf["present"] and not spf["errors"] else 0
    score += 10 if spf["all"] in ("-", "~") else 0
    score += 15 if dmarc["present"] and not dmarc["errors"] else 0
    score += {"reject": 25, "quarantine": 15, "none": 5}.get(dmarc["policy"] or "", 0)
    score += 10 if dmarc["rua"] else 0
    score += 20 if any(not d["revoked"] for d in dkim) else 0
    return {"domain": domain, "checked_at": datetime.now(timezone.utc).isoformat(), "spf": spf, "dmarc": dmarc, "dkim": dkim,
            "dkim_note": "DKIM can only be checked under known selectors: none found is not proof it is missing." if not dkim else "",
            "mx": mx[:20], "score": min(100, score),
            "status": "healthy" if score >= 80 else "warning" if score >= 45 else "critical"}


# ---------------------------------------------------------------- RDAP and certificate transparency
def rdap(domain: str) -> dict:
    """{'registered': True/False/None, 'created': iso|None, 'registrar': str|None, 'age_days': int|None, 'error': str|None}"""
    try:
        with httpx.Client(timeout=TIMEOUT, headers=UA, transport=transport, follow_redirects=True, max_redirects=3) as c:
            r = c.get(f"https://rdap.org/domain/{domain}")
    except httpx.HTTPError as e:
        return {"registered": None, "created": None, "registrar": None, "age_days": None, "error": type(e).__name__}
    if r.status_code == 404:
        return {"registered": False, "created": None, "registrar": None, "age_days": None, "error": None}
    if r.status_code != 200:
        return {"registered": None, "created": None, "registrar": None, "age_days": None, "error": f"HTTP {r.status_code}"}
    body = r.json()
    created = next((e.get("eventDate") for e in body.get("events") or [] if e.get("eventAction") == "registration"), None)
    registrar = None
    for ent in body.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = str(item[3])[:200]
    age = None
    if created:
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).days
        except ValueError:
            age = None
    return {"registered": True, "created": created, "registrar": registrar, "age_days": age, "error": None}


def certificates(label: str, owned: set[str], limit: int = 50) -> list[dict]:
    """Certificates (crt.sh) whose names contain the brand label, on domains the organization does not own."""
    try:
        with _client() as c:
            r = c.get("https://crt.sh/", params={"q": f"%{label}%", "output": "json", "exclude": "expired"})
    except httpx.HTTPError as e:
        raise LookupFailed(f"certificate transparency lookup failed ({type(e).__name__})") from None
    if r.status_code != 200:
        raise LookupFailed(f"certificate transparency lookup answered HTTP {r.status_code}")
    seen, out = set(), []
    for row in r.json()[:2000]:
        for name in str(row.get("name_value", "")).lower().split("\n"):
            name = name.strip().lstrip("*.")
            if not name or name in seen or any(name == d or name.endswith("." + d) for d in owned):
                continue
            seen.add(name)
            out.append({"name": name, "issuer": str(row.get("issuer_name", ""))[:200], "not_before": row.get("not_before"),
                        "crt_sh_id": row.get("id")})
            if len(out) >= limit:
                return out
    return out


def risk(*, technique: str | None, age_days: int | None, ti_hits: list[str], has_mx: bool = False,
         young_days: int = 30) -> tuple[str, int, list[dict]]:
    """Explainable risk: (risk, score, signals). Similarity alone stays 'low'; a TI listing is at least 'high'."""
    s: list[dict] = []
    if technique == "homoglyph":
        s.append({"id": "homoglyph", "label": "Visually identical to the brand domain", "points": 20})
    elif technique:
        s.append({"id": "lookalike", "label": f"Look-alike of the brand domain ({technique})", "points": 12})
    if age_days is not None and age_days <= young_days:
        s.append({"id": "young_domain", "label": f"Registered {age_days} day(s) ago", "points": 15})
    if has_mx:
        s.append({"id": "mail_exchanger", "label": "Publishes a mail exchanger (can send or receive phishing mail)", "points": 10})
    for h in ti_hits:
        s.append({"id": "threat_intel", "label": f"Threat intelligence: {h}", "points": 45})
    score = sum(x["points"] for x in s)
    level = ("critical" if score >= 80 else "high" if score >= 55 else "medium" if score >= 30 else "low" if score > 0
             else "informational")
    if ti_hits and level not in ("high", "critical"):
        level = "high"
    behaviour = any(x["id"] in ("young_domain", "threat_intel", "mail_exchanger") for x in s)
    if not behaviour and level in ("medium", "high", "critical"):
        level = "low"
    return level, score, s
