"""Scheduled, keyless CVE enrichment: CISA Known Exploited Vulnerabilities and FIRST EPSS (jobs worker).

Organization-specific: for each organization, only the CVEs of its OWN open VMS findings are enriched, and the result is
stored in that organization's ti_cve_records (row-level security). Nothing about the organization is sent out: the KEV
catalog is downloaded whole, and EPSS is queried with public CVE identifiers only.

  * KEV: the official JSON catalog (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json),
    downloaded at most once per cycle and cached for the interval; catalog version and date are recorded.
  * EPSS: https://api.first.org/data/v1/epss?cve=..., at most 100 CVEs per request: probability, percentile, score date.
    A CVE without an EPSS score keeps epss NULL ("unavailable"), never 0.
A new snapshot row is written only when a value changed. Each run is recorded in ti_feed_runs (source cisa_kev_epss).
Requests: https only, certificate verified, bounded size and time; failures are recorded per organization, never fatal.
"""
from __future__ import annotations

import time
from datetime import date, datetime, timezone

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.config import Settings

SOURCE = "cisa_kev_epss"
MAX_BYTES = 64 * 1024 * 1024
_KEV: dict = {"at": 0.0, "data": None}


def _get_json(url: str, params: dict | None = None, timeout: float = 60.0) -> dict:
    if not url.startswith("https://"):
        raise ValueError("feed URLs must use https")
    with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "novrsoc-cve-sync"}) as c:
        with c.stream("GET", url, params=params) as r:
            if not str(r.url).startswith("https://"):
                raise ValueError("feed redirected off https")
            r.raise_for_status()
            chunks, size = [], 0
            for b in r.iter_bytes():
                size += len(b)
                if size > MAX_BYTES:
                    raise ValueError(f"feed answer exceeds {MAX_BYTES} bytes")
                chunks.append(b)
    import json
    return json.loads(b"".join(chunks))


def kev_catalog(settings: Settings, fetch=_get_json, clock=time.time) -> dict:
    """{cve: {...}} plus the catalog version, cached for the sync interval."""
    ttl = max(1, settings.ti_cve_sync_hours) * 3600
    if _KEV["data"] is None or clock() - _KEV["at"] > ttl:
        d = fetch(settings.ti_kev_url)
        vulns = {}
        for v in d.get("vulnerabilities") or []:
            cve = str(v.get("cveID") or "").upper()
            if cve.startswith("CVE-"):
                vulns[cve] = {"added": v.get("dateAdded"), "due": v.get("dueDate"), "action": (v.get("requiredAction") or "")[:1000],
                              "name": (v.get("vulnerabilityName") or "")[:300], "ransomware": v.get("knownRansomwareCampaignUse")}
        _KEV.update(at=clock(), data={"version": d.get("catalogVersion"), "released": d.get("dateReleased"), "vulns": vulns})
    return _KEV["data"]


def epss_scores(cves: list[str], settings: Settings, fetch=_get_json) -> dict:
    out = {}
    for i in range(0, len(cves), 100):
        d = fetch(settings.ti_epss_url, params={"cve": ",".join(cves[i:i + 100])})
        for r in d.get("data") or []:
            try:
                out[str(r["cve"]).upper()] = (float(r["epss"]), float(r["percentile"]), r.get("date"))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def _d(v) -> date | None:
    try:
        return date.fromisoformat(str(v)[:10]) if v else None
    except ValueError:
        return None


def due(conn: Connection, settings: Settings) -> bool:
    if settings.ti_cve_sync_hours <= 0:
        return False
    last = conn.execute(text("SELECT max(received_at) FROM novrsoc.ti_feed_runs WHERE source = :s"), {"s": SOURCE}).scalar()
    return last is None or (datetime.now(timezone.utc) - last).total_seconds() >= settings.ti_cve_sync_hours * 3600


def sync_org(conn: Connection, settings: Settings, org_id, *, fetch=_get_json) -> dict:
    """Enrich the CVEs of the organization's open findings (RLS context already set). Returns counts."""
    cves = [r[0] for r in conn.execute(text("""SELECT DISTINCT upper(c) FROM novrsoc.vms_findings f, unnest(f.cves) c
                                               WHERE f.status NOT IN ('verified', 'risk_accepted') ORDER BY 1"""))]
    stored = missing = 0
    if cves:
        kev = kev_catalog(settings, fetch)
        epss = epss_scores(cves, settings, fetch)
        latest = {r.cve_id: r for r in conn.execute(text("""
            SELECT DISTINCT ON (cve_id) cve_id, epss, epss_percentile, kev, kev_due_date FROM novrsoc.ti_cve_records
            WHERE source = :s AND cve_id = ANY(:c) ORDER BY cve_id, captured_at DESC"""), {"s": SOURCE, "c": cves})}
        for cve in cves:
            k, e = kev["vulns"].get(cve), epss.get(cve)
            missing += e is None
            row = {"o": org_id, "c": cve, "e": e[0] if e else None, "p": e[1] if e else None, "ed": _d(e[2]) if e else None,
                   "k": bool(k), "ka": _d(k["added"]) if k else None, "kd": _d(k["due"]) if k else None,
                   "ra": k["action"] if k else None, "desc": k["name"] if k else "", "s": SOURCE,
                   "l": f"KEV catalog {kev.get('version') or '?'} ({kev.get('released') or '?'}); EPSS {e[2] if e else 'not scored'}"}
            prev = latest.get(cve)
            if prev is not None and prev.kev == row["k"] and prev.kev_due_date == row["kd"] and \
                    (float(prev.epss) if prev.epss is not None else None) == row["e"] and \
                    (float(prev.epss_percentile) if prev.epss_percentile is not None else None) == row["p"]:
                continue
            conn.execute(text("""INSERT INTO novrsoc.ti_cve_records (org_id, cve_id, epss, epss_percentile, epss_date, kev, kev_added,
                                   kev_due_date, kev_required_action, description, source, imported_label)
                                 VALUES (:o, :c, :e, :p, :ed, :k, :ka, :kd, :ra, :desc, :s, :l)"""), row)
            stored += 1
    conn.execute(text("""INSERT INTO novrsoc.ti_feed_runs (org_id, source, collection, objects_received, objects_stored,
                           indicators_imported, rejected) VALUES (:o, :s, 'cve-enrichment', :n, :st, 0, :m)"""),
                 {"o": org_id, "s": SOURCE, "n": len(cves), "st": stored, "m": missing})
    return {"cves": len(cves), "stored": stored, "without_epss": missing}
