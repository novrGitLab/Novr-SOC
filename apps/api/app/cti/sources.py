"""Parsers and fetchers for the CVE Program (cvelistV5 records) and the NVD API 2.0.

Parsers are pure: JSON in, `CveRecord` out, `ValueError` for anything unfamiliar (the runner quarantines it). Fetchers take an injectable HTTP
function so they are tested against fixtures; they have NOT been exercised against the live services (sources ship disabled).
"""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Callable, Iterator

from app.cti.ingest import CveRecord

CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
SEVERITIES = ("none", "low", "medium", "high", "critical")


def _dt(v) -> datetime | None:
    if not v:
        return None
    s = str(v).replace("Z", "+00:00")
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _date(v) -> date | None:
    d = _dt(v)
    return d.date() if d else None


def _english(items) -> str:
    items = items or []
    for it in items:
        if str(it.get("lang", "")).lower().startswith("en") and it.get("value"):
            return it["value"]
    return next((it["value"] for it in items if it.get("value")), "")


def _score(v) -> float | None:
    if v is None:
        return None
    f = float(v)
    if not 0 <= f <= 10:
        raise ValueError("CVSS score out of range")
    return f


# ---------------------------------------------------------------- CVE Program (CVE JSON 5.x)
def parse_cve_program(doc: dict) -> CveRecord:
    meta = doc.get("cveMetadata") or {}
    cve_id = meta.get("cveId", "")
    if not CVE_ID.match(cve_id):
        raise ValueError("not a CVE record")
    state = str(meta.get("state", "")).upper()
    if state not in ("PUBLISHED", "REJECTED"):
        raise ValueError("unfamiliar record state")
    cna = (doc.get("containers") or {}).get("cna") or {}
    cvss = []
    for m in cna.get("metrics") or []:
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            d = m.get(k)
            if d and d.get("baseScore") is not None:
                cvss.append({"version": str(d.get("version", k[5:].replace("_", "."))), "score": _score(d["baseScore"]), "vector": d.get("vectorString", ""),
                             "severity": str(d.get("baseSeverity", "")).lower(), "scorer": "cna"})
    weak = sorted({d["cweId"] for pt in cna.get("problemTypes") or [] for d in pt.get("descriptions") or [] if str(d.get("cweId", "")).startswith("CWE-")})
    affected = []
    for a in cna.get("affected") or []:
        vendor, product = a.get("vendor") or "unknown", a.get("product") or a.get("packageName") or "unknown"
        default = str(a.get("defaultStatus", "unknown")).lower()
        for v in a.get("versions") or [{}]:
            st = str(v.get("status", default)).lower()
            affected.append({"vendor": vendor, "product": product, "version_exact": "" if v.get("lessThan") or v.get("lessThanOrEqual") else v.get("version", ""),
                             "version_start": v.get("version", "") if v.get("lessThan") or v.get("lessThanOrEqual") else "",
                             "version_end": v.get("lessThan") or v.get("lessThanOrEqual") or "",
                             "status": st if st in ("affected", "unaffected", "unknown") else "unknown",
                             "complete": bool(v.get("version") and v.get("version") not in ("n/a", "unspecified"))})
    return CveRecord(source_key="cve_program", cve_id=cve_id, state="rejected" if state == "REJECTED" else "published",
                     title=cna.get("title", "") or "", description=_english(cna.get("descriptions")),
                     published_at=_dt(meta.get("datePublished")), modified_at=_dt(meta.get("dateUpdated")) or _dt(meta.get("datePublished")),
                     cvss=cvss, weaknesses=weak, refs=[{"url": r["url"], "tags": r.get("tags", [])} for r in cna.get("references") or [] if str(r.get("url", "")).startswith(("http://", "https://"))],
                     affected=affected)


# ---------------------------------------------------------------- NVD API 2.0
def parse_nvd(item: dict) -> CveRecord:
    cve = item.get("cve") or item
    cve_id = cve.get("id", "")
    if not CVE_ID.match(cve_id):
        raise ValueError("not an NVD CVE item")
    status = str(cve.get("vulnStatus", ""))
    metrics = cve.get("metrics") or {}
    cvss = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            d = m.get("cvssData") or {}
            if d.get("baseScore") is not None:
                cvss.append({"version": str(d.get("version", "")), "score": _score(d["baseScore"]), "vector": d.get("vectorString", ""),
                             "severity": str(d.get("baseSeverity") or m.get("baseSeverity") or "").lower(), "scorer": m.get("source", "")})
    weak = sorted({d["value"] for w in cve.get("weaknesses") or [] for d in w.get("description") or [] if str(d.get("value", "")).startswith("CWE-")})
    affected = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = str(m.get("criteria", "")).split(":")
                if len(parts) < 6 or parts[0] != "cpe" or parts[2] not in ("a", "o", "h"):
                    continue
                ver = parts[5]
                end = m.get("versionEndExcluding") or m.get("versionEndIncluding") or ""
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
                exact = ver if ver not in ("*", "-") and not end and not start else ""
                affected.append({"vendor": parts[3], "product": parts[4], "cpe": m["criteria"], "version_start": start, "version_end": end, "version_exact": exact,
                                 "status": "affected" if m.get("vulnerable") else "unaffected",
                                 "complete": bool(exact or end)})      # a bare product with no version is an INCOMPLETE match: it stays under review
    kev = None
    if cve.get("cisaExploitAdd"):                                       # the KEV flag comes from the KEV fields only
        kev = {"added": _date(cve["cisaExploitAdd"]), "due": _date(cve.get("cisaActionDue")), "action": cve.get("cisaRequiredAction", "")}
    return CveRecord(source_key="nvd", cve_id=cve_id, state="rejected" if status.lower() == "rejected" else "published",
                     title=cve.get("cisaVulnerabilityName", "") or "", description=_english(cve.get("descriptions")),
                     published_at=_dt(cve.get("published")), modified_at=_dt(cve.get("lastModified")), cvss=cvss, weaknesses=weak,
                     refs=[{"url": r["url"], "tags": r.get("tags", [])} for r in cve.get("references") or [] if str(r.get("url", "")).startswith(("http://", "https://"))],
                     affected=affected, kev=kev)


NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MAX_WINDOW_DAYS = 120
NVD_OVERLAP = timedelta(minutes=10)
GetJson = Callable[[str, dict], dict]


def nvd_windows(watermark: datetime, until: datetime) -> Iterator[tuple[datetime, datetime]]:
    """Bounded last-modified windows (NVD allows at most 120 days) that start slightly BEFORE the watermark so a late update is not missed.
    The windows are half-open in effect: the next window starts where the previous one ended."""
    start = watermark - NVD_OVERLAP
    while start < until:
        end = min(start + timedelta(days=NVD_MAX_WINDOW_DAYS), until)
        yield start, end
        start = end


def nvd_fetch(get: GetJson, start: datetime, end: datetime, page_size: int = 2000) -> Iterator[dict]:
    """Every item modified in [start, end]. Pages until the last page; a failure raises, so the caller never commits a partial watermark."""
    index = 0
    while True:
        doc = get(NVD_ENDPOINT, {"lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"), "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                                 "resultsPerPage": page_size, "startIndex": index})
        items = doc.get("vulnerabilities") or []
        yield from items
        index += len(items)
        if not items or index >= int(doc.get("totalResults", 0)):
            return
