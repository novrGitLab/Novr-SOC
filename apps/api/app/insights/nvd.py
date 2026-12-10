"""Import NVD severity for public CVE identifiers. Each run belongs to one organization.

Run from the API image with python -m app.insights.nvd --org UUID [--cve CVE-ID].
Without --cve, only open VMS findings with missing or stale NVD evidence are eligible.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import time
import uuid
from datetime import date

import httpx
from sqlalchemy import text

from app.core.config import Settings
from app.db.session import init_engine, set_context

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SOURCE = "nvd"
NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")


def fetch_cve(cve_id, key):
    if not CVE_ID.fullmatch(cve_id):
        raise ValueError("Invalid public CVE identifier")
    headers = {"User-Agent": "CyberNovr-NovrSOC/2.0"}
    if key:
        headers["apiKey"] = key
    with httpx.Client(headers=headers, timeout=15, follow_redirects=False) as client:
        with client.stream("GET", ENDPOINT, params={"cveId": cve_id}) as response:
            response.raise_for_status()
            buf = bytearray()
            for chunk in response.iter_bytes():
                buf.extend(chunk)
                if len(buf) > 4_000_000:
                    raise ValueError("NVD record exceeded size limit")
    return parse_cve(json.loads(buf), cve_id)


def parse_cve(payload, cve_id):
    records = payload["vulnerabilities"]
    if not records and payload.get("totalResults") == 0:
        return None
    if len(records) != 1 or records[0]["cve"]["id"] != cve_id:
        raise ValueError("NVD returned a different CVE")
    cve = records[0]["cve"]
    if cve.get("vulnStatus") == "Rejected":
        return None
    metrics = cve.get("metrics") or {}
    # Prefer a v3.1 assessment over v3.0 and NVD's own primary assessment within a version.
    scores = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or []
    preferred = sorted(scores, key=lambda m: (m.get("source") != "nvd@nist.gov", m.get("type") != "Primary"))
    data = preferred[0]["cvssData"] if preferred else {}
    score = data.get("baseScore")
    if score is not None and not 0 <= float(score) <= 10:
        raise ValueError("Invalid CVSS score")
    description = next((entry["value"] for entry in cve.get("descriptions", []) if entry["lang"] == "en"), "")
    return {"cve": cve_id, "score": score, "vector": data.get("vectorString"), "published": date.fromisoformat(cve["published"][:10]),
            "description": description[:4000]}


def sync(conn, org, key, cve_id=None, *, fetch=fetch_cve, pause=time.sleep):
    set_context(conn, org_id=org)
    lock = conn.scalar(text("SELECT pg_try_advisory_xact_lock(hashtextextended(:name, 0))"), {"name": f"nvd:{org}"})
    if not lock:
        return {"busy": True}
    if conn.scalar(text("SELECT to_regclass('novrsoc.ti_sources') IS NOT NULL")):
        if conn.scalar(text("SELECT enabled FROM novrsoc.ti_sources WHERE name='nvd'")) is False:
            return {"disabled": True}
    ids = [cve_id] if cve_id else conn.scalars(text("""
        SELECT upper(c) FROM novrsoc.vms_findings f CROSS JOIN unnest(f.cves) c
        LEFT JOIN LATERAL (SELECT max(captured_at) AS last FROM novrsoc.ti_cve_records
                           WHERE source='nvd' AND cve_id=upper(c)) n ON true
        WHERE f.status NOT IN ('verified','risk_accepted') AND upper(c) ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'
          AND (n.last IS NULL OR n.last < now() - interval '7 days')
        GROUP BY upper(c) ORDER BY min(n.last) NULLS FIRST, md5(upper(c) || current_date::text) LIMIT 20
    """)).all()
    stored = missing = 0
    for index, subject in enumerate(ids):
        if index:
            pause(6)
        record = fetch(subject, key)
        if record is None:
            missing += 1
            continue
        # A weekly observation is meaningful evidence. Manual retries reuse the day's identical record.
        inserted = conn.execute(text("""
            INSERT INTO novrsoc.ti_cve_records
                (org_id,cve_id,cvss_v3,cvss_vector,published_at,description,source,imported_label)
            SELECT :org,:cve,:score,:vector,:published,:description,'nvd',:notice
            WHERE NOT EXISTS (SELECT 1 FROM novrsoc.ti_cve_records WHERE source='nvd' AND cve_id=:cve
                AND captured_at > now() - interval '1 day' AND cvss_v3 IS NOT DISTINCT FROM CAST(:score AS numeric)
                AND cvss_vector IS NOT DISTINCT FROM CAST(:vector AS text) AND description=:description AND published_at=:published)
            RETURNING id
        """), {**record, "org": org, "notice": NOTICE}).first()
        stored += int(inserted is not None)
    conn.execute(text("""INSERT INTO novrsoc.ti_feed_runs
        (org_id, source, collection, objects_received, objects_stored, indicators_imported, rejected)
        VALUES (:org,'nvd','cve-enrichment',:received,:stored,0,:missing)"""),
        {"org": org, "received": len(ids) - missing, "stored": stored, "missing": missing})
    if conn.scalar(text("SELECT to_regclass('novrsoc.ti_sources') IS NOT NULL")):
        from app.insights import cti
        cti.ensure_source(conn, org, SOURCE, provider=SOURCE, kind="cves", runner="jobs_worker", registered_by="NVD enrichment")
        cti.record_success(conn, SOURCE)
    return {"eligible": len(ids), "stored": stored, "missing": missing}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", required=True, type=uuid.UUID)
    parser.add_argument("--cve", type=str.upper)
    parser.add_argument("--key-file", type=Path)
    args = parser.parse_args()
    if args.cve and not CVE_ID.fullmatch(args.cve):
        parser.error("Invalid CVE identifier")
    engine = init_engine(Settings().database_url.get_secret_value())
    try:
        with engine.begin() as conn:
            key = args.key_file.read_text().strip() if args.key_file else ""
            result = sync(conn, args.org, key, args.cve)
        print(result)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
