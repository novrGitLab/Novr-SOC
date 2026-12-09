"""KEV-to-alert correlation (Threat Intelligence closeout).

The organisation's CISA KEV knowledge is its own `ti_cve_records` (row-level security): the CVE enrichment sync stores a record
only for CVEs of that organisation's open findings (insights/feeds.py). This module turns the *known-exploited* ones into `cve`
indicators of the organisation, and the existing matcher (engine.match_alerts) then relates them to the organisation's alerts
that name the CVE (a vulnerability-detector alert, or a CVE id in the logged line).

What it does not do, on purpose:
  * It creates no alert and no case, and triggers no SOAR step or response action. A match is evidence on an existing alert,
    shown with its provenance in the alert's intelligence panel.
  * It never reads another organisation's records: every statement runs under the caller's RLS context.
  * It never duplicates: an indicator is unique per (organisation, type, value, source), a match per (indicator, alert, field).
  * An indicator whose CVE is no longer KEV in the latest record is expired (valid_until), not deleted; one listed again is
    reactivated.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.insights import engine
from novrsoc_contracts.v1.insights import Indicator, IndicatorType, Tlp

KEV_SOURCE = "cisa_kev"
COLLECTION = "alert-correlation"
KEV_CONFIDENCE = 90           # CISA lists a CVE only when exploitation is observed; the matcher still discounts by age and field


def _current_kev(conn: Connection) -> list:
    """One row per CVE that is KEV now: the latest record of each source decides that source's view; any source may say KEV."""
    rows = conn.execute(text("""SELECT DISTINCT ON (cve_id, source) cve_id, kev, kev_added, kev_due_date, captured_at
                                FROM novrsoc.ti_cve_records ORDER BY cve_id, source, captured_at DESC""")).all()
    by_cve: dict = {}
    for r in rows:
        if not r.kev:
            continue
        have = by_cve.get(r.cve_id)
        if have is None or (have.kev_added is None and r.kev_added is not None):
            by_cve[r.cve_id] = r
    return sorted(by_cve.values(), key=lambda r: r.cve_id)


def sync_kev_indicators(conn: Connection, org_id: uuid.UUID, *, now: datetime | None = None, label: str = "KEV correlation") -> dict:
    """Make the organisation's `cve` indicators (source cisa_kev) agree with its latest KEV records. RLS context already set."""
    now = now or datetime.now(timezone.utc)
    current = _current_kev(conn)
    items = []
    for r in current:
        # valid_from is when this organization's record confirmed KEV status, NOT the CISA listing date: the matcher discounts an
        # indicator older than 180 days, and a long-listed KEV CVE is exactly as exploited as a new one.
        ind = Indicator(type=IndicatorType.CVE, value=r.cve_id, tlp=Tlp.CLEAR, source=KEV_SOURCE, first_seen_at=r.captured_at,
                        confidence=KEV_CONFIDENCE)
        items.append((ind, f"CISA KEV; added {r.kev_added or 'unknown'}; remediation due {r.kev_due_date or 'unknown'}", None))
    counts = engine.upsert_indicators(conn, org_id, items, source=KEV_SOURCE, tlp="clear", user_id=None, label=label)
    keep = [r.cve_id for r in current]
    # the listing is re-confirmed on every sync: keep valid_from fresh so a standing KEV CVE is never discounted for age
    conn.execute(text("""UPDATE novrsoc.ti_indicators SET valid_from = :now
                         WHERE type = 'cve' AND source = :s AND value = ANY(:keep) AND valid_from < :now - interval '30 days'"""),
                 {"s": KEV_SOURCE, "keep": keep, "now": now})
    reactivated = conn.execute(text("""UPDATE novrsoc.ti_indicators SET valid_until = NULL
                                       WHERE type = 'cve' AND source = :s AND valid_until IS NOT NULL AND value = ANY(:keep)"""),
                               {"s": KEV_SOURCE, "keep": keep}).rowcount
    expired = conn.execute(text("""UPDATE novrsoc.ti_indicators SET valid_until = :now
                                   WHERE type = 'cve' AND source = :s AND (valid_until IS NULL OR valid_until > :now)
                                     AND NOT (value = ANY(:keep))"""), {"s": KEV_SOURCE, "now": now, "keep": keep}).rowcount
    return {"kev_cves": len(current), "indicators_new": counts.imported, "indicators_unchanged": counts.unchanged,
            "reactivated": reactivated or 0, "expired": expired or 0}


def due(conn: Connection, minutes: int, *, now: datetime | None = None) -> bool:
    """True when correlation is enabled (minutes > 0) and the organisation's last recorded run is older than `minutes`."""
    if minutes <= 0:
        return False
    now = now or datetime.now(timezone.utc)
    last = conn.execute(text("SELECT max(received_at) FROM novrsoc.ti_feed_runs WHERE source = :s AND collection = :c"),
                        {"s": KEV_SOURCE, "c": COLLECTION}).scalar()
    return last is None or (now - last).total_seconds() >= minutes * 60


def correlate(conn: Connection, org_id: uuid.UUID, *, since: datetime, now: datetime | None = None) -> dict:
    """Refresh the KEV indicators, match the organisation's indicators against its alerts since `since`, record the run."""
    out = sync_kev_indicators(conn, org_id, now=now)
    scanned, observables, new = engine.match_alerts(conn, since=since, now=now)
    out.update(alerts_scanned=scanned, observables=observables, new_matches=new)
    conn.execute(text("""INSERT INTO novrsoc.ti_feed_runs (org_id, source, collection, objects_received, objects_stored,
                           indicators_imported, rejected) VALUES (:o, :s, :c, :n, :st, :i, 0)"""),
                 {"o": org_id, "s": KEV_SOURCE, "c": COLLECTION, "n": scanned, "st": new, "i": out["indicators_new"]})
    return out
