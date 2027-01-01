"""Intelligence briefs, reports and exports.

`freeze_*` captures EVERYTHING a document will show (the UTC half-open interval, public revision ids and values, the organization's rows) at request time;
`render_*` is a pure function of that frozen payload, so regenerating gives identical counts after the public data moved on. Output carries the credits of
every source whose data it shows. Exports include public-source fields only for sources whose terms allow export, and escape spreadsheet formulas.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.cti import exposure as ex
from app.cti.exposure import RuleError

MAX_CVES = 1000
CADENCE = {"daily": timedelta(days=1), "weekly": timedelta(days=7), "monthly": timedelta(days=30)}
SHOWN = "(s.rights = 'permitted' AND s.display_allowed)"
EXPORTABLE = "(s.rights = 'permitted' AND s.export_allowed)"
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d) -> str | None:
    return d.isoformat() if d else None


def safe_cell(v) -> str:
    """A spreadsheet treats a leading = + - @ (or tab / CR) as a formula. Prefix an apostrophe so a hostile value is shown, never evaluated."""
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(FORMULA_START) else s


def credits(conn: Connection, *, export: bool) -> list[str]:
    cond = EXPORTABLE if export else SHOWN
    return [r[0] for r in conn.execute(text(f"SELECT s.attribution FROM novrsoc.cti_sources s WHERE {cond} AND s.attribution <> '' ORDER BY s.key"))]  # nosec B608


# ---------------------------------------------------------------- reports
def freeze_report(conn: Connection, start: datetime, end: datetime) -> dict:
    if end <= start:
        raise RuleError("bad_interval", "The end of the interval must be after its start.", 422)
    if end - start > timedelta(days=366):
        raise RuleError("interval_too_long", "A report covers at most 366 days.", 422)
    ex.refresh_priorities(conn)
    cves = conn.execute(text(f"""
        SELECT c.cve_id, c.title, c.kev, c.kev_added, c.modified_at, c.published_at,
               (SELECT COALESCE(array_agg(r.id::text ORDER BY r.observed_at, r.id), '{{}}') FROM novrsoc.cti_revisions r WHERE r.external_id = c.cve_id AND r.observed_at <= now()) AS revisions
          FROM novrsoc.cti_cves c WHERE c.state = 'published' AND c.modified_at >= :s AND c.modified_at < :e AND EXISTS (
               SELECT 1 FROM novrsoc.cti_cve_sources cs JOIN novrsoc.cti_sources s ON s.key = cs.source_key WHERE cs.cve_id = c.cve_id AND {SHOWN})
         ORDER BY c.kev DESC, c.modified_at DESC, c.cve_id LIMIT :n"""), {"s": start, "e": end, "n": MAX_CVES + 1}).all()  # nosec B608
    truncated = len(cves) > MAX_CVES
    frozen_cves = []
    for c in cves[:MAX_CVES]:
        frozen_cves.append({"cve_id": c.cve_id, "title": c.title[:300], "kev": c.kev, "kev_added": _iso(c.kev_added), "severity": ex.severity_of(conn, c.cve_id),
                            "modified_at": _iso(c.modified_at), "published_at": _iso(c.published_at), "revisions": list(c.revisions)[:20]})
    findings = [{"id": str(f.id), "asset_ref": f.asset_ref, "cve_id": f.cve_id, "status": f.status, "priority": f.priority, "rule": f.priority_rule, "revision": f.revision}
                for f in conn.execute(text("""SELECT id, asset_ref, cve_id, status, priority, priority_rule, revision FROM novrsoc.cti_findings
                                              WHERE first_observed_at < :e AND (resolved_at IS NULL OR resolved_at >= :s) ORDER BY priority, last_observed_at DESC, id LIMIT 2000"""), {"s": start, "e": end})]
    advisories = [{"id": str(a.id), "subject_id": a.subject_id, "revision": a.revision, "title": a.title, "urgency": a.urgency, "status": a.status}
                  for a in conn.execute(text("""SELECT id, subject_id, revision, title, urgency, status FROM novrsoc.cti_advisories WHERE status IN ('published', 'retracted')
                                                AND published_at >= :s AND published_at < :e ORDER BY published_at DESC, id LIMIT 500"""), {"s": start, "e": end})]
    matches = conn.execute(text("SELECT count(*) FROM novrsoc.cti_threat_matches WHERE observed_at >= :s AND observed_at < :e"), {"s": start, "e": end}).scalar_one()
    return {"interval": {"start": start.isoformat(), "end": end.isoformat(), "bounds": "[start, end)"}, "cves": frozen_cves, "cves_truncated": truncated, "findings": findings,
            "advisories": advisories, "threat_matches": matches, "credits": credits(conn, export=False), "frozen_at": _now().isoformat()}


def render_report(kind: str, frozen: dict) -> tuple[dict, dict]:
    """Pure function of the frozen payload: (body, counts). Called again later it returns the same counts."""
    cves, findings, advisories = frozen["cves"], frozen["findings"], frozen["advisories"]
    open_f = [f for f in findings if f["status"] not in ("resolved", "false_positive")]
    counts = {"cves_changed": len(cves), "kev": sum(1 for c in cves if c["kev"]), "exposures_open": len(open_f), "p1": sum(1 for f in open_f if f["priority"] == "P1"),
              "p2": sum(1 for f in open_f if f["priority"] == "P2"), "advisories": len(advisories), "threat_matches": frozen["threat_matches"]}
    top = 5 if kind == "brief" else None
    sel = lambda xs: xs[:top] if top else xs   # noqa: E731
    sections = [{"key": "kev", "title": "Known exploited vulnerabilities", "items": sel([c for c in cves if c["kev"]])},
                {"key": "exposure", "title": "Your priority exposures", "items": sel([f for f in open_f if f["priority"] in ("P1", "P2")])},
                {"key": "advisories", "title": "Advisories", "items": sel(advisories)}]
    if kind == "report":
        sections.insert(1, {"key": "cves", "title": "Changed vulnerabilities", "items": cves})
        sections.append({"key": "all_exposure", "title": "All open exposures", "items": open_f})
    return {"interval": frozen["interval"], "sections": sections, "truncated": frozen["cves_truncated"], "frozen_at": frozen["frozen_at"]}, counts


def create_report(conn: Connection, *, kind: str, start: datetime, end: datetime, title: str, user: str, schedule_id=None) -> str:
    frozen = freeze_report(conn, start, end)
    return str(conn.execute(text("""INSERT INTO novrsoc.cti_reports (org_id, kind, title, period_start, period_end, frozen, credits, requested_by, schedule_id)
                                    VALUES (novrsoc.app_org(), :k, :t, :s, :e, CAST(:f AS jsonb), :c, :u, :sc) RETURNING id"""),
                                {"k": kind, "t": title[:200], "s": start, "e": end, "f": json.dumps(frozen), "c": frozen["credits"], "u": user[:200], "sc": schedule_id}).scalar_one())


def process_report(conn: Connection, rid) -> str:
    r = conn.execute(text("SELECT * FROM novrsoc.cti_reports WHERE id = :i AND status = 'queued' FOR UPDATE SKIP LOCKED"), {"i": rid}).first()
    if r is None:
        return "skipped"
    conn.execute(text("UPDATE novrsoc.cti_reports SET status = 'running' WHERE id = :i"), {"i": rid})
    try:
        with conn.begin_nested():
            body, counts = render_report(r.kind, r.frozen)
            conn.execute(text("UPDATE novrsoc.cti_reports SET status = 'complete', body = CAST(:b AS jsonb), counts = CAST(:c AS jsonb), finished_at = now() WHERE id = :i"),
                         {"b": json.dumps(body), "c": json.dumps(counts), "i": rid})
        return "complete"
    except Exception as e:  # noqa: BLE001  the stored message is the exception TYPE only: never data or a stack trace
        conn.execute(text("UPDATE novrsoc.cti_reports SET status = 'failed', error = :e, finished_at = now() WHERE id = :i"), {"e": f"render failed ({type(e).__name__})", "i": rid})
        return "failed"


# ---------------------------------------------------------------- exports
COLUMNS = {"findings": ["asset_ref", "cve_id", "status", "priority", "priority_rule", "owner", "due_at", "first_observed", "last_observed", "severity", "kev"],
           "watches": ["entity_type", "entity_id", "events", "min_priority", "frequency", "paused"],
           "threat_matches": ["indicator_type", "indicator_value", "event_ref", "asset_ref", "observed_at", "state", "reason"]}


def freeze_export(conn: Connection, dataset: str, user_id=None) -> dict:
    allowed = bool(conn.execute(text(f"SELECT count(*) FROM novrsoc.cti_sources s WHERE {EXPORTABLE}")).scalar_one())  # nosec B608  # the interpolated parts are module constants; every request value is a bound parameter
    if dataset == "findings":
        ex.refresh_priorities(conn)
        rows = []
        for f in conn.execute(text("SELECT * FROM novrsoc.cti_findings ORDER BY priority, last_observed_at DESC, id LIMIT 20000")):
            pub = {"severity": ex.severity_of(conn, f.cve_id), "kev": conn.execute(text("SELECT kev FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": f.cve_id}).scalar()} if allowed else {}
            rows.append({"asset_ref": f.asset_ref, "cve_id": f.cve_id, "status": f.status, "priority": f.priority, "priority_rule": f.priority_rule, "owner": f.owner_label,
                         "due_at": _iso(f.due_at), "first_observed": _iso(f.first_observed_at), "last_observed": _iso(f.last_observed_at), **pub})
    elif dataset == "watches":
        rows = [{"entity_type": w.entity_type, "entity_id": w.entity_id, "events": ",".join(w.events), "min_priority": w.min_priority, "frequency": w.frequency, "paused": w.paused}
                for w in conn.execute(text("SELECT * FROM novrsoc.cti_watches WHERE user_id = :u ORDER BY created_at, id"), {"u": user_id})]
    else:
        rows = [{"indicator_type": m.indicator_type, "indicator_value": m.indicator_value, "event_ref": m.event_ref, "asset_ref": m.asset_ref, "observed_at": _iso(m.observed_at),
                 "state": m.state, "reason": m.reason} for m in conn.execute(text("SELECT * FROM novrsoc.cti_threat_matches ORDER BY observed_at DESC, id LIMIT 20000"))]
    return {"dataset": dataset, "rows": rows, "public_fields_included": allowed, "snapshot_at": _now().isoformat(),
            "note": "" if allowed or dataset != "findings" else "Public severity and known-exploited columns are omitted: no intelligence source is cleared for export."}


def render_csv(dataset: str, frozen: dict, credit_lines: list[str]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    cols = [c for c in COLUMNS[dataset] if frozen["public_fields_included"] or c not in ("severity", "kev")]
    w.writerow(cols)
    for r in frozen["rows"]:
        w.writerow([safe_cell(r.get(c)) for c in cols])
    w.writerow([])
    w.writerow([f"# Snapshot taken {frozen['snapshot_at']}"])
    if frozen["note"]:
        w.writerow([f"# {frozen['note']}"])
    for c in credit_lines:
        w.writerow([f"# Credit: {c}"])
    return out.getvalue()


def create_export(conn: Connection, *, dataset: str, user: str, user_id) -> str:
    frozen = freeze_export(conn, dataset, user_id)
    return str(conn.execute(text("""INSERT INTO novrsoc.cti_exports (org_id, dataset, frozen, credits, requested_by) VALUES (novrsoc.app_org(), :d, CAST(:f AS jsonb), :c, :u) RETURNING id"""),
                            {"d": dataset, "f": json.dumps(frozen), "c": credits(conn, export=True) if frozen["public_fields_included"] else [], "u": user[:200]}).scalar_one())


def process_export(conn: Connection, eid) -> str:
    r = conn.execute(text("SELECT * FROM novrsoc.cti_exports WHERE id = :i AND status = 'queued' FOR UPDATE SKIP LOCKED"), {"i": eid}).first()
    if r is None:
        return "skipped"
    conn.execute(text("UPDATE novrsoc.cti_exports SET status = 'running' WHERE id = :i"), {"i": eid})
    try:
        with conn.begin_nested():
            content = render_csv(r.dataset, r.frozen, list(r.credits))
            conn.execute(text("UPDATE novrsoc.cti_exports SET status = 'complete', content = :c, row_count = :n, finished_at = now() WHERE id = :i"),
                         {"c": content, "n": len(r.frozen["rows"]), "i": eid})
        return "complete"
    except Exception as e:  # noqa: BLE001
        conn.execute(text("UPDATE novrsoc.cti_exports SET status = 'failed', error = :e, finished_at = now() WHERE id = :i"), {"e": f"export failed ({type(e).__name__})", "i": eid})
        return "failed"


# ---------------------------------------------------------------- maintenance (per organization)
def maintain(conn: Connection) -> dict:
    """Render what is queued, create reports for due schedules (an in-app link only), and expire old output (its stored content is dropped)."""
    done = {"reports": 0, "exports": 0, "scheduled": 0, "expired": 0}
    now = _now()
    for s in conn.execute(text("SELECT * FROM novrsoc.cti_report_schedules WHERE NOT paused AND next_run_at <= now() FOR UPDATE SKIP LOCKED")).all():
        step = CADENCE[s.cadence]
        email = conn.execute(text("SELECT email FROM novrsoc.users WHERE id = :u"), {"u": s.user_id}).scalar() or "schedule"
        create_report(conn, kind=s.kind, start=now - step, end=now, title=f"Scheduled {s.cadence} {s.kind}", user=str(email), schedule_id=s.id)
        conn.execute(text("UPDATE novrsoc.cti_report_schedules SET next_run_at = :n WHERE id = :i"), {"n": now + step, "i": s.id})
        done["scheduled"] += 1
    for r in conn.execute(text("SELECT id FROM novrsoc.cti_reports WHERE status = 'queued' ORDER BY created_at LIMIT 20")).all():
        done["reports"] += process_report(conn, r.id) == "complete"
    for r in conn.execute(text("SELECT id FROM novrsoc.cti_exports WHERE status = 'queued' ORDER BY created_at LIMIT 20")).all():
        done["exports"] += process_export(conn, r.id) == "complete"
    done["expired"] += conn.execute(text("UPDATE novrsoc.cti_reports SET status = 'expired', body = NULL, frozen = '{}'::jsonb WHERE status <> 'expired' AND expires_at < now()")).rowcount
    done["expired"] += conn.execute(text("UPDATE novrsoc.cti_exports SET status = 'expired', content = NULL, frozen = '{}'::jsonb WHERE status <> 'expired' AND expires_at < now()")).rowcount
    return done
