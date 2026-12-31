"""CTI ingestion core: run lifecycle, revisions, the canonical CVE merge and the published change log.

Rules this module enforces (they come from the CTI build plan, not from the adapters):
  * A source that is disabled or whose rights are not `permitted` is never imported (`SourceGated`).
  * One running run per source (partial unique index); a second start is refused, not queued.
  * A revision is (source, external id, content digest). Replaying a batch inserts nothing and changes no count.
  * The source cursor moves ONLY when a run finishes successfully, after its records are durably written; a failed run keeps the old cursor.
  * Failures retry at 1, 5 and 30 minutes with jitter (or the upstream Retry-After); an unchanged source is a successful check.
  * Each source keeps what it said (cti_cve_sources / cti_cve_affected). Canonical fields are derived, never overwriting another source's statement.
  * A CVSS score never sets the known-exploited flag; only a KEV field from a source that carries one does.
  * A record that cannot be parsed goes to cti_quarantine; the run continues.
"""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

BACKOFF_MINUTES = (1, 5, 30)


class SourceGated(Exception):
    """The source is disabled or its rights are not permitted; nothing may be imported."""


@dataclass
class CveRecord:
    source_key: str
    cve_id: str
    state: str = "published"                       # published | rejected
    title: str = ""
    description: str = ""
    published_at: datetime | None = None
    modified_at: datetime | None = None
    cvss: list[dict] = field(default_factory=list)      # [{version, score, vector, severity, scorer}]
    weaknesses: list[str] = field(default_factory=list)
    refs: list[dict] = field(default_factory=list)      # [{url, tags}]
    affected: list[dict] = field(default_factory=list)  # [{vendor, product, cpe, version_start, version_end, version_exact, status, complete}]
    kev: dict | None = None                              # {added, due, action}; only a source that carries KEV fields sets this


def digest_of(rec: CveRecord) -> str:
    body = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in rec.__dict__.items()}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- run lifecycle
def start_run(conn: Connection, source_key: str) -> str | None:
    """Open a run, or None when one is already running for this source. Raises SourceGated for a disabled or unpermitted source."""
    s = conn.execute(text("SELECT enabled, rights, policy_version, cursor FROM novrsoc.cti_sources WHERE key = :k FOR UPDATE"), {"k": source_key}).first()
    if s is None:
        raise SourceGated("unknown source")
    if not s.enabled or s.rights != "permitted":
        raise SourceGated("the source is disabled or its rights are not permitted")
    if conn.execute(text("SELECT 1 FROM novrsoc.cti_runs WHERE source_key = :k AND status = 'running'"), {"k": source_key}).first():
        return None
    rid = conn.execute(text("""INSERT INTO novrsoc.cti_runs (source_key, policy_version, cursor_before) VALUES (:k, :p, CAST(:c AS jsonb)) RETURNING id"""),
                       {"k": source_key, "p": s.policy_version, "c": json.dumps(s.cursor)}).scalar_one()
    conn.execute(text("UPDATE novrsoc.cti_sources SET last_attempt_at = now(), updated_at = now() WHERE key = :k"), {"k": source_key})
    return str(rid)


def finish_run(conn: Connection, run_id: str, source_key: str, *, accepted: int = 0, updated: int = 0, rejected: int = 0,
               cursor_after: dict | None = None, upstream_changed_at: datetime | None = None) -> str:
    """Close a run successfully. `unchanged` when nothing was accepted or updated; both are successful checks and move the cursor."""
    status = "succeeded" if (accepted or updated) else "unchanged"
    conn.execute(text("""UPDATE novrsoc.cti_runs SET status = :s, finished_at = now(), accepted = :a, updated = :u, rejected = :r,
                         cursor_after = CAST(:c AS jsonb) WHERE id = :i"""),
                 {"s": status, "a": accepted, "u": updated, "r": rejected, "c": json.dumps(cursor_after) if cursor_after is not None else None, "i": run_id})
    conn.execute(text("""UPDATE novrsoc.cti_sources SET
                           cursor = COALESCE(CAST(:c AS jsonb), cursor), last_success_at = now(), consecutive_failures = 0, last_error_code = NULL, last_error = '',
                           last_upstream_change_at = COALESCE(:u, last_upstream_change_at),
                           next_run_at = now() + make_interval(mins => poll_interval_minutes), updated_at = now() WHERE key = :k"""),
                 {"c": json.dumps(cursor_after) if cursor_after is not None else None, "u": upstream_changed_at, "k": source_key})
    return status


def fail_run(conn: Connection, run_id: str, source_key: str, code: str, message: str, retry_after: int | None = None, rng=random.random) -> datetime:
    """Close a run as failed. The cursor is untouched. Returns when the next attempt is due (Retry-After, else 1/5/30 minutes with jitter)."""
    n = conn.execute(text("SELECT consecutive_failures FROM novrsoc.cti_sources WHERE key = :k"), {"k": source_key}).scalar_one()
    wait = timedelta(seconds=retry_after) if retry_after else timedelta(minutes=BACKOFF_MINUTES[min(n, len(BACKOFF_MINUTES) - 1)]) * (1 + 0.2 * rng())
    due = _now() + wait
    conn.execute(text("UPDATE novrsoc.cti_runs SET status = 'failed', finished_at = now(), error_code = :c, error = :e WHERE id = :i"),
                 {"c": code[:40], "e": message[:300], "i": run_id})
    conn.execute(text("""UPDATE novrsoc.cti_sources SET consecutive_failures = consecutive_failures + 1, last_error_code = :c, last_error = :e,
                         next_run_at = :d, updated_at = now() WHERE key = :k"""), {"c": code[:40], "e": message[:300], "d": due, "k": source_key})
    return due


def quarantine(conn: Connection, run_id: str, source_key: str, external_id: str, reason: str, payload: dict) -> None:
    conn.execute(text("""INSERT INTO novrsoc.cti_quarantine (source_key, external_id, reason, payload, run_id)
                         VALUES (:k, :e, :r, CAST(:p AS jsonb), :i)"""),
                 {"k": source_key, "e": external_id[:200], "r": reason[:300], "p": json.dumps(payload, default=str)[:200000], "i": run_id})


# ---------------------------------------------------------------- the canonical CVE merge
def ingest_cve(conn: Connection, run_id: str, rec: CveRecord) -> str:
    """Store one source's statement about one CVE. Returns 'new', 'modified' or 'unchanged'. Idempotent per (source, CVE, content)."""
    dg = digest_of(rec)
    rev = conn.execute(text("""INSERT INTO novrsoc.cti_revisions (source_key, external_id, digest, run_id, source_modified_at)
                               VALUES (:k, :e, :d, :r, :m) ON CONFLICT (source_key, external_id, digest) DO NOTHING RETURNING id"""),
                       {"k": rec.source_key, "e": rec.cve_id, "d": dg, "r": run_id, "m": rec.modified_at}).scalar()
    if rev is None:
        return "unchanged"                                   # this exact content was already stored
    before = conn.execute(text("SELECT cve_id, state, kev FROM novrsoc.cti_cves WHERE cve_id = :c FOR UPDATE"), {"c": rec.cve_id}).first()
    prev_src = conn.execute(text("SELECT cvss, weaknesses, refs, source_modified_at FROM novrsoc.cti_cve_sources WHERE cve_id = :c AND source_key = :k"),
                            {"c": rec.cve_id, "k": rec.source_key}).first()
    if before is None:
        conn.execute(text("INSERT INTO novrsoc.cti_cves (cve_id, state) VALUES (:c, 'published')"), {"c": rec.cve_id})
    conn.execute(text("""INSERT INTO novrsoc.cti_cve_sources (cve_id, source_key, cvss, weaknesses, refs, source_published_at, source_modified_at, revision_id)
                         VALUES (:c, :k, CAST(:cv AS jsonb), :w, CAST(:rf AS jsonb), :p, :m, :rev)
                         ON CONFLICT (cve_id, source_key) DO UPDATE SET cvss = EXCLUDED.cvss, weaknesses = EXCLUDED.weaknesses, refs = EXCLUDED.refs,
                           source_published_at = EXCLUDED.source_published_at, source_modified_at = EXCLUDED.source_modified_at,
                           revision_id = EXCLUDED.revision_id, updated_at = now()"""),
                 {"c": rec.cve_id, "k": rec.source_key, "cv": json.dumps(rec.cvss), "w": rec.weaknesses, "rf": json.dumps(rec.refs),
                  "p": rec.published_at, "m": rec.modified_at, "rev": rev})
    conn.execute(text("DELETE FROM novrsoc.cti_cve_affected WHERE cve_id = :c AND source_key = :k"), {"c": rec.cve_id, "k": rec.source_key})
    for a in rec.affected:
        conn.execute(text("""INSERT INTO novrsoc.cti_cve_affected (cve_id, source_key, vendor, product, cpe, version_start, version_end, version_exact, status, complete)
                             VALUES (:c, :k, :v, :p, :cpe, :vs, :ve, :vx, :st, :cm)"""),
                     {"c": rec.cve_id, "k": rec.source_key, "v": (a.get("vendor") or "unknown")[:200], "p": (a.get("product") or "unknown")[:200],
                      "cpe": (a.get("cpe") or "")[:400], "vs": a.get("version_start", ""), "ve": a.get("version_end", ""), "vx": a.get("version_exact", ""),
                      "st": a.get("status", "affected"), "cm": bool(a.get("complete"))})
    _rederive(conn, rec)
    now_state = conn.execute(text("SELECT state, kev FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": rec.cve_id}).one()
    if before is None:
        kind, fields = "new", ["created"]
    else:
        fields = [f for f, changed in (("cvss", prev_src is not None and prev_src.cvss != rec.cvss), ("weaknesses", prev_src is not None and list(prev_src.weaknesses) != rec.weaknesses),
                                       ("references", prev_src is not None and prev_src.refs != rec.refs), ("state", before.state != now_state.state),
                                       ("kev", before.kev != now_state.kev)) if changed] or ["content"]
        kind = "rejected" if before.state != "rejected" and now_state.state == "rejected" else "modified"
    conn.execute(text("""INSERT INTO novrsoc.cti_changes (source_key, entity_type, entity_id, kind, changed_fields, revision_id)
                         VALUES (:k, 'cve', :c, :kd, :f, :rev)"""), {"k": rec.source_key, "c": rec.cve_id, "kd": kind, "f": fields, "rev": rev})
    if now_state.kev and (before is None or not before.kev):
        draft_advisory_for_kev(conn, rec.cve_id, rev)
    return "new" if kind == "new" else "modified"


def draft_advisory_for_kev(conn: Connection, cve_id: str, revision_id) -> None:
    """A new KEV entry creates ONE draft per subject and material revision (a later KEV change makes the next revision). Drafts are never customer-visible."""
    n = conn.execute(text("SELECT COALESCE(max(revision), 0) + 1 FROM novrsoc.cti_advisories WHERE subject_type = 'cve' AND subject_id = :c"), {"c": cve_id}).scalar_one()
    if conn.execute(text("SELECT 1 FROM novrsoc.cti_advisories WHERE subject_type = 'cve' AND subject_id = :c AND status = 'draft'"), {"c": cve_id}).first():
        return                                               # an unreviewed draft for this subject already exists
    row = conn.execute(text("""INSERT INTO novrsoc.cti_advisories (subject_type, subject_id, revision, title, evidence_ids, urgency, urgency_reason)
                               VALUES ('cve', :c, :n, :t, CAST(:e AS uuid[]), 'high', 'Listed in a known-exploited catalogue.') ON CONFLICT DO NOTHING RETURNING id"""),
                       {"c": cve_id, "n": n, "t": f"{cve_id}: known exploited", "e": "{" + str(revision_id) + "}"}).scalar()
    if row:
        conn.execute(text("""INSERT INTO novrsoc.cti_advisory_versions (advisory_id, event, snapshot) VALUES (:a, 'drafted', CAST(:s AS jsonb))"""),
                     {"a": row, "s": json.dumps({"subject": cve_id, "revision": n, "reason": "new KEV entry"})})


def _rederive(conn: Connection, rec: CveRecord) -> None:
    """Recompute the canonical row from every source's statement. The CVE Program owns the title/description; NVD fills gaps."""
    row = conn.execute(text("SELECT state, title, description, published_at, modified_at FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": rec.cve_id}).one()
    # A rejection from any source withdraws the record; only the CVE Program (the authority) can reinstate it.
    state = "rejected" if rec.state == "rejected" else ("published" if rec.source_key == "cve_program" else row.state)
    title = rec.title if (rec.title and (rec.source_key == "cve_program" or not row.title)) else row.title
    desc = rec.description if (rec.description and (rec.source_key == "cve_program" or not row.description)) else row.description
    pub = min([d for d in (row.published_at, rec.published_at) if d], default=None)
    mod = max([d for d in (row.modified_at, rec.modified_at) if d], default=None)
    conn.execute(text("""UPDATE novrsoc.cti_cves SET state = :s, title = :t, description = :d, published_at = :p, modified_at = :m, updated_at = now() WHERE cve_id = :c"""),
                 {"s": state, "t": title[:500], "d": desc[:20000], "p": pub, "m": mod, "c": rec.cve_id})
    if rec.kev:                                              # only an explicit KEV field sets the flag, never a score
        conn.execute(text("""UPDATE novrsoc.cti_cves SET kev = true, kev_added = :a, kev_due = :du, kev_action = :ac, kev_source = :k WHERE cve_id = :c"""),
                     {"a": rec.kev.get("added"), "du": rec.kev.get("due"), "ac": (rec.kev.get("action") or "")[:1000], "k": rec.source_key, "c": rec.cve_id})
