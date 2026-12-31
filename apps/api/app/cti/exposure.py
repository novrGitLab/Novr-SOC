"""Tenant exposure: findings grouped into ONE case per (tenant, asset reference, CVE), priority rules, the case lifecycle and the imports.

Runs on a connection whose organization context is already set (request_connection, or set_config in a job). Public intelligence is read, never written,
here; a public update alone never creates a finding. Only an authorised source does: a completed assessment (Greenbone, through the VMS findings) or the
private CSV fallback.

Rules enforced:
  * Priority (first matching rule): P1 confirmed + KEV; P2 confirmed + critical severity; P3 other confirmed; review for candidates and stale evidence.
  * A scan that failed never closes anything. Resolving needs documented verification or a later `recheck_clear` result from an authorised source.
  * A finding that comes back after it was resolved reopens the SAME case.
  * False positive needs a reason; accepted risk needs an owner and a future expiry, and reopens when it expires.
  * The change log (cti_finding_log) is append-only.
"""
from __future__ import annotations

import csv
import io
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

STALE_AFTER = timedelta(days=30)
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
TRANSITIONS = {
    "open": {"triage", "in_progress", "false_positive", "accepted_risk"},
    "triage": {"in_progress", "false_positive", "accepted_risk", "open"},
    "in_progress": {"pending_verification", "false_positive", "accepted_risk", "triage"},
    "pending_verification": {"resolved", "in_progress"},
    "resolved": {"open"},
    "false_positive": {"open"},
    "accepted_risk": {"open", "in_progress"},
}
MAX_CSV_ROWS = 5000


class RuleError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.status = code, status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def severity_of(conn: Connection, cve_id: str) -> str:
    sc = conn.execute(text("""SELECT COALESCE(max(CASE WHEN left(e->>'version', 1) IN ('3', '4') THEN (e->>'score')::numeric END), max((e->>'score')::numeric))
                              FROM novrsoc.cti_cve_sources cs JOIN novrsoc.cti_sources s ON s.key = cs.source_key AND s.rights = 'permitted' AND s.display_allowed,
                                   jsonb_array_elements(cs.cvss) e WHERE cs.cve_id = :c"""), {"c": cve_id}).scalar()
    if sc is None:
        return "unscored"
    return "critical" if sc >= 9 else "high" if sc >= 7 else "medium" if sc >= 4 else "low" if sc > 0 else "none"


def compute_priority(confidence: str, kev: bool, severity: str, last_observed: datetime, now: datetime | None = None) -> tuple[str, str]:
    """First matching rule wins. Returns (priority, the rule that fired), which the UI shows beside every badge."""
    now = now or _now()
    if confidence != "confirmed":
        return "review", "Review: the product match is a candidate, not a confirmed affected installation."
    if now - last_observed > STALE_AFTER:
        return "review", "Review: the last observation is older than 30 days."
    if kev:
        return "P1", "P1: confirmed affected installation with known-exploited (KEV) evidence."
    if severity == "critical":
        return "P2", "P2: confirmed finding with critical severity."
    return "P3", "P3: other confirmed finding."


def _log(conn: Connection, finding_id, actor: str, frm: str, to: str, reason: str = "") -> None:
    conn.execute(text("""INSERT INTO novrsoc.cti_finding_log (org_id, finding_id, actor, from_status, to_status, reason)
                         VALUES (novrsoc.app_org(), :f, :a, :s, :t, :r)"""), {"f": finding_id, "a": actor[:200], "s": frm, "t": to, "r": reason[:1000]})


def _asset_id(conn: Connection, ref: str):
    return conn.execute(text("""SELECT id FROM novrsoc.assets WHERE status = 'active' AND (lower(hostname::text) = lower(:r) OR lower(fqdn::text) = lower(:r)
                                OR lower(display_name) = lower(:r) OR host(primary_ip) = :r) ORDER BY created_at LIMIT 1"""), {"r": ref}).scalar()


def record_observation(conn: Connection, *, asset_ref: str, cve_id: str, source: str, external_ref: str, observed_at: datetime, kind: str = "detected",
                       batch_id=None, confidence: str = "confirmed", actor: str = "system") -> str:
    """Store one tool result. Returns duplicate | new | reopened | updated | clear. Idempotent per (tenant, source, external_ref)."""
    ev = conn.execute(text("SELECT 1 FROM novrsoc.cti_finding_evidence WHERE source = :s AND external_ref = :e"), {"s": source, "e": external_ref}).first()
    if ev:
        return "duplicate"
    f = conn.execute(text("SELECT * FROM novrsoc.cti_findings WHERE asset_ref = :a AND cve_id = :c FOR UPDATE"), {"a": asset_ref, "c": cve_id}).first()
    if f is None:
        if kind == "recheck_clear":
            return "clear"                                    # nothing to verify: a clear result alone creates no finding
        fid = conn.execute(text("""INSERT INTO novrsoc.cti_findings (org_id, asset_id, asset_ref, cve_id, confidence, first_observed_at, last_observed_at)
                                   VALUES (novrsoc.app_org(), :i, :a, :c, :cf, :o, :o) RETURNING id"""),
                           {"i": _asset_id(conn, asset_ref), "a": asset_ref, "c": cve_id, "cf": confidence, "o": observed_at}).scalar_one()
        _log(conn, fid, actor, "", "open", f"first observed by {source}")
        outcome = "new"
    else:
        fid, outcome = f.id, "updated"
        if kind == "detected":
            conn.execute(text("UPDATE novrsoc.cti_findings SET last_observed_at = GREATEST(last_observed_at, :o), updated_at = now() WHERE id = :f"), {"o": observed_at, "f": fid})
            if f.status == "resolved" and (f.resolved_at is None or observed_at > f.resolved_at):
                conn.execute(text("""UPDATE novrsoc.cti_findings SET status = 'open', resolved_at = NULL, verification_ref = '', revision = revision + 1, updated_at = now() WHERE id = :f"""), {"f": fid})
                _log(conn, fid, actor, "resolved", "open", "the finding was observed again; the existing case was reopened")
                outcome = "reopened"
    conn.execute(text("""INSERT INTO novrsoc.cti_finding_evidence (org_id, finding_id, source, external_ref, kind, observed_at, batch_id)
                         VALUES (novrsoc.app_org(), :f, :s, :e, :k, :o, :b)"""), {"f": fid, "s": source, "e": external_ref, "k": kind, "o": observed_at, "b": batch_id})
    return outcome


def refresh_priorities(conn: Connection) -> None:
    """Recompute priority from the CURRENT public data and reopen accepted risks that expired. Cheap per organization; called on reads and by jobs."""
    for r in conn.execute(text("SELECT id, status, accepted_until FROM novrsoc.cti_findings WHERE status = 'accepted_risk' AND accepted_until < now()")).all():
        conn.execute(text("UPDATE novrsoc.cti_findings SET status = 'open', revision = revision + 1, updated_at = now() WHERE id = :f"), {"f": r.id})
        _log(conn, r.id, "system", "accepted_risk", "open", "the accepted-risk period expired")
    rows = conn.execute(text("""SELECT f.id, f.confidence, f.last_observed_at, f.priority, f.priority_rule, COALESCE(c.kev, false) AS kev, f.cve_id
                                FROM novrsoc.cti_findings f LEFT JOIN novrsoc.cti_cves c ON c.cve_id = f.cve_id
                                WHERE f.status NOT IN ('resolved', 'false_positive')""")).all()
    sev: dict[str, str] = {}
    for r in rows:
        s = sev.setdefault(r.cve_id, severity_of(conn, r.cve_id))
        pr, rule = compute_priority(r.confidence, r.kev, s, r.last_observed_at)
        if (pr, rule) != (r.priority, r.priority_rule):
            conn.execute(text("UPDATE novrsoc.cti_findings SET priority = :p, priority_rule = :r WHERE id = :i"), {"p": pr, "r": rule, "i": r.id})


def transition(conn: Connection, finding_id, expected_revision: int, actor: str, *, status: str | None = None, owner_id=None, owner_label: str | None = None,
               due_at: datetime | None = None, reason: str = "", verification_ref: str = "", accepted_until: datetime | None = None) -> None:
    f = conn.execute(text("SELECT * FROM novrsoc.cti_findings WHERE id = :f FOR UPDATE"), {"f": finding_id}).first()
    if f is None:
        raise RuleError("not_found", "Finding not found.", 404)
    if f.revision != expected_revision:
        raise RuleError("revision_conflict", "The finding changed since you loaded it. Reload and try again.", 412)
    sets, args = {"revision": "revision + 1", "updated_at": "now()"}, {"f": finding_id}
    if owner_id is not None or owner_label is not None:
        sets["owner_id"], sets["owner_label"] = ":oid", ":ol"
        args.update(oid=owner_id, ol=(owner_label or "")[:200])
    if due_at is not None:
        sets["due_at"], args["due"] = ":due", due_at
        sets["due_at"] = ":due"
    if status and status != f.status:
        if status not in TRANSITIONS.get(f.status, set()):
            raise RuleError("invalid_transition", f"A finding cannot move from {f.status} to {status}.")
        if status == "false_positive" and not reason.strip():
            raise RuleError("reason_required", "A false positive needs a reason.", 422)
        if status == "accepted_risk":
            if not (owner_id or (owner_label or f.owner_label) or f.owner_id) or accepted_until is None or accepted_until <= _now():
                raise RuleError("owner_and_expiry_required", "Accepted risk needs an owner and a future expiry.", 422)
            sets["accepted_until"], args["au"] = ":au", accepted_until
        if status == "resolved":
            clear = conn.execute(text("""SELECT 1 FROM novrsoc.cti_finding_evidence WHERE finding_id = :f AND kind = 'recheck_clear'
                                         AND observed_at > COALESCE((SELECT max(observed_at) FROM novrsoc.cti_finding_evidence WHERE finding_id = :f AND kind = 'detected'), '-infinity')"""),
                                 {"f": finding_id}).first()
            if not (verification_ref.strip() or clear):
                raise RuleError("verification_required", "Resolving needs a successful comparable recheck or documented verification. A failed scan never closes a finding.", 422)
            sets["resolved_at"], sets["verification_ref"] = "now()", ":vr"
            args["vr"] = verification_ref[:500] or "comparable recheck"
        sets["status"], args["st"] = ":st", status
        sets["reason"], args["rs"] = ":rs", reason[:1000]
    if "status" not in sets and not reason and owner_id is None and owner_label is None and due_at is None:
        return
    sql = ", ".join(f"{k} = {v}" for k, v in sets.items()).replace(":due", ":due")
    conn.execute(text(f"UPDATE novrsoc.cti_findings SET {sql} WHERE id = :f"), {**args, **({"due": due_at} if due_at is not None else {})})  # nosec B608
    _log(conn, finding_id, actor, f.status, status or f.status, reason or ("assignment updated" if not status else ""))


# ---------------------------------------------------------------- imports
def parse_csv(content: str) -> tuple[list[dict], list[dict]]:
    """Validate the COMPLETE file. Returns (valid rows, rejected rows with the reason). Does not write."""
    reader = csv.DictReader(io.StringIO(content))
    need = {"asset_ref", "finding_ref", "cve_id", "observed_at", "status"}
    if not reader.fieldnames or not need <= {h.strip() for h in reader.fieldnames}:
        raise RuleError("bad_header", "The file needs the columns asset_ref, finding_ref, cve_id, observed_at and status.", 422)
    ok, bad, seen = [], [], set()
    for n, raw in enumerate(reader, start=2):
        if n - 1 > MAX_CSV_ROWS:
            raise RuleError("too_many_rows", f"At most {MAX_CSV_ROWS} rows per file.", 422)
        row = {k.strip(): (v or "").strip() for k, v in raw.items() if k}
        why = None
        if not row.get("asset_ref") or len(row["asset_ref"]) > 200:
            why = "asset_ref is empty or too long"
        elif not row.get("finding_ref") or len(row["finding_ref"]) > 180:
            why = "finding_ref is empty or too long"
        elif not CVE.match(row.get("cve_id", "").upper()):
            why = "cve_id is not a CVE identifier"
        elif row.get("status", "").lower() not in ("open", "fixed", "failed"):
            why = "status must be open, fixed or failed"
        else:
            try:
                d = datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00"))
                row["_at"] = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
            except ValueError:
                why = "observed_at is not an ISO date"
        if not why and row["finding_ref"] in seen:
            why = "finding_ref is repeated in the file"
        if why:
            bad.append({"line": n, "reason": why})
            continue
        seen.add(row["finding_ref"])
        row["cve_id"], row["status"] = row["cve_id"].upper(), row["status"].lower()
        ok.append(row)
    return ok, bad


def import_csv(conn: Connection, *, external_batch_id: str, content: str, actor: str, skip_invalid: bool = False) -> dict:
    """Idempotent per (tenant, connector, batch id): replaying a batch returns the stored result and changes nothing. A `failed` row never closes anything."""
    prior = conn.execute(text("SELECT id, accepted, rejected, status FROM novrsoc.cti_import_batches WHERE connector = 'csv' AND external_batch_id = :b"), {"b": external_batch_id}).first()
    if prior:
        return {"job_id": str(prior.id), "status": prior.status, "accepted": prior.accepted, "rejected": prior.rejected, "replayed": True}
    ok, bad = parse_csv(content)
    if bad and not skip_invalid:
        raise RuleError("invalid_rows", f"{len(bad)} row(s) are invalid; nothing was imported. Fix the file or import only the valid rows.", 422)
    batch = conn.execute(text("""INSERT INTO novrsoc.cti_import_batches (org_id, connector, external_batch_id, accepted, rejected, errors, created_by)
                                 VALUES (novrsoc.app_org(), 'csv', :b, :a, :r, CAST(:e AS jsonb), :u) RETURNING id"""),
                         {"b": external_batch_id, "a": len(ok), "r": len(bad), "e": __import__("json").dumps(bad[:100]), "u": actor[:200]}).scalar_one()
    for r in ok:
        if r["status"] == "failed":
            continue                                          # a failed scan is not evidence of anything
        record_observation(conn, asset_ref=r["asset_ref"], cve_id=r["cve_id"], source="csv", external_ref=f"{external_batch_id}:{r['finding_ref']}", observed_at=r["_at"],
                           kind="recheck_clear" if r["status"] == "fixed" else "detected", batch_id=batch, actor=actor)
    refresh_priorities(conn)
    return {"job_id": str(batch), "status": "complete", "accepted": len(ok), "rejected": len(bad), "replayed": False}


def sync_assessments(conn: Connection) -> int:
    """Import findings of COMPLETED assessments (the VMS findings table is written only from completed scan jobs). Idempotent per finding + CVE + last observation."""
    n = 0
    for f in conn.execute(text("SELECT id, host, cves, last_seen_at FROM novrsoc.vms_findings WHERE cardinality(cves) > 0")).all():
        for cve in f.cves:
            if CVE.match(cve or "") and record_observation(conn, asset_ref=f.host, cve_id=cve, source="greenbone", external_ref=f"vms:{f.id}:{cve}:{int(f.last_seen_at.timestamp())}",
                                                           observed_at=f.last_seen_at) in ("new", "reopened", "updated"):
                n += 1
    refresh_priorities(conn)
    return n
