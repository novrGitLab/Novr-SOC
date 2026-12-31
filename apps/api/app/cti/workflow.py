"""Advisory handling and watch dispatch.

Advisories are global, analyst-authored guidance: draft -> published -> retracted, with a version history. A draft never reaches a customer query. The reviewer
who publishes or retracts must not be the author. Watches notify an INBOX only (no external email in this release). Dispatch runs per organization after the
change committed, rechecks that the user still belongs to the organization with CTI read access, and is idempotent: one entry per (watch, change, channel).
"""
from __future__ import annotations

import json

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.cti.exposure import RuleError

SEV_RANK = {"any": 0, "medium": 4, "high": 7, "critical": 9}


def _snapshot(conn: Connection, advisory_id) -> dict:
    r = conn.execute(text("SELECT subject_id, revision, status, title, impact, action, mitigation, recommended_owner, urgency, urgency_reason, evidence_strength FROM novrsoc.cti_advisories WHERE id = :a"),
                     {"a": advisory_id}).mappings().one()
    return dict(r)


def _version(conn: Connection, advisory_id, actor: str, event: str) -> None:
    conn.execute(text("INSERT INTO novrsoc.cti_advisory_versions (advisory_id, actor, event, snapshot) VALUES (:a, :u, :e, CAST(:s AS jsonb))"),
                 {"a": advisory_id, "u": actor[:200], "e": event, "s": json.dumps(_snapshot(conn, advisory_id), default=str)})


def create_draft(conn: Connection, *, user_id, label: str, subject_id: str, evidence_ids: list, impact: str, action: str, title: str = "", urgency: str = "normal",
                 urgency_reason: str = "", mitigation: str = "", recommended_owner: str = "") -> str:
    if not conn.execute(text("SELECT 1 FROM novrsoc.cti_cves WHERE cve_id = :c"), {"c": subject_id}).first():
        raise RuleError("unknown_subject", "That CVE is not in the intelligence records.", 404)
    ev = [str(e) for e in evidence_ids]
    if ev and conn.execute(text("SELECT count(*) FROM novrsoc.cti_revisions WHERE id = ANY(CAST(:e AS uuid[]))"), {"e": "{" + ",".join(ev) + "}"}).scalar() != len(set(ev)):
        raise RuleError("unknown_evidence", "One of the evidence records does not exist.", 422)
    n = conn.execute(text("SELECT COALESCE(max(revision), 0) + 1 FROM novrsoc.cti_advisories WHERE subject_type = 'cve' AND subject_id = :c"), {"c": subject_id}).scalar_one()
    aid = conn.execute(text("""INSERT INTO novrsoc.cti_advisories (subject_type, subject_id, revision, title, impact, action, mitigation, recommended_owner, urgency, urgency_reason,
                                 evidence_ids, evidence_strength, created_by, created_label)
                               VALUES ('cve', :c, :n, :t, :i, :a, :m, :o, :u, :ur, CAST(:e AS uuid[]), CASE WHEN cardinality(CAST(:e AS uuid[])) > 1 THEN 'multiple_sources' ELSE 'analyst_confirmed' END, :uid, :l)
                               RETURNING id"""),
                       {"c": subject_id, "n": n, "t": title[:300] or f"{subject_id}: guidance", "i": impact, "a": action, "m": mitigation, "o": recommended_owner, "u": urgency,
                        "ur": urgency_reason, "e": "{" + ",".join(ev) + "}", "uid": user_id, "l": label}).scalar_one()
    _version(conn, aid, label, "drafted")
    return str(aid)


def _get(conn: Connection, advisory_id):
    r = conn.execute(text("SELECT * FROM novrsoc.cti_advisories WHERE id = :a FOR UPDATE"), {"a": advisory_id}).first()
    if r is None:
        raise RuleError("not_found", "Advisory not found.", 404)
    return r


def edit_draft(conn: Connection, advisory_id, label: str, fields: dict) -> None:
    r = _get(conn, advisory_id)
    if r.status != "draft":
        raise RuleError("not_a_draft", "Only a draft can be edited; publish a new revision instead.")
    allowed = {k: v for k, v in fields.items() if k in ("title", "impact", "action", "mitigation", "recommended_owner", "urgency", "urgency_reason") and v is not None}
    if allowed:
        sets = ", ".join(f"{k} = :{k}" for k in allowed)
        conn.execute(text(f"UPDATE novrsoc.cti_advisories SET {sets}, updated_at = now() WHERE id = :a"), {**allowed, "a": advisory_id})  # nosec B608
        _version(conn, advisory_id, label, "edited")


def publish(conn: Connection, advisory_id, user_id, label: str) -> None:
    r = _get(conn, advisory_id)
    if r.status != "draft":
        raise RuleError("not_a_draft", "Only a draft can be published.")
    if r.created_by is not None and r.created_by == user_id:
        raise RuleError("self_review", "A reviewer must be someone other than the author.", 403)
    if not (r.impact.strip() and r.action.strip()):
        raise RuleError("incomplete", "An advisory needs its impact and recommended steps before publication.", 422)
    conn.execute(text("UPDATE novrsoc.cti_advisories SET status = 'published', published_at = now(), reviewed_by = :u, reviewed_label = :l, updated_at = now() WHERE id = :a"),
                 {"u": user_id, "l": label, "a": advisory_id})
    _version(conn, advisory_id, label, "published")


def retract(conn: Connection, advisory_id, user_id, label: str, reason: str) -> int:
    """Retraction hides the advisory from latest/critical, keeps it visible (as retracted) to organizations that received it, and flags their acknowledgements."""
    r = _get(conn, advisory_id)
    if r.status != "published":
        raise RuleError("not_published", "Only a published advisory can be retracted.")
    if r.created_by is not None and r.created_by == user_id:
        raise RuleError("self_review", "A reviewer must be someone other than the author.", 403)
    if not reason.strip():
        raise RuleError("reason_required", "A retraction needs a reason.", 422)
    conn.execute(text("UPDATE novrsoc.cti_advisories SET status = 'retracted', retracted_at = now(), retraction_reason = :r, reviewed_by = :u, reviewed_label = :l, updated_at = now() WHERE id = :a"),
                 {"r": reason[:1000], "u": user_id, "l": label, "a": advisory_id})
    _version(conn, advisory_id, label, "retracted")
    return conn.execute(text("UPDATE novrsoc.cti_advisory_acks SET flagged_retracted = true WHERE advisory_id = :a"), {"a": advisory_id}).rowcount


def dispatch(conn: Connection) -> int:
    """Create inbox entries for this organization's watches from the last 7 days of committed changes. Safe to repeat. Returns how many were created."""
    return conn.execute(text("""
        INSERT INTO novrsoc.cti_notifications (org_id, user_id, watch_id, change_id, summary, deliver_after)
        SELECT novrsoc.app_org(), w.user_id, w.id, ch.id,
               left(ch.entity_id || ': ' || CASE WHEN 'kev' = ANY(ch.changed_fields) THEN 'added to the known-exploited catalogue' WHEN ch.kind = 'new' THEN 'new record'
                                                 WHEN ch.kind = 'rejected' THEN 'rejected' ELSE 'revised (' || array_to_string(ch.changed_fields, ', ') || ')' END, 500),
               CASE WHEN w.frequency = 'daily' THEN date_trunc('day', ch.at) + interval '1 day' ELSE ch.at END
          FROM novrsoc.cti_watches w
          JOIN novrsoc.cti_changes ch ON ch.at > now() - interval '7 days' AND ch.entity_type = 'cve' AND (
                 (w.entity_type = 'cve' AND ch.entity_id = w.entity_id)
              OR (w.entity_type = 'vendor' AND EXISTS (SELECT 1 FROM novrsoc.cti_cve_affected a WHERE a.cve_id = ch.entity_id AND lower(a.vendor) = lower(w.entity_id)))
              OR (w.entity_type = 'product' AND EXISTS (SELECT 1 FROM novrsoc.cti_cve_affected a WHERE a.cve_id = ch.entity_id AND lower(a.vendor || '/' || a.product) = lower(w.entity_id))))
         WHERE NOT w.paused AND ch.at >= w.created_at
           AND ((ch.kind = 'new' AND 'new' = ANY(w.events)) OR (ch.kind = 'rejected' AND 'rejected' = ANY(w.events))
             OR (ch.kind = 'modified' AND (('kev_added' = ANY(w.events) AND 'kev' = ANY(ch.changed_fields)) OR ('modified' = ANY(w.events)))))
           AND EXISTS (SELECT 1 FROM novrsoc.memberships m JOIN novrsoc.role_permissions rp ON rp.role_key = m.role_key AND rp.permission_key = 'intel:read'
                        WHERE m.user_id = w.user_id AND m.org_id = w.org_id)
           AND (w.min_priority = 'any' OR COALESCE((SELECT max((e->>'score')::numeric) FROM novrsoc.cti_cve_sources cs, jsonb_array_elements(cs.cvss) e WHERE cs.cve_id = ch.entity_id), 0)
                >= CASE w.min_priority WHEN 'medium' THEN 4 WHEN 'high' THEN 7 ELSE 9 END)
        ON CONFLICT (watch_id, change_id, channel) DO NOTHING""")).rowcount
