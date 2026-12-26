"""Remediation lifecycle helpers: the stage a finding is in, the append-only timeline, and risk-acceptance expiry.

Stages are derived from stored state only (finding status, task, approval, verification), never kept as a second field that can drift.
Closure is never claimed by a person: `verified` comes from scan or Wazuh evidence (the existing VMS rules), `risk_accepted` only from an
approved, unexpired acceptance by a person other than the requester.
"""
from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection

STAGE_SQL = """CASE
  WHEN f.status = 'verified' THEN 'verified'
  WHEN f.status = 'risk_accepted' THEN 'risk_accepted'
  WHEN f.status = 'false_positive' THEN 'closed'
  WHEN f.status = 'fixed_pending_verification' THEN 'awaiting_verification'
  WHEN t.approval_state = 'requested' THEN 'awaiting_approval'
  WHEN t.status = 'done' THEN 'closed'
  WHEN f.status = 'in_progress' OR t.status = 'in_progress' THEN 'in_progress'
  WHEN t.assignee_id IS NOT NULL OR t.owner_label <> '' THEN 'assigned'
  ELSE 'open' END"""


def event(conn: Connection, finding_id: uuid.UUID, kind: str, p, detail: str = "") -> None:
    conn.execute(text("""INSERT INTO novrsoc.vlm_remediation_events (org_id, finding_id, kind, actor_id, actor_label, detail)
                         VALUES (novrsoc.app_org(), :f, :k, :u, :l, :d)"""),
                 {"f": finding_id, "k": kind, "u": getattr(p, "user_id", None), "l": getattr(p, "email", "system")[:200], "d": detail[:1000]})


def has_approved_acceptance(conn: Connection, finding_id: uuid.UUID) -> bool:
    return bool(conn.execute(text("""SELECT 1 FROM novrsoc.vlm_risk_acceptances WHERE finding_id = :f AND state = 'approved' AND expires_at > now()"""),
                             {"f": finding_id}).first())


def expire_acceptances(conn: Connection) -> int:
    """Approved acceptances past their expiry end: the finding is open again and its task is reopened. Own organization (RLS)."""
    rows = conn.execute(text("""UPDATE novrsoc.vlm_risk_acceptances SET state = 'expired' WHERE state = 'approved' AND expires_at <= now()
                                RETURNING finding_id""")).all()
    for r in rows:
        conn.execute(text("""UPDATE novrsoc.vms_findings SET status = 'reopened', resolution_basis = '', resolved_at = NULL
                             WHERE id = :f AND status = 'risk_accepted'"""), {"f": r.finding_id})
        conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET status = 'open', updated_at = now() WHERE finding_id = :f AND status = 'cancelled'"),
                     {"f": r.finding_id})
        conn.execute(text("""INSERT INTO novrsoc.vlm_remediation_events (org_id, finding_id, kind, actor_label, detail)
                             VALUES (novrsoc.app_org(), :f, 'risk_acceptance_expired', 'system', 'The approved acceptance reached its expiry date')"""),
                     {"f": r.finding_id})
    return len(rows)
