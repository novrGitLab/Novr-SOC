"""Email Security: qualifying email events become canonical alerts, and the SOAR automation engine decides the case.

Flow (jobs worker, inside the organization's own transaction; RLS applies):
  1. promote(): every email event with risk `high` or `critical`, status `new`, no alert yet and no case yet becomes ONE
     alert (source = the provider, external_id = `email-event:<event id>`, rule `email-high` / `email-critical`). The
     unique (org, source, external_id) key and email_events.alert_id make it idempotent: a repeated connector delivery
     stores no second event (unique provider event id), and a processed event is never promoted again. Low, medium and
     informational events stay stored and visible, and are never promoted.
  2. app.soar.automation.process() reads the alert like any other new alert and applies the built-in email policy
     below (class A, incident group `email-threat`, entity = the recipient mailbox): suppression, correlation (join /
     escalate / reopen / new case) and the standard playbook as a DRY RUN. Nothing bypasses the engine.
  3. link_case(): the engine writes the case back to the event (email_events.case_id; status `investigating`).
A failure to promote one event is recorded on it (promotion_attempts, promotion_error) inside a savepoint and retried
next cycle, at most MAX_ATTEMPTS times; it never blocks the other events. The alert holds metadata only (no body, no
attachment), as the event does.

The email rule ids are not numbers, so they can never collide with a Wazuh rule id (the Wazuh catalogue only holds
numeric ids). They need no catalogue row: the policy is part of the release, like the standard playbook.
"""
from __future__ import annotations

import json
import logging
import uuid
from types import SimpleNamespace

from sqlalchemy import text
from sqlalchemy.engine import Connection

log = logging.getLogger("novrsoc.protection.email_cases")

MAX_ATTEMPTS = 5
EMAIL_SOURCES = ("microsoft_graph", "google_workspace")
RULES = {"high": ("email-high", 12), "critical": ("email-critical", 14)}
RULE_IDS = frozenset(r for r, _ in RULES.values())

# The built-in email incident policy (same attributes as an alert_rule_policies row).
POLICY = SimpleNamespace(rule_id="email", title="Email threat", classification="A", incident_group="email-threat", entity="user",
                         threshold_count=None, threshold_window_minutes=None, correlation_window_minutes=1440,
                         reopen_window_minutes=4320, case_severity=None, email=True)


def policy_for(a) -> SimpleNamespace | None:
    """The email policy for an alert promoted from an email event; None for every other alert."""
    if getattr(a, "source", None) in EMAIL_SOURCES and a.rule_id in RULE_IDS:
        return POLICY
    return None


def promote(conn: Connection, org_id: uuid.UUID, *, limit: int = 200) -> dict:
    out = {"promoted": 0, "failed": 0}
    rows = conn.execute(text("""SELECT * FROM novrsoc.email_events
                                WHERE alert_id IS NULL AND case_id IS NULL AND status = 'new' AND risk IN ('high', 'critical')
                                  AND promotion_attempts < :m
                                ORDER BY received_at, id LIMIT :n"""), {"m": MAX_ATTEMPTS, "n": limit}).all()
    for e in rows:
        try:
            with conn.begin_nested():
                _promote_one(conn, org_id, e)
            out["promoted"] += 1
        except Exception as exc:          # recorded on the event and retried next cycle (bounded)
            log.exception("email event promotion failed")
            conn.execute(text("""UPDATE novrsoc.email_events SET promotion_attempts = promotion_attempts + 1, promotion_error = :e
                                 WHERE id = :i"""), {"e": f"{type(exc).__name__}"[:300], "i": e.id})
            out["failed"] += 1
    return out


def _promote_one(conn: Connection, org_id: uuid.UUID, e) -> None:
    rule_id, level = RULES[e.risk]
    recipient = (e.recipient or "").lower()
    cats = ", ".join(e.categories) or "threat"
    desc = f"Email {cats} from {e.sender or 'an unknown sender'} to {recipient or 'a mailbox'} ({e.provider}, action {e.action})"
    raw = {"email_event_id": str(e.id), "provider": e.provider, "provider_event_id": e.provider_event_id, "message_id": e.message_id,
           "sender": e.sender, "sender_domain": e.sender_domain, "recipient": e.recipient, "subject": e.subject, "categories": list(e.categories),
           "action": e.action, "action_by": e.action_by, "spf": e.spf, "dkim": e.dkim, "dmarc": e.dmarc, "urls": e.urls,
           "risk": e.risk, "risk_signals": e.risk_signals}
    row = conn.execute(text("""INSERT INTO novrsoc.alerts (org_id, source, external_id, rule_id, rule_level, rule_description, severity,
                                 agent_id, agent_name, src_ip, observed_at, user_name, raw)
                               VALUES (:o, :s, :x, :r, :l, :d, :sev, '', '', :ip, :t, :u, CAST(:raw AS jsonb))
                               ON CONFLICT (org_id, source, external_id) DO UPDATE SET updated_at = novrsoc.alerts.updated_at
                               RETURNING id"""),
                       {"o": org_id, "s": e.provider, "x": f"email-event:{e.id}", "r": rule_id, "l": level, "d": desc[:1000], "sev": e.risk,
                        "ip": str(e.source_ip) if e.source_ip else None, "t": e.received_at, "u": recipient or "unknown-recipient",
                        "raw": json.dumps(raw, default=str)}).one()
    conn.execute(text("UPDATE novrsoc.email_events SET alert_id = :a, promotion_error = '' WHERE id = :i"), {"a": row.id, "i": e.id})


def link_case(conn: Connection, alert_id: uuid.UUID, case_id: uuid.UUID) -> None:
    """Write the case the engine decided back to the email event of this alert."""
    conn.execute(text("""UPDATE novrsoc.email_events SET case_id = COALESCE(case_id, :c),
                           status = CASE WHEN status = 'new' THEN 'investigating' ELSE status END
                         WHERE alert_id = :a"""), {"c": case_id, "a": alert_id})
    from app.protection import email_investigations
    org = conn.execute(text("SELECT org_id FROM novrsoc.email_events WHERE alert_id = :a"), {"a": alert_id}).scalar()
    if org is not None:
        email_investigations.adopt_case(conn, org, alert_id, case_id)
