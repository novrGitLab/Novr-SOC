"""Email Security: cross-message investigations.

Related phishing messages are grouped into ONE investigation, while every message (one email_events row per recipient) keeps
its own evidence. Grouping uses only STRONG shared keys, in this order of authority:

  phishing_domain    the sender's or a link's domain is a lookalike the organization's Brand Protection already tracks
                     (a brand finding that is not dismissed) -- the investigation opens on the FIRST such message;
  dmarc_source       the message's sending address is a source that failed in one of the organization's DMARC reports
                     -- opens on the first such message;
  shared_url_domain  the same link domain reaches two or more different recipients. A single message never opens one,
                     and well-known shared mail/CDN infrastructure is never a key.

Idempotent: a message is correlated once (email_events.correlated_at); replaying a delivery stores no second event
(unique provider event id) and the (investigation, event) timeline row is unique. Each lookup records its OUTCOME
(confirmed / no_result / timeout / unavailable), so "nothing found" is never confused with "the check could not run".
Everything runs in the organization's own transaction; RLS applies and every statement also names the organization.

Case handling: opening or linking a case is separate (case_for_investigation). It reuses a case the SOAR engine already opened
for any member message, locks the investigation row so a manual and an automatic escalation cannot create two, and relies on
the cases (org, source, source_id) unique key.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.engine import Connection

log = logging.getLogger("novrsoc.protection.email_investigations")

# Shared infrastructure that many unrelated senders use: never a correlation key by itself.
SHARED_INFRASTRUCTURE = frozenset({
    "microsoft.com", "office.com", "office365.com", "outlook.com", "live.com", "sharepoint.com", "onedrive.com", "google.com",
    "googleapis.com", "gstatic.com", "docs.google.com", "drive.google.com", "gmail.com", "amazonaws.com", "cloudfront.net",
    "azureedge.net", "windows.net", "linkedin.com", "facebook.com", "twitter.com", "x.com", "youtube.com", "github.com",
    "mailchimp.com", "sendgrid.net", "mailgun.org", "list-manage.com", "bit.ly", "t.co", "goo.gl", "tinyurl.com", "apple.com",
    "dropbox.com", "zoom.us", "adobe.com", "docusign.net", "salesforce.com"})
BATCH = 200


def _base(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def _is_shared(domain: str) -> bool:
    d = _base(domain)
    return any(d == s or d.endswith("." + s) for s in SHARED_INFRASTRUCTURE)


def _candidate_domains(e) -> list[str]:
    out = [_base(e.sender_domain)] + [_base(u.get("domain", "")) for u in (e.urls or []) if isinstance(u, dict)]
    return list(dict.fromkeys(d for d in out if d))


def _record(conn: Connection, org, event_id, kind: str, subject: str, outcome: str, detail: str = "") -> None:
    conn.execute(text("""INSERT INTO novrsoc.email_lookups (org_id, event_id, kind, subject, outcome, detail)
                         VALUES (:o, :e, :k, :s, :out, :d)
                         ON CONFLICT (org_id, event_id, kind, subject) DO UPDATE SET outcome = EXCLUDED.outcome,
                           detail = EXCLUDED.detail, checked_at = now()"""),
                 {"o": org, "e": event_id, "k": kind, "s": subject[:300], "out": outcome, "d": detail[:300]})


def _open(conn: Connection, org, key: str, kind: str, title: str, seen: datetime):
    """Open (or find) the investigation for a key. Race-safe: the unique (org, key) decides."""
    row = conn.execute(text("""INSERT INTO novrsoc.email_investigations (org_id, correlation_key, kind, title, first_seen_at, last_seen_at)
                               VALUES (:o, :k, :kind, :t, :s, :s) ON CONFLICT (org_id, correlation_key) DO NOTHING RETURNING id"""),
                       {"o": org, "k": key, "kind": kind, "t": title[:300], "s": seen}).first()
    if row:
        _timeline(conn, org, row.id, None, "opened", {"key": key, "kind": kind})
        return row.id
    return conn.execute(text("SELECT id FROM novrsoc.email_investigations WHERE org_id = :o AND correlation_key = :k"),
                        {"o": org, "k": key}).scalar_one()


def _timeline(conn: Connection, org, inv, event_id, kind: str, detail: dict, actor: str = "system") -> None:
    import json
    conn.execute(text("""INSERT INTO novrsoc.email_investigation_timeline (org_id, investigation_id, event_id, kind, detail, actor_label)
                         VALUES (:o, :i, :e, :k, CAST(:d AS jsonb), :a) ON CONFLICT DO NOTHING"""),
                 {"o": org, "i": inv, "e": event_id, "k": kind, "d": json.dumps(detail, default=str), "a": actor[:320]})


def _attach(conn: Connection, org, inv, e, via: str) -> None:
    conn.execute(text("UPDATE novrsoc.email_events SET investigation_id = :i, correlated_at = now() WHERE id = :e AND org_id = :o"),
                 {"i": inv, "e": e.id, "o": org})
    conn.execute(text("""UPDATE novrsoc.email_investigations SET last_seen_at = GREATEST(last_seen_at, :t),
                           first_seen_at = LEAST(first_seen_at, :t) WHERE id = :i AND org_id = :o"""),
                 {"t": e.received_at, "i": inv, "o": org})
    _timeline(conn, org, inv, e.id, "message_added", {"recipient": e.recipient, "sender": e.sender, "via": via})


def _tracked_lookalike(conn: Connection, org, domain: str) -> bool:
    return bool(conn.execute(text("""SELECT 1 FROM novrsoc.brand_findings WHERE org_id = :o AND lower(value) = :d
                                       AND status <> 'dismissed' AND source IN ('rdap', 'crtsh') LIMIT 1"""),
                             {"o": org, "d": domain}).first())


def _failing_dmarc_source(conn: Connection, org, ip: str) -> bool:
    if not ip:
        return False
    return bool(conn.execute(text("""SELECT 1 FROM novrsoc.dmarc_reports r, jsonb_array_elements(r.records) x
                                     WHERE r.org_id = :o AND x->>'source_ip' = :ip AND r.messages_failing > 0
                                       AND (x->>'dkim' <> 'pass' OR x->>'spf' <> 'pass') LIMIT 1"""), {"o": org, "ip": ip}).first())


def correlate_event(conn: Connection, org, e) -> str | None:
    """Correlate ONE stored message. Returns the investigation key it joined, or None."""
    domains = [d for d in _candidate_domains(e) if not _is_shared(d)]
    for d in domains:                                                  # 1. tracked phishing domain
        try:
            with conn.begin_nested():
                hit = _tracked_lookalike(conn, org, d)
                _record(conn, org, e.id, "phishing_domain", d, "confirmed" if hit else "no_result")
        except Exception as exc:                                       # the check could not run: say so, do not guess
            _record_safely(conn, org, e.id, "phishing_domain", d, exc)
            continue
        if hit:
            inv = _open(conn, org, f"phish:{d}", "phishing_domain", f"Phishing domain {d}", e.received_at)
            _attach(conn, org, inv, e, "phishing_domain")
            return f"phish:{d}"
    ip = str(e.source_ip) if e.source_ip else ""
    if ip:                                                             # 2. suspicious DMARC source
        try:
            with conn.begin_nested():
                hit = _failing_dmarc_source(conn, org, ip)
                _record(conn, org, e.id, "dmarc_source", ip, "confirmed" if hit else "no_result")
        except Exception as exc:
            _record_safely(conn, org, e.id, "dmarc_source", ip, exc)
            hit = False
        if hit:
            inv = _open(conn, org, f"dmarc:{ip}", "dmarc_source", f"Suspicious DMARC source {ip}", e.received_at)
            _attach(conn, org, inv, e, "dmarc_source")
            return f"dmarc:{ip}"
    for u in [u for u in (e.urls or []) if isinstance(u, dict)]:      # 3. same link reported to 2+ recipients
        d = _base(u.get("domain", ""))
        if not d or _is_shared(d):
            continue
        others = conn.execute(text("""SELECT DISTINCT lower(recipient) AS r FROM novrsoc.email_events WHERE org_id = :o AND id <> :e
                                      AND CAST(urls AS text) ILIKE :pat AND received_at > :t - interval '7 days'"""),
                              {"o": org, "e": e.id, "pat": f'%"domain": "{d}"%', "t": e.received_at}).all()
        recipients = {r.r for r in others} | {(e.recipient or "").lower()}
        outcome = "confirmed" if len(recipients) >= 2 else "no_result"
        _record(conn, org, e.id, "shared_url_domain", d, outcome, f"{len(recipients)} recipient(s)")
        if outcome == "confirmed":
            inv = _open(conn, org, f"url:{d}", "shared_url_domain", f"Link domain {d} reported to {len(recipients)} recipients", e.received_at)
            _attach(conn, org, inv, e, "shared_url_domain")
            for o in conn.execute(text("""SELECT * FROM novrsoc.email_events WHERE org_id = :o AND id <> :e AND investigation_id IS NULL
                                         AND CAST(urls AS text) ILIKE :pat"""), {"o": org, "e": e.id, "pat": f'%"domain": "{d}"%'}):
                _attach(conn, org, inv, o, "shared_url_domain")
            return f"url:{d}"
    return None


def _record_safely(conn, org, event_id, kind, subject, exc) -> None:
    outcome = "timeout" if isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.lower() else "unavailable"
    try:
        with conn.begin_nested():
            _record(conn, org, event_id, kind, subject, outcome, type(exc).__name__)
    except Exception:
        log.exception("could not record the correlation outcome")


def correlate(conn: Connection, org, *, limit: int = BATCH) -> dict:
    """Correlate stored, not yet correlated messages of one organization. A failure on one message never blocks the others."""
    out = {"correlated": 0, "joined": 0, "failed": 0}
    rows = conn.execute(text("""SELECT * FROM novrsoc.email_events WHERE org_id = :o AND correlated_at IS NULL
                                ORDER BY received_at, id LIMIT :n"""), {"o": org, "n": limit}).all()
    for e in rows:
        try:
            with conn.begin_nested():
                key = correlate_event(conn, org, e)
                conn.execute(text("UPDATE novrsoc.email_events SET correlated_at = COALESCE(correlated_at, now()) WHERE id = :e AND org_id = :o"),
                             {"e": e.id, "o": org})
            out["correlated"] += 1
            out["joined"] += 1 if key else 0
        except Exception:
            log.exception("email correlation failed for one message")
            out["failed"] += 1
    return out


def case_for_investigation(conn: Connection, org, inv_id: uuid.UUID, *, creator, actor_label: str) -> tuple[uuid.UUID, bool]:
    """The ONE case of an investigation. `creator(conn, title, severity, source_id, summary)` creates a case idempotently.
    Locks the investigation row, so a manual and an automatic escalation cannot both create a case."""
    inv = conn.execute(text("SELECT * FROM novrsoc.email_investigations WHERE id = :i AND org_id = :o FOR UPDATE"),
                       {"i": inv_id, "o": org}).first()
    if inv is None:
        raise LookupError("investigation not found")
    members = conn.execute(text("SELECT * FROM novrsoc.email_events WHERE investigation_id = :i AND org_id = :o ORDER BY received_at"),
                           {"i": inv_id, "o": org}).all()
    case_id = inv.case_id
    if case_id is None:           # reuse a case the SOAR engine already opened for a member message (still this organization)
        case_id = next((m.case_id for m in members if m.case_id), None)
        if case_id is not None and conn.execute(text("SELECT 1 FROM novrsoc.cases WHERE id = :c AND org_id = :o"), {"c": case_id, "o": org}).first() is None:
            case_id = None
    created = False
    if case_id is None:
        sev = "critical" if any(m.risk == "critical" for m in members) else "high"
        recipients = sorted({(m.recipient or "").lower() for m in members if m.recipient})
        case_id, created = creator(conn, f"Email investigation: {inv.title}", sev, f"email_investigation:{inv.id}",
                                   f"{len(members)} related message(s) to {len(recipients)} recipient(s); key {inv.correlation_key}.")
    conn.execute(text("UPDATE novrsoc.email_investigations SET case_id = :c WHERE id = :i AND org_id = :o AND case_id IS NULL"),
                 {"c": case_id, "i": inv_id, "o": org})
    conn.execute(text("""UPDATE novrsoc.email_events SET case_id = COALESCE(case_id, :c),
                           status = CASE WHEN status = 'new' THEN 'investigating' ELSE status END
                         WHERE investigation_id = :i AND org_id = :o"""), {"c": case_id, "i": inv_id, "o": org})
    _timeline(conn, org, inv_id, None, "case_linked", {"case_id": str(case_id), "created": created}, actor_label)
    return case_id, created


def adopt_case(conn: Connection, org, alert_id, case_id) -> None:
    """The SOAR engine decided a case for an alert: let that message's investigation share it (first case wins)."""
    conn.execute(text("""UPDATE novrsoc.email_investigations i SET case_id = :c
                         FROM novrsoc.email_events e WHERE e.alert_id = :a AND e.org_id = :o AND i.id = e.investigation_id
                           AND i.org_id = e.org_id AND i.case_id IS NULL"""), {"c": case_id, "a": alert_id, "o": org})
