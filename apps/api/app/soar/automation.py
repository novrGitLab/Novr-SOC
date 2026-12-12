"""NovrSOAR managed-case orchestration: what happens to each NEW alert of an organization without a person.

Called by the jobs worker inside the organization's own transaction (RLS applies), holding the organization's policy
row lock (FOR UPDATE), so two workers never decide the same alert twice. Per cycle it reads the alerts received after
the organization's cursor (never before automation_since), at most `limit`, and:

  0. Threat Insights: every new alert is matched against the organization's indicators, case or not.
  1. Computes the deterministic detection confidence (rule level, Threat Insights match, repetition), with factors.
  2. Looks the alert's rule up in the VERIFIED NovrSOC rule catalogue (alert_rule_policies: verified AND enabled).
     A rule that is not in it, or of class C, leaves the alert an observation: stored, searchable, matched, nothing else.
  3. Suppression: an active suppression of the organization (rule / agent / source network / account) records the alert
     as suppressed (alerts.suppression_id); it opens no case.
  4. Class B: only when the rule's threshold (N alerts of the same incident group and entity within T) is met.
  5. Correlation key = incident group + entity (endpoint, endpoint+source, endpoint+account, source, account). For a
     Wazuh-manager event (agent 000: syslog / agentless) the endpoint is the REGISTERED LOG SOURCE, never agent 000, so
     two firewalls never share a case. The same endpoint in two incident groups gives two cases.
       * an open case with the key whose last alert is within the correlation window -> joins it (a higher severity
         escalates it);
       * else the newest case with the key, if resolved within the reopen window -> reopens it;
       * else a new case (related_case_id = the previous case with the key, if any).
  6. On case created / reopened / escalated (never on a plain join): starts the built-in standard playbook ONCE for
     that lifecycle event (idempotency key per case, lifecycle and severity), and any approved custom playbook marked
     automatic whose triggers match the case's alerts, under the same run gate as a person.
  Email Security: an alert promoted from a qualifying email event (app.protection.email_cases) uses the built-in email
     policy (class A, incident group email-threat, entity = recipient mailbox) through steps 3-6 above; the case is
     written back to the email event.
  7. Records each decision in soar_automation_events (UNIQUE per alert and playbook) and advances the cursor.
Each alert runs in a SAVEPOINT: a failure is recorded as `failed` for that alert and never blocks the next one.
Runs are dry run unless both the playbook and the organization's policy allow live mode; the standard playbook is dry
run only and never pre-authorizes a consequential step. Execution stays with the bridge (allow_live=false).
"""
from __future__ import annotations

import ipaddress
import logging
import uuid
from datetime import timedelta

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.core.config import Settings
from app.secops import sla

log = logging.getLogger("novrsoc.soar.automation")

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ZERO = uuid.UUID(int=0)
MANAGER_AGENTS = {"000", ""}


def confidence(conn: Connection, a) -> tuple[int, list[str]]:
    """Deterministic detection confidence 0..100 and its factors. No model is involved."""
    lvl = a.rule_level or 0
    base = 75 if lvl >= 13 else 70 if lvl >= 12 else 60 if lvl >= 10 else 45 if lvl >= 7 else 30
    factors = [f"rule level {lvl}: base {base}"]
    score = base
    ti = conn.execute(text("""SELECT max(confidence) FROM novrsoc.ti_matches WHERE alert_id = :a AND verdict <> 'false_positive'"""),
                      {"a": a.id}).scalar()
    if ti:
        add = round(int(ti) * 0.25)
        score += add
        factors.append(f"Threat Insights match confidence {ti}: +{add}")
    rep = conn.execute(text("""SELECT count(*) FROM novrsoc.alerts WHERE rule_id = :r AND agent_id IS NOT DISTINCT FROM :g
                               AND id <> :a AND observed_at BETWEEN :t - interval '1 hour' AND :t"""),
                       {"r": a.rule_id, "g": a.agent_id, "a": a.id, "t": a.observed_at}).scalar()
    if rep >= 2:
        score += 10
        factors.append(f"same rule on the same agent {rep} more time(s) in the hour before: +10")
    return min(100, score), factors


# ---------------------------------------------------------------- correlation identity
def endpoint_of(a) -> str:
    """The endpoint identity. Agent 000 is the Wazuh manager itself: its events belong to the registered log source
    (syslog / agentless sender), never to 'agent 000', so unrelated devices never share an incident."""
    if (a.agent_id or "") in MANAGER_AGENTS:
        return f"source:{a.log_source_id}" if getattr(a, "log_source_id", None) else "manager"
    return f"agent:{a.agent_id}"


def entity_of(entity: str, a) -> str:
    ep = endpoint_of(a)
    ip = a.src_ip or ""
    user = (getattr(a, "user_name", "") or "").lower()
    if entity == "endpoint_source_ip":
        return f"{ep}|ip:{ip or '-'}"
    if entity == "endpoint_user":
        return f"{ep}|user:{user or '-'}"
    if entity == "source_ip":
        return f"ip:{ip}" if ip else ep
    if entity == "user":
        return f"user:{user}" if user else ep
    return ep


def correlation_key(pol, a) -> str:
    return f"{pol.incident_group}|{entity_of(pol.entity, a)}"[:300]


# ---------------------------------------------------------------- suppression and thresholds
def _suppression(conn: Connection, a):
    rows = conn.execute(text("""SELECT id, rule_id, agent_id, src_cidr, user_name FROM novrsoc.alert_suppressions
                                WHERE revoked_at IS NULL AND expires_at > now()""")).all()
    ip = None
    try:
        ip = ipaddress.ip_address(a.src_ip) if a.src_ip else None
    except ValueError:
        ip = None
    for s in rows:
        if s.rule_id and s.rule_id != a.rule_id:
            continue
        if s.agent_id and s.agent_id != (a.agent_id or ""):
            continue
        if s.src_cidr is not None and (ip is None or ip not in ipaddress.ip_network(str(s.src_cidr), strict=False)):
            continue
        if s.user_name and s.user_name.lower() != (a.user_name or "").lower():
            continue
        return s
    return None


def _threshold_alerts(conn: Connection, pol, group_rules: list[str], a, key: str) -> list:
    """The alerts of the same incident group and entity within the threshold window ending at this alert."""
    rows = conn.execute(text("""
        SELECT id, rule_id, agent_id, log_source_id, host(src_ip) AS src_ip, user_name, observed_at FROM novrsoc.alerts
        WHERE rule_id = ANY(:rules) AND observed_at BETWEEN :t - make_interval(mins => :w) AND :t AND suppression_id IS NULL
          AND (agent_id = :ag OR src_ip IS NOT DISTINCT FROM CAST(:ip AS inet) OR (user_name <> '' AND user_name = :u))
        ORDER BY observed_at LIMIT 10000"""),
        {"rules": group_rules, "t": a.observed_at, "w": pol.threshold_window_minutes, "ag": a.agent_id or "", "ip": a.src_ip,
         "u": a.user_name or ""}).all()
    return [r for r in rows if correlation_key(pol, r) == key]


# ---------------------------------------------------------------- cases
def _link(conn: Connection, org_id, case_id, alert_id, label: str) -> None:
    from app.modules.soar import AUTOMATION_LABEL
    ins = conn.execute(text("""INSERT INTO novrsoc.case_alerts (case_id, alert_id, org_id) VALUES (:c, :a, :o)
                               ON CONFLICT DO NOTHING RETURNING alert_id"""), {"c": case_id, "a": alert_id, "o": org_id}).first()
    if ins is None:
        return
    conn.execute(text("""INSERT INTO novrsoc.case_events (case_id, org_id, actor_label, kind, body)
                         VALUES (:c, :o, :l, 'alert_linked', :b)"""),
                 {"c": case_id, "o": org_id, "l": AUTOMATION_LABEL, "b": f"Alert {alert_id} linked automatically ({label})."})
    conn.execute(text("UPDATE novrsoc.alerts SET status = 'in_progress', updated_at = now() WHERE id = :a AND status IN ('new', 'acknowledged')"),
                 {"a": alert_id})


def _link_many(conn, org_id, case_id, alert_ids, label: str) -> int:
    """Link many alerts to one case in a fixed number of statements; returns how many were NEWLY linked.

    Same effect as calling _link for each alert (only alerts that were not yet linked get the link, ONE 'alert_linked'
    case event and the in-progress status), but without one round trip per alert. A class B threshold set holds up to
    10,000 alerts and is recomputed for every alert of a burst, almost all of them already linked: the per-alert loop
    cost an INSERT each time (hours per 200-alert batch), this costs three statements."""
    from app.modules.soar import AUTOMATION_LABEL
    ids = [str(i) for i in dict.fromkeys(alert_ids)]
    if not ids:
        return 0
    new = [str(r[0]) for r in conn.execute(text("""
        INSERT INTO novrsoc.case_alerts (case_id, alert_id, org_id)
        SELECT :c, x, :o FROM unnest(CAST(:ids AS uuid[])) AS x ON CONFLICT DO NOTHING RETURNING alert_id"""),
        {"c": case_id, "o": org_id, "ids": ids}).all()]
    if not new:
        return 0
    conn.execute(text("""INSERT INTO novrsoc.case_events (case_id, org_id, actor_label, kind, body)
                         SELECT :c, :o, :l, 'alert_linked', 'Alert ' || x || ' linked automatically (' || :lab || ').'
                         FROM unnest(CAST(:new AS text[])) AS x"""),
                 {"c": case_id, "o": org_id, "l": AUTOMATION_LABEL, "lab": label, "new": new})
    conn.execute(text("""UPDATE novrsoc.alerts SET status = 'in_progress', updated_at = now()
                         WHERE id = ANY(CAST(:new AS uuid[])) AND status IN ('new', 'acknowledged')"""), {"new": new})
    return len(new)


def _title(pol, a) -> str:
    if getattr(pol, "email", False):
        return f"{pol.title} to {a.user_name or 'a mailbox'}"[:200]
    where = (a.agent_name or a.agent_id) if (a.agent_id or "") not in MANAGER_AGENTS else (a.src_ip or "a registered log source")
    t = f"{pol.title} ({where})" if where else pol.title
    return t[:200] if len(t) >= 3 else f"Rule {a.rule_id}"


def correlate(conn: Connection, org_id: uuid.UUID, a, pol, key: str, extra_alerts: list) -> tuple[uuid.UUID, str]:
    """Join, escalate, reopen or open the case of this incident. Returns (case id, decision)."""
    from app.modules.soar import AUTOMATION_LABEL
    sev = pol.case_severity or (a.severity if a.severity in ("low", "medium", "high", "critical") else "low")
    label = f"rule {a.rule_id}, incident group {pol.incident_group}"
    window = timedelta(minutes=pol.correlation_window_minutes)
    current = conn.execute(text("""SELECT * FROM novrsoc.cases WHERE correlation_key = :k ORDER BY created_at DESC LIMIT 1"""),
                           {"k": key}).first()
    decision = None
    case_id = None
    if current is not None and current.status in ("open", "in_progress") \
            and (current.last_alert_at or current.created_at) >= a.observed_at - window:
        case_id = current.id
        decision = "case_joined"
        if SEV[sev] > SEV.get(current.severity, 0):
            conn.execute(text("UPDATE novrsoc.cases SET severity = :s, updated_at = now() WHERE id = :c"), {"s": sev, "c": case_id})
            conn.execute(text("""INSERT INTO novrsoc.case_events (case_id, org_id, actor_label, kind, body)
                                 VALUES (:c, :o, :l, 'severity_changed', :b)"""),
                         {"c": case_id, "o": org_id, "l": AUTOMATION_LABEL,
                          "b": f"Severity raised from {current.severity} to {sev} by a correlated alert ({label})."})
            decision = "case_escalated"
    elif current is not None and current.status == "resolved" and pol.reopen_window_minutes > 0 \
            and current.resolved_at is not None and current.resolved_at >= a.observed_at - timedelta(minutes=pol.reopen_window_minutes):
        case_id = current.id
        conn.execute(text("""UPDATE novrsoc.cases SET status = 'in_progress', resolved_at = NULL, closed_at = NULL, updated_at = now(),
                             reopened_count = reopened_count + 1,
                             severity = CASE WHEN :rank > (CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                                                                         ELSE 1 END) THEN :s ELSE severity END
                             WHERE id = :c"""), {"c": case_id, "s": sev, "rank": SEV[sev]})
        conn.execute(text("""INSERT INTO novrsoc.case_events (case_id, org_id, actor_label, kind, body)
                             VALUES (:c, :o, :l, 'reopened', :b)"""),
                     {"c": case_id, "o": org_id, "l": AUTOMATION_LABEL,
                      "b": f"Reopened: the incident recurred within {pol.reopen_window_minutes} minutes of resolution ({label})."})
        audit.record("CASE_REOPENED", "success", org_id=org_id, actor_type="system", actor_label=AUTOMATION_LABEL,
                     resource_type="case", resource_id=str(case_id), details={"alert_id": str(a.id), "correlation_key": key})
        decision = "case_reopened"
    else:
        row = conn.execute(text("""INSERT INTO novrsoc.cases (org_id, title, severity, source, source_id, correlation_key, incident_group,
                                                              rule_id, last_alert_at, related_case_id)
                                   VALUES (:o, :t, :s, 'automation', :sid, :k, :g, :r, :at, :rel) RETURNING id, created_at"""),
                           {"o": org_id, "t": _title(pol, a), "s": sev, "sid": str(a.id), "k": key, "g": pol.incident_group,
                            "r": a.rule_id, "at": a.observed_at, "rel": current.id if current is not None else None}).one()
        case_id = row.id
        sla.apply_policy(conn, case_id, sev, row.created_at)
        body = f"Case opened automatically ({label}; correlation {key})."
        if current is not None:
            body += f" Related to the earlier case #{current.number} of the same incident."
        conn.execute(text("""INSERT INTO novrsoc.case_events (case_id, org_id, actor_label, kind, body)
                             VALUES (:c, :o, :l, 'created', :b)"""), {"c": case_id, "o": org_id, "l": AUTOMATION_LABEL, "b": body})
        audit.record("SOAR_AUTOMATIC_CASE", "success", org_id=org_id, actor_type="system", actor_label=AUTOMATION_LABEL,
                     resource_type="case", resource_id=str(case_id), details={"alert_id": str(a.id), "reason": label, "correlation_key": key})
        decision = "case_created"
    _link_many(conn, org_id, case_id, [x.id for x in extra_alerts if x.id != a.id], f"{label}, threshold")
    _link(conn, org_id, case_id, a.id, label)
    conn.execute(text("UPDATE novrsoc.cases SET last_alert_at = GREATEST(coalesce(last_alert_at, :t), :t) WHERE id = :c"),
                 {"c": case_id, "t": a.observed_at})
    return case_id, decision


# ---------------------------------------------------------------- runs (once per case lifecycle event)
def _event(conn, org_id, alert_id, playbook, decision, conf, factors, *, case_id=None, run_id=None, detail="") -> bool:
    r = conn.execute(text("""INSERT INTO novrsoc.soar_automation_events (org_id, alert_id, playbook_name, decision, confidence, factors,
                                                                       case_id, run_id, detail)
                             VALUES (:o, :a, :p, :d, :c, :f, :case, :run, :detail) ON CONFLICT DO NOTHING RETURNING id"""),
                     {"o": org_id, "a": alert_id, "p": playbook, "d": decision, "c": conf, "f": factors, "case": case_id, "run": run_id,
                      "detail": detail[:500]}).first()
    return r is not None


def lifecycle_key(case, decision: str) -> str:
    if decision == "case_reopened":
        return f"r{case.reopened_count}"
    if decision == "case_escalated":
        return f"e-{case.severity}"
    return "c0"


def start_case_runs(conn: Connection, settings: Settings, org_id: uuid.UUID, case_id: uuid.UUID, a, conf: int, factors: list[str],
                    decision: str, playbooks: list, out: dict) -> None:
    from app.modules.soar import (automation_actor, _policy, ensure_standard_playbook, run_gate, start_run, trigger_match,
                                  _case_alerts)
    from novrsoc_contracts.v1.soar import PlaybookExecutionPolicy
    case = conn.execute(text("SELECT * FROM novrsoc.cases WHERE id = :c"), {"c": case_id}).one()
    policy = _policy(conn)
    life = lifecycle_key(case, decision)
    candidates = [(ensure_standard_playbook(conn, org_id), "standard workflow")]
    alerts = _case_alerts(conn, case_id, a.id)
    for pb in playbooks:
        why = trigger_match(pb.triggers, alerts)
        if why is not None:
            raw_pb = conn.execute(text("SELECT * FROM novrsoc.soar_playbooks WHERE id = :i"), {"i": pb.id}).one()
            candidates.append((raw_pb, "; ".join(why)))
    for raw_pb, why in candidates:
        key = f"case-{case_id}-{life}-{raw_pb.name}"[:128]
        if conn.execute(text("SELECT 1 FROM novrsoc.soar_runs WHERE idempotency_key = :k"), {"k": key}).first():
            _event(conn, org_id, a.id, raw_pb.name, "run_duplicate", conf, factors, case_id=case_id,
                   detail=f"already started for this case ({life})")
            continue
        ep = PlaybookExecutionPolicy(**(raw_pb.execution_policy or {}))
        modes = [m.value for m in ep.modes]
        mode = "live" if policy.live_enabled and "live" in modes and not raw_pb.builtin else "dry_run" if "dry_run" in modes else None
        refusal = (409, "mode_not_allowed", "the playbook allows only live mode and live mode is not enabled") \
            if mode is None else run_gate(conn, raw_pb, case.severity, mode, policy)
        if refusal is not None:
            _, code, message = refusal
            d = {"emergency_stop": "skipped_emergency_stop", "severity_below_policy": "skipped_severity"}.get(code, "skipped_limit")
            _event(conn, org_id, a.id, raw_pb.name, d, conf, factors, case_id=case_id, detail=message)
            out["skipped"] += 1
            continue
        if not _event(conn, org_id, a.id, raw_pb.name, "run_started", conf, factors, case_id=case_id,
                      detail=f"{decision.replace('case_', 'case ')}: {why}; mode {mode}"):
            continue
        just = (f"Automatic run: {raw_pb.name} on case #{case.number} ({decision.replace('case_', '')}; alert rule {a.rule_id}); "
                f"detection confidence {conf}")
        run_id = start_run(conn, settings, automation_actor(org_id), raw_pb, case_id, mode, just, key, policy=policy,
                           origin="automatic", confidence=conf, trigger_alert_id=a.id)
        conn.execute(text("""UPDATE novrsoc.soar_automation_events SET run_id = :r WHERE alert_id = :a AND playbook_name = :p"""),
                     {"r": run_id, "a": a.id, "p": raw_pb.name})
        out["runs"] += 1


# ---------------------------------------------------------------- the cycle
def _verified_rules(conn: Connection) -> dict:
    rows = conn.execute(text("SELECT * FROM novrsoc.alert_rule_policies WHERE verified AND enabled")).all()
    return {r.rule_id: r for r in rows}


def process(conn: Connection, settings: Settings, org_id: uuid.UUID, *, limit: int = 200) -> dict:
    from app.insights.engine import match_alerts
    from app.modules.soar import approved_playbooks
    from app.protection import email_cases
    out = {"alerts": 0, "cases": 0, "runs": 0, "skipped": 0, "failed": 0, "suppressed": 0, "matched": 0}
    row = conn.execute(text("""SELECT automation_enabled, managed_cases, automation_since, automation_cursor_at, automation_cursor_id
                               FROM novrsoc.soar_policies FOR UPDATE""")).first()
    if row is None:
        # First cycle of an organization: managed cases start NOW (history is never acted on).
        conn.execute(text("""INSERT INTO novrsoc.soar_policies (org_id, automation_since, automation_cursor_at, automation_cursor_id)
                             VALUES (:o, now(), now(), :z) ON CONFLICT (org_id) DO NOTHING"""), {"o": org_id, "z": ZERO})
        return out
    if row.automation_since is None:
        conn.execute(text("""UPDATE novrsoc.soar_policies SET automation_since = now(), automation_cursor_at = now(),
                             automation_cursor_id = :z"""), {"z": ZERO})
        return out
    if not (row.managed_cases or row.automation_enabled):
        return out
    alerts = conn.execute(text("""
        SELECT id, source, rule_id, rule_level, rule_description, severity, agent_id, agent_name, agent_groups, mitre_techniques, observed_at,
               received_at, host(src_ip) AS src_ip, user_name, log_source_id, raw
        FROM novrsoc.alerts
        WHERE received_at >= :since AND (received_at, id) > (:cat, :cid)
        ORDER BY received_at, id LIMIT :n"""),
        {"since": row.automation_since, "cat": row.automation_cursor_at or row.automation_since, "cid": row.automation_cursor_id or ZERO,
         "n": limit}).all()
    if not alerts:
        return out
    # 0. Threat Insights: every alert contributes, whether or not it opens a case.
    try:
        with conn.begin_nested():
            out["matched"] = match_alerts(conn, since=min(a.observed_at for a in alerts), limit=max(limit, 500))[2]
    except Exception:
        log.exception("Threat Insights matching failed for an organization's new alerts")
    rules = _verified_rules(conn) if row.managed_cases else {}
    groups: dict[str, list[str]] = {}
    for r in rules.values():
        groups.setdefault(r.incident_group, []).append(r.rule_id)
    playbooks = [pb for pb in approved_playbooks(conn) if pb.execution_policy.automatic] if row.automation_enabled else []
    for a in alerts:
        out["alerts"] += 1
        pol = rules.get(a.rule_id)
        if pol is None and row.managed_cases:
            pol = email_cases.policy_for(a)
        if pol is not None and pol.classification in ("A", "B"):
            conf, factors = confidence(conn, a)
            try:
                with conn.begin_nested():
                    _decide(conn, settings, org_id, a, pol, groups, conf, factors, playbooks, out)
            except Exception as e:   # one alert's failure never blocks the others; it is recorded and visible
                log.exception("automation failed for an alert")
                _event(conn, org_id, a.id, "", "failed", conf, factors, detail=f"{type(e).__name__}: {str(e)[:300]}")
                out["failed"] += 1
        conn.execute(text("UPDATE novrsoc.soar_policies SET automation_cursor_at = :t, automation_cursor_id = :i"),
                     {"t": a.received_at, "i": a.id})
    return out


def _decide(conn: Connection, settings: Settings, org_id, a, pol, groups, conf, factors, playbooks, out) -> None:
    sup = _suppression(conn, a)
    if sup is not None:
        conn.execute(text("UPDATE novrsoc.alerts SET suppression_id = :s WHERE id = :a"), {"s": sup.id, "a": a.id})
        conn.execute(text("UPDATE novrsoc.alert_suppressions SET hits = hits + 1 WHERE id = :s"), {"s": sup.id})
        _event(conn, org_id, a.id, "", "suppressed", conf, factors, detail=f"suppression {sup.id}")
        out["suppressed"] += 1
        return
    key = correlation_key(pol, a)
    extra: list = []
    if pol.classification == "B":
        extra = _threshold_alerts(conn, pol, groups.get(pol.incident_group, [pol.rule_id]), a, key)
        if len(extra) < pol.threshold_count:
            # an open case of the same incident still takes the alert (the incident already qualified)
            open_case = conn.execute(text("""SELECT id, last_alert_at, created_at FROM novrsoc.cases WHERE correlation_key = :k
                                             AND status IN ('open', 'in_progress') ORDER BY created_at DESC LIMIT 1"""), {"k": key}).first()
            if open_case is None or (open_case.last_alert_at or open_case.created_at) < \
                    a.observed_at - timedelta(minutes=pol.correlation_window_minutes):
                _event(conn, org_id, a.id, "", "threshold_pending", conf, factors,
                       detail=f"{len(extra)} of {pol.threshold_count} within {pol.threshold_window_minutes} min ({key})")
                return
            extra = []
    case_id, decision = correlate(conn, org_id, a, pol, key, extra)
    if getattr(pol, "email", False):
        from app.protection import email_cases
        email_cases.link_case(conn, a.id, case_id)
    _event(conn, org_id, a.id, "", decision, conf, factors, case_id=case_id, detail=f"rule {a.rule_id} ({pol.classification}); {key}")
    out["cases"] += int(decision == "case_created")
    if decision in ("case_created", "case_reopened", "case_escalated"):
        start_case_runs(conn, settings, org_id, case_id, a, conf, factors, decision, playbooks, out)
