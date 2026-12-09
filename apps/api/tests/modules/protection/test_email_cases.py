"""Email Security event -> canonical alert -> case (migration 0029), through the real jobs-worker path
(app.jobs.orchestrate: email_cases.promote, then app.soar.automation.process). Synthetic metadata only; no provider call.

Proves: high and critical new events are promoted and open (or join) a case at the event's severity through the SOAR
engine, with the standard playbook as a DRY RUN; medium, low and already-processed events are not promoted; a duplicate
connector delivery stores one event and one alert; re-running a cycle creates nothing twice; the case is written back to
the event; another organization's events and cases are never touched or visible; a failure is recorded and retried."""
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app import jobs
from app.protection import email_cases, ops
from tests.modules.soar.test_soar_automation import _policy, _runs, auto_off  # noqa: F401  (fixture)


def _cycle(app_engine, settings, org) -> dict:
    totals = {"soar_alerts": 0, "soar_cases": 0, "soar_runs": 0, "soar_errors": 0}
    jobs.orchestrate(app_engine, settings, org, totals)
    return totals


def _event(owner, org, *, risk="high", status="new", recipient=None, provider="microsoft_graph", pid=None, case_id=None):
    with owner.begin() as c:
        return c.execute(text("""INSERT INTO novrsoc.email_events (org_id, provider, provider_event_id, sender, sender_domain, recipient,
                                   subject, received_at, source_ip, categories, action, risk, risk_signals, status, case_id)
                                 VALUES (:o, :p, :pid, 'billing@lookalike.example', 'lookalike.example', :r, 'Invoice overdue', now(),
                                         '192.0.2.10', ARRAY['phish'], 'allow', :risk,
                                         '[{"id": "provider_detection", "label": "Detected as phish", "points": 30}]'::jsonb, :s, :case)
                                 RETURNING id"""),
                         {"o": org, "p": provider, "pid": pid or uuid.uuid4().hex, "r": recipient or f"user-{uuid.uuid4().hex[:6]}@alpha.example",
                          "risk": risk, "s": status, "case": case_id}).scalar()


def _state(owner, event_id):
    with owner.connect() as c:
        return c.execute(text("SELECT alert_id, case_id, status, promotion_attempts, promotion_error FROM novrsoc.email_events WHERE id = :i"),
                         {"i": event_id}).one()


def _counts(owner, org, event_id):
    with owner.connect() as c:
        alerts = c.execute(text("SELECT count(*) FROM novrsoc.alerts WHERE org_id = :o AND external_id = :x"),
                           {"o": org, "x": f"email-event:{event_id}"}).scalar()
        cases = c.execute(text("""SELECT count(DISTINCT ca.case_id) FROM novrsoc.case_alerts ca JOIN novrsoc.alerts a ON a.id = ca.alert_id
                                  WHERE a.external_id = :x"""), {"x": f"email-event:{event_id}"}).scalar()
    return alerts, cases


@pytest.fixture()
def managed(as_user, world, app_engine, fixture_settings, auto_off):
    _policy(as_user("manager"), world, enabled=False, pre=())          # managed cases on, no automatic custom playbook
    _cycle(app_engine, fixture_settings, world.alpha)                    # automation start time is set before the events
    yield


@pytest.mark.parametrize("risk", ["high", "critical"])
def test_high_and_critical_events_become_one_alert_and_one_case_through_the_engine(risk, managed, owner, app_engine, fixture_settings, world):
    ev = _event(owner, world.alpha, risk=risk)
    _cycle(app_engine, fixture_settings, world.alpha)
    st = _state(owner, ev)
    assert st.alert_id is not None and st.case_id is not None and st.status == "investigating"
    with owner.connect() as c:
        alert = c.execute(text("SELECT source, rule_id, severity, user_name, raw FROM novrsoc.alerts WHERE id = :a"), {"a": st.alert_id}).one()
        case = c.execute(text("SELECT severity, source, incident_group, correlation_key, title FROM novrsoc.cases WHERE id = :c"),
                         {"c": st.case_id}).one()
        decision = c.execute(text("SELECT decision FROM novrsoc.soar_automation_events WHERE alert_id = :a AND playbook_name = ''"),
                             {"a": st.alert_id}).scalar()
    assert (alert.source, alert.rule_id, alert.severity) == ("microsoft_graph", f"email-{risk}", risk)
    assert alert.raw["email_event_id"] == str(ev) and "body" not in alert.raw                       # metadata only
    assert (case.severity, case.source, case.incident_group) == (risk, "automation", "email-threat")
    assert case.correlation_key == f"email-threat|user:{alert.user_name}" and alert.user_name in case.title
    assert decision == "case_created"
    assert [r.mode for r in _runs(owner, st.case_id)] == ["dry_run"]                               # the standard playbook, never live


@pytest.mark.parametrize("risk", ["medium", "low", "informational"])
def test_lower_risk_events_are_kept_but_never_promoted(risk, managed, owner, app_engine, fixture_settings, world):
    ev = _event(owner, world.alpha, risk=risk)
    _cycle(app_engine, fixture_settings, world.alpha)
    st = _state(owner, ev)
    assert (st.alert_id, st.case_id, st.status) == (None, None, "new")
    assert _counts(owner, world.alpha, ev) == (0, 0)


def test_processed_events_are_never_promoted_again(managed, owner, app_engine, fixture_settings, world, as_user):
    triaged = _event(owner, world.alpha, status="dismissed")
    manual = as_user("manager").post(f"/api/v1/protection/email/events/{_event(owner, world.alpha)}/case", org=world.alpha)
    assert manual.status_code == 201                                       # an analyst opened a case by hand before the cycle
    manual_event = _event(owner, world.alpha)                              # a fresh event for the idempotency check
    _cycle(app_engine, fixture_settings, world.alpha)
    first = _state(owner, manual_event)
    for _ in range(2):                                                     # re-running the worker creates nothing twice
        _cycle(app_engine, fixture_settings, world.alpha)
    assert _counts(owner, world.alpha, manual_event) == (1, 1) and _state(owner, manual_event).case_id == first.case_id
    assert _counts(owner, world.alpha, triaged) == (0, 0)
    with owner.connect() as c:
        hand = c.execute(text("SELECT id, alert_id FROM novrsoc.email_events WHERE case_id = :c"), {"c": manual.json()["case_id"]}).one()
    assert hand.alert_id is None                                           # the manual case stays the only case of that event


def test_duplicate_connector_delivery_stores_one_event_and_one_alert(managed, owner, app_engine, fixture_settings, world):
    connector = SimpleNamespace(id=None, provider="google_workspace")
    pid = f"gws-{uuid.uuid4().hex}"
    e = {"provider_event_id": pid, "message_id": "<m@example>", "sender": "x@lookalike.example", "sender_domain": "lookalike.example",
         "recipient": f"dup-{uuid.uuid4().hex[:6]}@alpha.example", "subject": "Reset", "received_at": datetime.now(timezone.utc),
         "source_ip": "192.0.2.11", "spf": "fail", "dkim": "none", "dmarc": "fail", "urls": [], "categories": ["phish"],
         "action": "allow", "action_by": "provider"}
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
        assert ops.store_email_events(c, world.alpha, connector, [e]) == 1
        assert ops.store_email_events(c, world.alpha, connector, [e]) == 0        # the same delivery again
    with owner.begin() as c:                                                      # the provider's verdict escalates it
        ev = c.execute(text("UPDATE novrsoc.email_events SET risk = 'high' WHERE provider_event_id = :p RETURNING id"), {"p": pid}).scalar()
    _cycle(app_engine, fixture_settings, world.alpha)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _counts(owner, world.alpha, ev) == (1, 1)
    with owner.connect() as c:
        assert c.execute(text("SELECT source FROM novrsoc.alerts WHERE external_id = :x"), {"x": f"email-event:{ev}"}).scalar() == "google_workspace"


def test_a_second_threat_to_the_same_mailbox_joins_the_open_case(managed, owner, app_engine, fixture_settings, world):
    who = f"joined-{uuid.uuid4().hex[:6]}@alpha.example"
    first = _event(owner, world.alpha, recipient=who)
    _cycle(app_engine, fixture_settings, world.alpha)
    second = _event(owner, world.alpha, recipient=who, risk="critical")
    _cycle(app_engine, fixture_settings, world.alpha)
    a, b = _state(owner, first), _state(owner, second)
    assert a.case_id == b.case_id
    with owner.connect() as c:
        sev = c.execute(text("SELECT severity FROM novrsoc.cases WHERE id = :c"), {"c": a.case_id}).scalar()
        decision = c.execute(text("SELECT decision FROM novrsoc.soar_automation_events WHERE alert_id = :a AND playbook_name = ''"),
                             {"a": b.alert_id}).scalar()
    assert sev == "critical" and decision == "case_escalated"                     # grouped, and the higher risk escalates


def test_another_organizations_events_are_never_touched_or_visible(managed, owner, app_engine, fixture_settings, world, as_user):
    beta_event = _event(owner, world.beta)
    alpha_event = _event(owner, world.alpha)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _state(owner, beta_event).alert_id is None                            # alpha's cycle never sees beta's rows
    assert _state(owner, alpha_event).case_id is not None
    beta_view = as_user("analyst_b").get("/api/v1/protection/email/events").json()["items"]
    assert all(x["id"] != str(alpha_event) for x in beta_view)
    alpha_view = as_user("analyst_a").get("/api/v1/protection/email/events").json()["items"]
    got = next(x for x in alpha_view if x["id"] == str(alpha_event))
    assert got["alert_id"] == str(_state(owner, alpha_event).alert_id) and got["case_id"] == str(_state(owner, alpha_event).case_id)
    with app_engine.begin() as c:                                                 # beta's own cycle promotes only beta's
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.beta)})
        email_cases.promote(c, world.beta)
    with owner.connect() as c:
        org = c.execute(text("SELECT a.org_id FROM novrsoc.alerts a JOIN novrsoc.email_events e ON e.alert_id = a.id WHERE e.id = :i"),
                        {"i": beta_event}).scalar()
    assert org == world.beta


def test_a_failed_promotion_is_recorded_retried_and_bounded(managed, owner, app_engine, fixture_settings, world, monkeypatch):
    ev = _event(owner, world.alpha)
    real = email_cases._promote_one
    calls = {"n": 0}

    def flaky(conn, org_id, e):
        if e.id == ev and calls["n"] == 0:
            calls["n"] += 1
            raise RuntimeError("synthetic failure")
        return real(conn, org_id, e)
    monkeypatch.setattr(email_cases, "_promote_one", flaky)
    _cycle(app_engine, fixture_settings, world.alpha)
    st = _state(owner, ev)
    assert (st.alert_id, st.promotion_attempts, st.promotion_error) == (None, 1, "RuntimeError")
    _cycle(app_engine, fixture_settings, world.alpha)                             # retried on the next cycle
    st = _state(owner, ev)
    assert st.alert_id is not None and st.case_id is not None and st.promotion_error == ""

    stuck = _event(owner, world.alpha)
    monkeypatch.setattr(email_cases, "_promote_one", lambda conn, org_id, e: (_ for _ in ()).throw(RuntimeError("down")))
    for _ in range(email_cases.MAX_ATTEMPTS + 2):
        _cycle(app_engine, fixture_settings, world.alpha)
    assert _state(owner, stuck).promotion_attempts == email_cases.MAX_ATTEMPTS     # bounded: it stops retrying
