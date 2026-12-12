"""NovrSOAR managed cases with the real bridge code in-process (simulated adapter: nothing is executed).

Covers: only VERIFIED catalogue rules open cases (unlisted and class C stay alerts); correlation by incident group and
endpoint (the same endpoint in two incident groups -> two cases; two syslog senders -> two cases); class B thresholds;
reopen within the window and a related new case after closure; suppression; the standard playbook started ONCE per
case lifecycle, pausing at a consequential step and resuming in order after an independent approval, then verifying
and reporting; custom automatic playbooks (pre-authorized block_ip with the exact signed payload, live on the
simulated adapter, confidence threshold, protected targets, emergency stop); policy validation; tenant isolation."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.soar import automation
from tests.conftest import audit_actions
from tests.modules.soar.test_soar_engine import approve_playbook, bridge  # noqa: F401  (fixture)

AUTO_PLAYBOOK = {"title": "Block brute-force source automatically", "triggers": {"rule_ids": ["5763"], "min_level": 7},
                 "steps": [{"step_key": "enrich", "action": "enrich_iocs"}, {"step_key": "block", "action": "block_ip"}],
                 "execution_policy": {"modes": ["dry_run", "live"], "automatic": True}}


def _policy(m, world, *, enabled=True, managed=True, pre=("block_ip",), conf=60, protected=(), live=False, status=200,
            actions=("block_ip",)):
    r = m.c.put("/api/v1/soar/policy", json={
        "allowed_actions": list(actions), "allowed_agent_groups": ["nv-alpha-servers"], "live_enabled": live, "approval_ttl_minutes": 60,
        "max_runs_per_hour": 500,
        "automation": {"enabled": enabled, "managed_cases": managed, "pre_authorized_actions": list(pre),
                       "min_confidence": conf, "max_dispatches_per_hour": 50, "protected_targets": list(protected)}},
        headers={"X-CSRF-Token": m.csrf, "X-Org-Id": str(world.alpha)})
    assert r.status_code == status, r.text
    return r.json()


def _alert(owner, org, src_ip, *, rule="5763", level=10, severity="high", agent="001", source_id=None, user="", at=None):
    with owner.begin() as c:
        return c.execute(text("""INSERT INTO novrsoc.alerts (org_id, source, external_id, rule_id, rule_level, rule_description, severity,
                                   agent_id, agent_name, agent_groups, src_ip, observed_at, raw, log_source_id, user_name)
                                 VALUES (:o, 'wazuh', :x, :r, :lvl, 'sshd: brute force trying to get access to the system.', :sev,
                                         :a, 'alpha-web-01', ARRAY['nv-alpha-servers'], CAST(:ip AS inet), :t, '{}'::jsonb, :ls, :u)
                                 RETURNING id"""),
                         {"o": org, "x": f"auto-{uuid.uuid4().hex}", "r": rule, "lvl": level, "sev": severity, "a": agent, "ip": src_ip,
                          "t": at or datetime.now(timezone.utc), "ls": source_id, "u": user}).scalar()


def _cycle(app_engine, settings, org):
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        return automation.process(c, settings, org)


def _automatic_playbook(as_user, world, **ep):
    m = as_user("manager")
    body = {**AUTO_PLAYBOOK, "name": f"auto-{uuid.uuid4().hex[:6]}",
            "execution_policy": {**AUTO_PLAYBOOK["execution_policy"], **ep}}
    pb = m.post("/api/v1/soar/playbooks", body, org=world.alpha).json()
    assert any("Automatic" in w for w in pb["validation"]["warnings"]), pb["validation"]
    return approve_playbook(m, as_user("admin"), pb, org=world.alpha)


def _event(owner, alert_id, playbook=""):
    with owner.connect() as c:
        return c.execute(text("SELECT * FROM novrsoc.soar_automation_events WHERE alert_id = :a AND playbook_name = :p"),
                         {"a": alert_id, "p": playbook}).first()


def _rule(owner, rule_id, *, cls="A", group="ssh-brute-force", entity="endpoint", threshold=None, window=None, verified=True, reopen=4320):
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.alert_rule_policies (rule_id, title, classification, incident_group, entity, threshold_count,
                            threshold_window_minutes, enabled, verified, verification_reference, reopen_window_minutes)
                          VALUES (:r, :t, :c, :g, :e, :tc, :tw, true, :v, 'test: synthetic catalogue entry', :rw)
                          ON CONFLICT (rule_id) DO UPDATE SET classification = EXCLUDED.classification, incident_group = EXCLUDED.incident_group,
                            entity = EXCLUDED.entity, threshold_count = EXCLUDED.threshold_count,
                            threshold_window_minutes = EXCLUDED.threshold_window_minutes, verified = EXCLUDED.verified,
                            reopen_window_minutes = EXCLUDED.reopen_window_minutes"""),
                  {"r": rule_id, "t": f"Test rule {rule_id}", "c": cls, "g": group, "e": entity, "tc": threshold, "tw": window,
                   "v": verified, "rw": reopen})


def _rid() -> str:
    return f"9{uuid.uuid4().int % 1000000:06d}"


def _case_of(owner, alert_id):
    with owner.connect() as c:
        return c.execute(text("SELECT case_id FROM novrsoc.case_alerts WHERE alert_id = :a"), {"a": alert_id}).scalar()


def _runs(owner, case_id):
    with owner.connect() as c:
        return c.execute(text("""SELECT r.*, p.name FROM novrsoc.soar_runs r JOIN novrsoc.soar_playbooks p ON p.id = r.playbook_id
                                 WHERE r.case_id = :c ORDER BY r.created_at"""), {"c": case_id}).all()


@pytest.fixture
def auto_off(as_user, world, mapped, owner):
    """Every test starts without automatic playbooks or catalogue rules, and leaves alpha's automation as it found it."""
    def retire():
        with owner.begin() as c:
            c.execute(text("""UPDATE novrsoc.soar_playbooks SET status = 'retired', retired_at = now()
                              WHERE org_id = :o AND status = 'approved' AND (execution_policy->>'automatic')::boolean"""), {"o": world.alpha})
            c.execute(text("DELETE FROM novrsoc.alert_rule_policies WHERE verification_reference LIKE 'test:%'"))
    retire()
    yield
    _policy(as_user("manager"), world, enabled=False, pre=())
    retire()


def test_only_verified_catalogue_rules_open_cases_and_history_is_never_acted_on(as_user, world, owner, app_engine, fixture_settings,
                                                                                fixture_app, auto_off):
    m = as_user("manager")
    rule_a, rule_c, unverified = _rid(), _rid(), _rid()
    _rule(owner, rule_a)
    _rule(owner, rule_c, cls="C")
    _rule(owner, unverified, verified=False)
    _policy(m, world, enabled=False, managed=False, pre=())
    before = _alert(owner, world.alpha, "203.0.113.60", rule=rule_a)
    assert _cycle(app_engine, fixture_settings, world.alpha)["alerts"] == 0              # managed cases off: nothing considered
    _policy(m, world, enabled=False, pre=())                                            # on again: starts NOW
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.soar_policies SET automation_since = now(), automation_cursor_at = now() WHERE org_id = :o"),
                  {"o": world.alpha})
    unlisted = _alert(owner, world.alpha, "203.0.113.61", rule=_rid())
    c_alert = _alert(owner, world.alpha, "203.0.113.62", rule=rule_c)
    unv = _alert(owner, world.alpha, "203.0.113.63", rule=unverified)
    r = _cycle(app_engine, fixture_settings, world.alpha)
    assert r["alerts"] >= 3 and r["cases"] == 0, r
    for a in (before, unlisted, c_alert, unv):
        assert _case_of(owner, a) is None and _event(owner, a) is None                    # stored, searchable, no case
    cat = m.get("/api/v1/mssp/rules", org=world.alpha).json()
    assert cat["expected_count"] == 16 and cat["state"] in ("incomplete", "discrepancy")


def test_class_a_correlates_by_incident_and_endpoint_and_runs_the_standard_playbook_once(bridge, as_user, world, owner,  # noqa: F811
                                                                                       app_engine, fixture_settings, fixture_app,
                                                                                       auto_off):
    adapter, _ = bridge
    m = as_user("manager")
    _policy(m, world, enabled=False, pre=())
    ssh, web = _rid(), _rid()
    _rule(owner, ssh, group="ssh-brute-force")
    _rule(owner, web, group="web-attack")
    first = _alert(owner, world.alpha, "203.0.113.70", rule=ssh)
    second = _alert(owner, world.alpha, "203.0.113.71", rule=ssh)                       # same incident, same endpoint
    other_group = _alert(owner, world.alpha, "203.0.113.72", rule=web)                  # same endpoint, other incident
    other_host = _alert(owner, world.alpha, "203.0.113.73", rule=ssh, agent="002")      # same incident, other endpoint
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _event(owner, first).decision == "case_created" and _event(owner, second).decision == "case_joined"
    case = _case_of(owner, first)
    assert case == _case_of(owner, second)
    assert len({case, _case_of(owner, other_group), _case_of(owner, other_host)}) == 3   # never merged by endpoint alone
    runs = _runs(owner, case)
    assert [r.name for r in runs] == ["novrsoc-standard"] and runs[0].origin == "automatic" and runs[0].mode == "dry_run"
    run = m.get(f"/api/v1/soar/runs/{runs[0].id}", org=world.alpha).json()
    steps = {s["step_key"]: s for s in run["steps"]}
    assert steps["evidence"]["state"] == "succeeded" and "1 alert(s)" in steps["evidence"]["message"]   # evidence at case creation
    assert steps["enrich"]["state"] == "succeeded" and "not proof of safety" in steps["enrich"]["message"]
    assert steps["analysis"]["state"] in ("succeeded", "skipped_not_configured")
    assert steps["contain_source"]["state"] == "awaiting_approval" and "never pre-authorizes" in steps["contain_source"]["message"]
    assert steps["verify"]["state"] == "pending" and run["state"] == "awaiting_approval"   # later steps wait, in order
    # An independent person approves: the run resumes in order, verifies and records its report.
    done = m.post(f"/api/v1/soar/approvals/{steps['contain_source']['approval_id']}/decision",
                  {"decision": "approve", "reason": "Source confirmed hostile"}, org=world.alpha).json()
    steps = {s["step_key"]: s for s in done["steps"]}
    assert steps["contain_source"]["state"] == "dry_run" and steps["contain_source"]["receipt"]["adapter"] == "simulated"
    assert steps["disable_account"]["state"] == "skipped_not_applicable"
    assert steps["verify"]["state"] == "succeeded" and done["state"] == "succeeded"
    assert adapter.executed == []
    with owner.connect() as c:
        kinds = [r[0] for r in c.execute(text("SELECT kind FROM novrsoc.case_events WHERE case_id = :c"), {"c": case})]
    assert "evidence" in kinds and "soar_report" in kinds
    # More alerts of the same incident join the case and start NO second run.
    _alert(owner, world.alpha, "203.0.113.74", rule=ssh)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert len(_runs(owner, case)) == 1
    assert all(i["alert_id"] != str(first) for i in as_user("analyst_b").get("/api/v1/soar/automation/events").json()["items"])


def test_syslog_senders_never_share_a_case(as_user, world, owner, app_engine, fixture_settings, fixture_app, auto_off):
    _policy(as_user("manager"), world, enabled=False, pre=())
    rule = _rid()
    _rule(owner, rule, group="firewall-deny")
    with owner.begin() as c:
        ids = [c.execute(text("""INSERT INTO novrsoc.log_sources (org_id, name, kind, source_ip, match_value, device_type, protocol,
                                  authorization_reference) VALUES (:o, :n, 'syslog', CAST(:ip AS inet), :mv, 'firewall', 'udp', 'AUTH-TEST')
                                  RETURNING id"""), {"o": world.alpha, "n": f"fw-{i}-{uuid.uuid4().hex[:4]}", "ip": f"192.0.2.{10 + i}", "mv": f"192.0.2.{10 + i}"}).scalar()
               for i in range(2)]
    a1 = _alert(owner, world.alpha, None, rule=rule, agent="000", source_id=ids[0])
    a2 = _alert(owner, world.alpha, None, rule=rule, agent="000", source_id=ids[1])
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _case_of(owner, a1) and _case_of(owner, a2) and _case_of(owner, a1) != _case_of(owner, a2)


def test_class_b_threshold(as_user, world, owner, app_engine, fixture_settings, fixture_app, auto_off):
    _policy(as_user("manager"), world, enabled=False, pre=())
    rule = _rid()
    _rule(owner, rule, cls="B", group="auth-failures", threshold=3, window=10)
    a1 = _alert(owner, world.alpha, "203.0.113.80", rule=rule)
    a2 = _alert(owner, world.alpha, "203.0.113.80", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _event(owner, a1).decision == "threshold_pending" and _case_of(owner, a2) is None
    a3 = _alert(owner, world.alpha, "203.0.113.80", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _event(owner, a3).decision == "case_created"
    case = _case_of(owner, a3)
    assert _case_of(owner, a1) == case and _case_of(owner, a2) == case                   # the threshold's alerts are its evidence


def test_reopen_within_the_window_then_a_related_case_after_closure(as_user, world, owner, app_engine, fixture_settings, fixture_app,
                                                                    auto_off):
    _policy(as_user("manager"), world, enabled=False, pre=())
    rule = _rid()
    _rule(owner, rule, group="malware-drop")
    first = _alert(owner, world.alpha, "203.0.113.90", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    case = _case_of(owner, first)
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cases SET status = 'resolved', resolved_at = now() WHERE id = :c"), {"c": case})
    again = _alert(owner, world.alpha, "203.0.113.90", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _event(owner, again).decision == "case_reopened" and _case_of(owner, again) == case
    with owner.connect() as c:
        row = c.execute(text("SELECT status, reopened_count FROM novrsoc.cases WHERE id = :c"), {"c": case}).one()
    assert (row.status, row.reopened_count) == ("in_progress", 1)
    assert len(_runs(owner, case)) == 2                                                  # once per lifecycle: created, reopened
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cases SET status = 'closed', closed_at = now(), resolved_at = now() WHERE id = :c"), {"c": case})
    later = _alert(owner, world.alpha, "203.0.113.90", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    new_case = _case_of(owner, later)
    assert new_case != case
    with owner.connect() as c:
        assert c.execute(text("SELECT related_case_id FROM novrsoc.cases WHERE id = :c"), {"c": new_case}).scalar() == case


def test_suppression_keeps_the_alert_but_opens_no_case(as_user, world, owner, app_engine, fixture_settings, fixture_app, auto_off):
    m = as_user("manager")
    _policy(m, world, enabled=False, pre=())
    rule = _rid()
    _rule(owner, rule, group="noisy-scanner")
    sup = m.post("/api/v1/mssp/suppressions", {"rule_id": rule, "src_cidr": "198.51.100.0/24",
                                               "reason": "Authorized vulnerability scanner of the client", "expires_in_hours": 2},
                 org=world.alpha)
    assert sup.status_code == 201, sup.text
    a = _alert(owner, world.alpha, "198.51.100.7", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _event(owner, a).decision == "suppressed" and _case_of(owner, a) is None
    with owner.connect() as c:
        assert c.execute(text("SELECT suppression_id FROM novrsoc.alerts WHERE id = :a"), {"a": a}).scalar() == uuid.UUID(sup.json()["id"])
    assert as_user("analyst_a").post("/api/v1/mssp/suppressions", {"rule_id": rule, "reason": "not an operator here"}).status_code == 403


def test_pre_authorized_block_ip_runs_without_approval_simulated_procedure(bridge, as_user, world, owner, app_engine,  # noqa: F811
                                                                           fixture_settings, fixture_app, auto_off):
    adapter, _ = bridge
    m = as_user("manager")
    _policy(m, world, conf=60)
    _rule(owner, "5763", entity="endpoint_source_ip")
    pb = _automatic_playbook(as_user, world)
    alert = _alert(owner, world.alpha, "203.0.113.77")
    r = _cycle(app_engine, fixture_settings, world.alpha)
    assert r["runs"] >= 1 and r["cases"] >= 1, r
    ev = _event(owner, alert, pb["name"])
    assert ev.decision == "run_started" and ev.confidence >= 60 and ev.run_id and ev.case_id   # + a Threat Insights match, if any
    assert _event(owner, alert).decision == "case_created"
    run = m.get(f"/api/v1/soar/runs/{ev.run_id}", org=world.alpha).json()
    assert run["origin"] == "automatic" and run["requested_by"]["type"] == "system" and run["confidence"] >= 60
    assert run["trigger_alert_id"] == str(alert) and run["mode"] == "dry_run"
    block = next(s for s in run["steps"] if s["step_key"] == "block")
    assert block["authorization"] == "policy" and block["state"] == "dry_run", block
    req = block["request"]
    assert req["action"] == "block_ip" and req["target"] == "203.0.113.77" and req["agent_id"] == "001" and req["mode"] == "dry_run"
    assert req["authorization"] == "policy" and req["approved_by"] == "policy" and req["org_id"] == str(world.alpha)
    assert block["receipt"]["status"] == "dry_run" and block["receipt"]["adapter"] == "simulated"
    assert adapter.executed == []
    acts = {e["action"] for e in audit_actions(owner, org=world.alpha)}
    assert {"SOAR_AUTOMATIC_RUN", "SOAR_POLICY_AUTHORIZED", "SOAR_AUTOMATIC_CASE", "SOAR_STEP_EXECUTED"} <= acts
    with owner.begin() as c:   # replaying the same alerts never starts a second run for the same case lifecycle
        c.execute(text("UPDATE novrsoc.soar_policies SET automation_cursor_at = automation_since, automation_cursor_id = NULL WHERE org_id = :o"),
                  {"o": world.alpha})
    _cycle(app_engine, fixture_settings, world.alpha)
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.soar_runs WHERE trigger_alert_id = :a AND playbook_id = :p"),
                         {"a": alert, "p": pb["id"]}).scalar() == 1


def test_live_on_the_simulated_adapter_records_the_command_once(bridge, as_user, world, owner, app_engine,  # noqa: F811
                                                                fixture_settings, fixture_app, auto_off):
    adapter, _ = bridge
    _policy(as_user("manager"), world, conf=60, live=True)
    _rule(owner, "5763", entity="endpoint_source_ip")
    pb = _automatic_playbook(as_user, world, modes=["live"])
    alert = _alert(owner, world.alpha, "203.0.113.78")
    _cycle(app_engine, fixture_settings, world.alpha)
    run = as_user("manager").get(f"/api/v1/soar/runs/{_event(owner, alert, pb['name']).run_id}", org=world.alpha).json()
    block = next(s for s in run["steps"] if s["step_key"] == "block")
    assert run["mode"] == "live" and block["state"] == "succeeded" and block["receipt"]["status"] == "executed"
    assert block["receipt"]["adapter"] == "simulated"
    assert {"command": "firewall-drop", "agent_id": "001", "arguments": ["203.0.113.78"]} in adapter.executed
    std = next(r for r in _runs(owner, _case_of(owner, alert)) if r.name == "novrsoc-standard")
    assert std.mode == "dry_run"                                                         # the standard playbook is dry run only


def test_below_threshold_waits_for_a_person_protected_targets_and_emergency_stop(bridge, as_user, world, owner, app_engine,  # noqa: F811
                                                                                 fixture_settings, fixture_app, auto_off):
    adapter, _ = bridge
    m = as_user("manager")
    _policy(m, world, conf=90, protected=("198.51.100.0/24",))
    _rule(owner, "5763", entity="endpoint_source_ip")
    pb = _automatic_playbook(as_user, world)
    low_conf = _alert(owner, world.alpha, "203.0.113.79")
    shielded = _alert(owner, world.alpha, "198.51.100.9")
    _cycle(app_engine, fixture_settings, world.alpha)
    run = m.get(f"/api/v1/soar/runs/{_event(owner, low_conf, pb['name']).run_id}", org=world.alpha).json()
    block = next(s for s in run["steps"] if s["step_key"] == "block")
    assert block["state"] == "awaiting_approval" and "below the pre-authorization threshold" in block["message"]
    done = m.post(f"/api/v1/soar/approvals/{block['approval_id']}/decision", {"decision": "approve", "reason": "Checked: hostile"},
                  org=world.alpha).json()
    approved = next(s for s in done["steps"] if s["step_key"] == "block")
    assert approved["authorization"] == "human" and approved["state"] == "dry_run" and approved["request"]["approved_by"] != "policy"
    run2 = m.get(f"/api/v1/soar/runs/{_event(owner, shielded, pb['name']).run_id}", org=world.alpha).json()
    assert "protected target" in next(s for s in run2["steps"] if s["step_key"] == "block")["message"]
    assert m.post("/api/v1/soar/emergency-stop", {"active": True, "reason": "Containment paused for review"}, org=world.alpha).status_code == 200
    try:
        stopped = _alert(owner, world.alpha, "203.0.113.80")
        _cycle(app_engine, fixture_settings, world.alpha)
        ev = _event(owner, stopped, pb["name"])
        assert ev.decision == "skipped_emergency_stop" and ev.run_id is None
    finally:
        m.post("/api/v1/soar/emergency-stop", {"active": False, "reason": "Review finished, resuming"}, org=world.alpha)
    assert adapter.executed == []


def test_policy_validation(as_user, world, auto_off):
    m = as_user("manager")
    r = m.c.put("/api/v1/soar/policy", json={"allowed_actions": ["block_ip"], "allowed_agent_groups": ["nv-alpha-servers"],
                                             "automation": {"enabled": True, "pre_authorized_actions": ["isolate_agent"]}},
                headers={"X-CSRF-Token": m.csrf, "X-Org-Id": str(world.alpha)})
    assert r.status_code == 422 and "allowed actions" in r.json()["error"]["message"]
    r = m.c.put("/api/v1/soar/policy", json={"allowed_actions": ["block_ip"], "allowed_agent_groups": ["nv-alpha-servers"],
                                             "automation": {"enabled": True, "pre_authorized_actions": ["enrich_iocs"]}},
                headers={"X-CSRF-Token": m.csrf, "X-Org-Id": str(world.alpha)})
    assert r.status_code == 422
    _policy(m, world, protected=("not a target!",), status=422)
    _policy(m, world, protected=("10.0.0.0/8", "001", "svc.backup"))
    bad = m.post("/api/v1/soar/playbooks", {**AUTO_PLAYBOOK, "name": f"auto-{uuid.uuid4().hex[:6]}", "triggers": {}}, org=world.alpha).json()
    assert not bad["validation"]["valid"] and any("needs triggers" in e for e in bad["validation"]["errors"])
    assert m.post("/api/v1/soar/playbooks", {**AUTO_PLAYBOOK, "name": "novrsoc-standard"}, org=world.alpha).status_code == 409


def test_rule_catalogue_is_written_only_by_platform_administrators(as_user, world, auto_off):
    body = {"title": "Synthetic test rule", "classification": "A", "incident_group": "test-group", "verified": True,
            "verification_reference": "test: synthetic"}
    assert as_user("manager").c.put(f"/api/v1/mssp/rules/{_rid()}", json=body,
                                    headers={"X-CSRF-Token": as_user("manager").csrf, "X-Org-Id": str(world.alpha)}).status_code == 403
    admin = as_user("admin")
    rid = _rid()
    r = admin.c.put(f"/api/v1/mssp/rules/{rid}", json=body, headers={"X-CSRF-Token": admin.csrf, "X-Org-Id": str(world.platform)})
    assert r.status_code == 200 and any(i["rule_id"] == rid for i in r.json()["items"]), r.text
    no_ref = {**body, "verification_reference": ""}
    assert admin.c.put(f"/api/v1/mssp/rules/{rid}", json=no_ref,
                       headers={"X-CSRF-Token": admin.csrf, "X-Org-Id": str(world.platform)}).status_code == 422
    assert as_user("exec_a").get("/api/v1/mssp/rules").status_code == 403


# ---------------------------------------------------------------- 0019 -> 0020 -> 0019 with live data
def test_0020_upgrades_in_place_keeps_manual_runs_and_rolls_back_cleanly(db):
    import secrets

    from alembic import command
    from sqlalchemy import create_engine
    from sqlalchemy.exc import IntegrityError

    from app import devseed
    from tests.conftest import PASSWORD, _with_db, alembic_config, drop_database, make_database
    name = f"novrsoc_mig20_{secrets.token_hex(4)}"
    make_database(db.admin_url, name)
    url = _with_db(db.owner_url, name)
    cfg, eng = alembic_config(url), create_engine(url)
    try:
        command.upgrade(cfg, "0019_org_portals_onboarding")
        with eng.begin() as c:                                                      # the 0019 installation's data
            org = devseed.create_org(c, "soar-co", "Soar Co")
            uid = devseed.create_user(c, "soar@test.novrsoc.invalid", PASSWORD, "soc_manager", org)
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(org)})
            c.execute(text("""INSERT INTO novrsoc.soar_policies (org_id, allowed_actions, allowed_agent_groups) VALUES (:o, '{block_ip}', '{g1}')"""),
                      {"o": org})
            pb = c.execute(text("""INSERT INTO novrsoc.soar_playbooks (org_id, name, version, title, steps, triggers, created_by)
                                   VALUES (:o, 'legacy-pb', 1, 'Legacy playbook', '[]'::jsonb, '{}'::jsonb, :u) RETURNING id"""),
                           {"o": org, "u": uid}).scalar()
            case = c.execute(text("""INSERT INTO novrsoc.cases (org_id, title, severity, source, source_id)
                                     VALUES (:o, 'Legacy case', 'high', 'manual', 'm-1') RETURNING id"""), {"o": org}).scalar()
            c.execute(text("""INSERT INTO novrsoc.soar_runs (org_id, playbook_id, playbook_version, case_id, mode, state, idempotency_key,
                                                           requested_by, requested_label)
                              VALUES (:o, :p, 1, :c, 'dry_run', 'succeeded', 'legacy-run-0000001', :u, 'soar@test')"""),
                      {"o": org, "p": pb, "c": case, "u": uid})
        command.upgrade(cfg, "0020_soar_automation")
        with eng.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(org)})
            assert c.execute(text("SELECT origin FROM novrsoc.soar_runs")).scalar() == "manual"
            pol = c.execute(text("SELECT automation_enabled, case_creation, auto_actions FROM novrsoc.soar_policies")).one()
            assert (pol.automation_enabled, pol.case_creation, list(pol.auto_actions)) == (False, False, [])   # off after upgrade
            run = c.execute(text("""INSERT INTO novrsoc.soar_runs (org_id, playbook_id, playbook_version, case_id, mode, state, idempotency_key,
                                                                 requested_label, origin, confidence)
                                    VALUES (:o, :p, 1, :c, 'dry_run', 'succeeded', 'auto-run-000000001', 'NovrSOAR automation', 'automatic', 90)
                                    RETURNING id"""), {"o": org, "p": pb, "c": case}).scalar()
            step = c.execute(text("""INSERT INTO novrsoc.soar_steps (org_id, run_id, position, step_key, action, target, state)
                                     VALUES (:o, :r, 0, 'block', 'block_ip', '203.0.113.9', 'dry_run') RETURNING id"""), {"o": org, "r": run}).scalar()
            c.execute(text("""INSERT INTO novrsoc.soar_approvals (org_id, step_id, action, target, justification, requested_label, decision,
                                                                decided_label, expires_at, auth_kind)
                              VALUES (:o, :s, 'block_ip', '203.0.113.9', 'Pre-authorized by policy', 'NovrSOAR automation', 'approve',
                                      'automation policy', now(), 'policy')"""), {"o": org, "s": step})
        with pytest.raises(IntegrityError):                                         # a manual run still needs its person
            with eng.begin() as c:
                c.execute(text("""INSERT INTO novrsoc.soar_runs (org_id, playbook_id, playbook_version, case_id, mode, state, idempotency_key)
                                  VALUES (:o, :p, 1, :c, 'dry_run', 'pending', 'no-person-00000001')"""), {"o": org, "p": pb, "c": case})
        with pytest.raises(IntegrityError):                                         # a policy authorization is always an approval, never a person's
            with eng.begin() as c:
                c.execute(text("""UPDATE novrsoc.soar_approvals SET decided_by = :u WHERE auth_kind = 'policy'"""), {"u": uid})
        command.downgrade(cfg, "0019_org_portals_onboarding")
        with eng.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(org)})
            assert [r[0] for r in c.execute(text("SELECT idempotency_key FROM novrsoc.soar_runs"))] == ["legacy-run-0000001"]
            assert c.execute(text("SELECT count(*) FROM novrsoc.soar_approvals")).scalar() == 0
            tables = {r[0] for r in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'novrsoc'"))}
            assert "soar_automation_events" not in tables
        command.upgrade(cfg, "head")                                                # and forward again
    finally:
        eng.dispose()
        drop_database(db.admin_url, name)


def test_threshold_burst_links_in_bulk_exactly_once_and_keeps_the_cursor_consistent(as_user, world, owner, app_engine, fixture_settings,
                                                                                    fixture_app, auto_off):
    """Regression (production throughput): every alert of a class B burst recomputed its whole threshold set and linked each
    member with its own INSERT, hours per 200-alert batch. Linking is now bulk. The outcome must be identical: one case, every
    alert linked once, ONE 'alert_linked' event per alert (never repeated by later alerts of the same burst), in-progress
    status, and the cursor on the last processed alert."""
    from sqlalchemy import event
    _policy(as_user("manager"), world, enabled=False, pre=())
    rule = _rid()
    _rule(owner, rule, cls="B", group=f"burst-{rule}", threshold=3, window=10)     # its own incident group: no leftovers join
    n = 30
    ids = [_alert(owner, world.alpha, "203.0.113.90", rule=rule) for _ in range(n)]
    inserts: list[str] = []

    def count(conn, cursor, statement, parameters, context, executemany):
        if "INSERT INTO novrsoc.case_alerts" in statement:
            inserts.append(statement)
    event.listen(app_engine, "before_cursor_execute", count)
    try:
        _cycle(app_engine, fixture_settings, world.alpha)
    finally:
        event.remove(app_engine, "before_cursor_execute", count)
    # the per-alert loop needed about n*n/2 INSERTs here; bulk linking needs a constant number per processed alert
    assert len(inserts) <= 3 * n, len(inserts)
    with owner.connect() as c:
        cases = c.execute(text("SELECT DISTINCT case_id FROM novrsoc.case_alerts WHERE alert_id = ANY(:ids)"), {"ids": ids}).all()
        assert len(cases) == 1
        case = cases[0][0]
        linked = c.execute(text("SELECT count(*) FROM novrsoc.case_alerts WHERE case_id = :c"), {"c": case}).scalar()
        evs = c.execute(text("SELECT count(*), count(DISTINCT body) FROM novrsoc.case_events WHERE case_id = :c AND kind = 'alert_linked'"),
                        {"c": case}).one()
        in_progress = c.execute(text("SELECT count(*) FROM novrsoc.alerts WHERE id = ANY(:ids) AND status = 'in_progress'"), {"ids": ids}).scalar()
        cursor = c.execute(text("SELECT automation_cursor_id FROM novrsoc.soar_policies WHERE org_id = :o"), {"o": world.alpha}).scalar()
    assert linked == n and tuple(evs) == (n, n) and in_progress == n
    assert cursor == ids[-1]
    # a later alert of the same burst joins the case; it links itself only, and no earlier alert is linked or evented again
    extra = _alert(owner, world.alpha, "203.0.113.90", rule=rule)
    _cycle(app_engine, fixture_settings, world.alpha)
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.case_alerts WHERE case_id = :c"), {"c": case}).scalar() == n + 1
        assert tuple(c.execute(text("SELECT count(*), count(DISTINCT body) FROM novrsoc.case_events WHERE case_id = :c AND kind = 'alert_linked'"),
                               {"c": case}).one()) == (n + 1, n + 1)
        assert c.execute(text("SELECT count(*) FROM novrsoc.soar_automation_events WHERE alert_id = ANY(:ids) AND decision = 'case_joined'"),
                         {"ids": ids + [extra]}).scalar() >= 1
