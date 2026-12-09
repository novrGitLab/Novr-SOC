"""The 16 NovrSOC catalogue rules, one synthetic fixture each, through the real automation engine.

The catalogue file is loaded as it ships (deploy/catalogue/approved-rule-catalogue.json) and every rule is exercised in the
state the owner's approval would put it in. Nothing here is real customer data: synthetic agents, documentation addresses.

What is proved per rule:
  * disabled (the shipped `proposed` state): the alert stays an observation, no case, no run, no silent activation;
  * enabled and verified: class A opens ONE case at the catalogue severity on its first alert and a repeat joins it;
    class B waits (threshold_pending) until threshold_count alerts, then opens ONE case holding all of them;
  * the correlation key is `incident_group|endpoint` (plus the account for endpoint_user rules): the dedup key;
  * the standard playbook that starts with the case is a dry run, and nothing is dispatched to the bridge.
The register docs/public/RULE_APPROVAL_REGISTER.md quotes the file's SHA-256: a changed file fails the test until it is re-reviewed.
"""
import hashlib
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from novrsoc_contracts.v1.mssp import RulePolicyUpsert
from tests.modules.soar.test_soar_automation import (_alert, _case_of, _cycle, _event, _policy, _runs,  # noqa: F401
                                                      auto_off)

ROOT = Path(__file__).resolve().parents[5]
APPROVED = ROOT / "deploy" / "catalogue" / "approved-rule-catalogue.json"
PROPOSED = ROOT / "deploy" / "catalogue" / "proposed-rule-catalogue.json"
STAGE1 = ROOT / "deploy" / "catalogue" / "approved-rule-catalogue-stage1.json"
REGISTER = ROOT / "docs" / "public" / "RULE_APPROVAL_REGISTER.md"
RULES = json.loads(APPROVED.read_text(encoding="utf-8"))
SHIPPED = json.loads(PROPOSED.read_text(encoding="utf-8"))
STAGED = json.loads(STAGE1.read_text(encoding="utf-8"))
SEVERITIES = {"low", "medium", "high", "critical"}


def test_the_catalogue_files_are_consistent_and_the_register_quotes_the_reviewed_hash():
    assert len(RULES) == 16 and len({r["rule_id"] for r in RULES}) == 16
    assert [r["rule_id"] for r in RULES] == [r["rule_id"] for r in SHIPPED]
    assert not any(r["enabled"] for r in SHIPPED), "the file that ships must not activate any rule"
    strip = lambda rows: [{k: v for k, v in r.items() if k != "enabled"} for r in rows]       # noqa: E731
    assert strip(RULES) == strip(SHIPPED), "approved and proposed files may differ only in `enabled`"
    for r in RULES:
        RulePolicyUpsert(**{k: v for k, v in r.items() if k != "rule_id"})                    # the same validation as the import
        assert r["classification"] in ("A", "B") and r["case_severity"] in SEVERITIES
        assert (r["classification"] == "B") == ("threshold_count" in r and "threshold_window_minutes" in r)
    register = REGISTER.read_text(encoding="utf-8")
    for path in (APPROVED, PROPOSED, STAGE1):
        assert hashlib.sha256(path.read_bytes()).hexdigest() in register, f"{path.name}: re-review it and update the register"
    assert all(f"| {r['rule_id']} |" in register or f"### {r['rule_id']}" in register for r in RULES)


def _install(owner, r, *, enabled: bool):
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.alert_rule_policies (rule_id, title, classification, incident_group, entity, threshold_count,
                            threshold_window_minutes, correlation_window_minutes, reopen_window_minutes, case_severity, enabled, verified,
                            verification_reference, notes)
                          VALUES (:r, :t, :c, :g, :e, :tc, :tw, :cw, :rw, :cs, :en, true, :vr, '')
                          ON CONFLICT (rule_id) DO UPDATE SET classification = EXCLUDED.classification, incident_group = EXCLUDED.incident_group,
                            entity = EXCLUDED.entity, threshold_count = EXCLUDED.threshold_count,
                            threshold_window_minutes = EXCLUDED.threshold_window_minutes,
                            correlation_window_minutes = EXCLUDED.correlation_window_minutes,
                            reopen_window_minutes = EXCLUDED.reopen_window_minutes, case_severity = EXCLUDED.case_severity,
                            enabled = EXCLUDED.enabled, verified = true, verification_reference = EXCLUDED.verification_reference"""),
                  {"r": r["rule_id"], "t": r["title"], "c": r["classification"], "g": r["incident_group"], "e": r["entity"],
                   "tc": r.get("threshold_count"), "tw": r.get("threshold_window_minutes"), "cw": r["correlation_window_minutes"],
                   "rw": r["reopen_window_minutes"], "cs": r["case_severity"], "en": enabled,
                   "vr": f"test: synthetic fixture for catalogue rule {r['rule_id']}"})


@pytest.mark.parametrize("r", RULES, ids=[x["rule_id"] for x in RULES])
def test_rule_fixture(r, as_user, world, owner, app_engine, fixture_settings, fixture_app, auto_off):
    _policy(as_user("manager"), world, enabled=False, pre=())
    agent = f"cat-{r['rule_id']}-{uuid.uuid4().hex[:6]}"
    user = "svc-fixture" if r["entity"] == "endpoint_user" else ""
    key = f"{r['incident_group']}|agent:{agent}" + (f"|user:{user}" if user else "")

    def send(n=1, who=agent):
        return [_alert(owner, world.alpha, "203.0.113.50", rule=r["rule_id"], agent=who, user=user) for _ in range(n)]

    # not enabled: an observation only. These alerts use their own agent: a threshold counts the alerts of the same rule and
    # endpoint inside its window whenever they arrived, so alerts that were already there when a rule is enabled can count.
    _install(owner, r, enabled=False)
    quiet = send(3, who=f"{agent}-quiet")
    _cycle(app_engine, fixture_settings, world.alpha)
    assert all(_case_of(owner, a) is None and _event(owner, a) is None for a in quiet)

    _install(owner, r, enabled=True)
    if r["classification"] == "A":
        first = send()[0]
        _cycle(app_engine, fixture_settings, world.alpha)
        assert _event(owner, first).decision == "case_created"
        case, again = _case_of(owner, first), send()[0]
        _cycle(app_engine, fixture_settings, world.alpha)
        assert _event(owner, again).decision == "case_joined" and _case_of(owner, again) == case      # deduplicated into one case
    else:
        n = r["threshold_count"]
        early = send(n - 1)
        _cycle(app_engine, fixture_settings, world.alpha)
        assert all(_event(owner, a).decision == "threshold_pending" and _case_of(owner, a) is None for a in early)
        last = send()[0]
        _cycle(app_engine, fixture_settings, world.alpha)
        assert _event(owner, last).decision == "case_created"
        case = _case_of(owner, last)
        assert all(_case_of(owner, a) == case for a in early)                                             # the burst is the evidence
    with owner.connect() as c:
        row = c.execute(text("SELECT severity, correlation_key, incident_group, source FROM novrsoc.cases WHERE id = :c"), {"c": case}).one()
        cases = c.execute(text("SELECT count(*) FROM novrsoc.cases WHERE correlation_key = :k"), {"k": key}).scalar()
    assert (row.severity, row.correlation_key, row.incident_group, row.source) == (r["case_severity"], key, r["incident_group"], "automation")
    assert cases == 1
    assert [x.mode for x in _runs(owner, case)] == ["dry_run"]                                           # the standard playbook, dry run


def test_stage1_holds_back_only_92213_and_every_rule_is_recorded_as_approved():
    """Owner approval 2026-12-08: all 16 approved; stage 1 activates 15 and keeps 92213 inactive until its tuning is installed."""
    strip = lambda rows: [{k: v for k, v in r.items() if k != "enabled"} for r in rows]       # noqa: E731
    assert strip(STAGED) == strip(RULES)
    assert {r["rule_id"] for r in STAGED if not r["enabled"]} == {"92213"}
    assert all(r["enabled"] for r in RULES)
    register = REGISTER.read_text(encoding="utf-8")
    assert "Pending owner decision" not in register
    assert register.count("| Owner approval | Approved 2026-12-08") == 16
    for r in RULES:                                   # the catalogue states the Wazuh level the register shows
        level = r["notes"].split("evel ", 1)[1].split()[0].strip(".,(")
        section = register.split(f"### {r['rule_id']}:", 1)[1].split("\n### ", 1)[0]
        assert f"| Wazuh level, MITRE | {level}," in section, r["rule_id"]


def test_a_resolved_case_is_reopened_by_a_recurrence_within_the_window(as_user, world, owner, app_engine, fixture_settings, auto_off):
    r = next(x for x in RULES if x["rule_id"] == "92214")                                 # class A, reopen window 4320 min
    _policy(as_user("manager"), world, enabled=False, pre=())
    _install(owner, r, enabled=True)
    agent = f"reopen-{uuid.uuid4().hex[:6]}"
    first = _alert(owner, world.alpha, "203.0.113.51", rule=r["rule_id"], agent=agent)
    _cycle(app_engine, fixture_settings, world.alpha)
    case = _case_of(owner, first)
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cases SET status = 'resolved', resolved_at = now() WHERE id = :c"), {"c": case})
    again = _alert(owner, world.alpha, "203.0.113.51", rule=r["rule_id"], agent=agent)
    _cycle(app_engine, fixture_settings, world.alpha)
    assert _event(owner, again).decision == "case_reopened" and _case_of(owner, again) == case
    with owner.connect() as c:
        row = c.execute(text("SELECT status, reopened_count FROM novrsoc.cases WHERE id = :c"), {"c": case}).one()
    assert (row.status, row.reopened_count) == ("in_progress", 1)
