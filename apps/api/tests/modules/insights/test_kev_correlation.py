"""KEV-to-alert correlation: an organisation's known-exploited CVEs become its own indicators and match its own alerts.
Evidence only (no alert, case or response is created), idempotent, never across organisations. No network: KEV records are
inserted directly, as the enrichment sync would store them."""
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import devseed
from app.insights import engine, kev

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)


def _org(owner):
    with owner.begin() as c:
        return devseed.create_org(c, f"kev-{uuid.uuid4().hex[:6]}", "KEV correlation test")


def _record(owner, org, cve, is_kev, *, source="cisa_kev_epss", added=date(2023, 10, 18), at=None):
    with owner.begin() as c:
        c.execute(text("""INSERT INTO novrsoc.ti_cve_records (org_id, cve_id, kev, kev_added, kev_due_date, source, captured_at)
                          VALUES (:o, :c, :k, :a, :d, :s, :t)"""),
                  {"o": org, "c": cve, "k": is_kev, "a": added if is_kev else None, "d": date(2023, 11, 8) if is_kev else None,
                   "s": source, "t": at or datetime.now(timezone.utc)})


def _alert(owner, org, xid, raw, when=None):
    import json
    with owner.begin() as c:
        return c.execute(text("""INSERT INTO novrsoc.alerts (org_id, source, external_id, rule_id, rule_level, rule_description, severity,
                                   agent_id, agent_name, agent_groups, observed_at, raw)
                                 VALUES (:o, 'wazuh', :x, '23504', 10, 'vulnerability', 'high', '001', 'h', '{}', :t, CAST(:raw AS jsonb))
                                 RETURNING id"""),
                         {"o": org, "x": xid, "t": when or NOW, "raw": json.dumps(raw)}).scalar()


def _counts(owner, org):
    with owner.begin() as c:
        return tuple(c.execute(text(f"SELECT count(*) FROM novrsoc.{t} WHERE org_id = :o"), {"o": org}).scalar()
                     for t in ("alerts", "cases", "soar_runs"))


def _run(app_engine, org, fn):
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(org)})
        return fn(c)


def test_cve_ids_in_log_text_are_observables_but_only_whole_ids():
    obs = engine.extract_observables({"data": {"vulnerability": {"cve": "cve-2023-4966"}},
                                      "full_log": "patched CVE-2024-3094 but not xCVE-2020-1111 or CVE-2021-44228x; CVE-2023-4966 again"})
    got = [(o.type.value, o.value, o.source_field) for o in obs if o.type.value == "cve"]
    assert ("cve", "CVE-2023-4966", "data.vulnerability.cve") in got
    assert ("cve", "CVE-2024-3094", "full_log") in got
    assert not any(v in ("CVE-2020-1111", "CVE-2021-44228") for _, v, _ in got)
    assert len([g for g in got if g[1] == "CVE-2023-4966"]) == 1                      # de-duplicated across fields


def test_kev_records_become_indicators_match_own_alerts_and_stay_evidence_only(owner, app_engine):
    org = _org(owner)
    _record(owner, org, "CVE-2023-4966", True)
    _record(owner, org, "CVE-2099-0001", False)                                       # known, not exploited: no indicator
    a1 = _alert(owner, org, "k1", {"data": {"vulnerability": {"cve": "CVE-2023-4966"}}})
    a2 = _alert(owner, org, "k2", {"full_log": "vulnerable package, see cve-2023-4966 advisory"})
    _alert(owner, org, "k3", {"data": {"vulnerability": {"cve": "CVE-2099-0001"}}})   # not KEV: no match
    before = _counts(owner, org)

    r = _run(app_engine, org, lambda c: kev.correlate(c, org, since=NOW - timedelta(days=1), now=NOW))
    assert r["kev_cves"] == 1 and r["indicators_new"] == 1 and r["new_matches"] == 2

    with owner.begin() as c:
        ind = c.execute(text("SELECT * FROM novrsoc.ti_indicators WHERE org_id = :o"), {"o": org}).all()
        assert [(i.type, i.value, i.source, i.valid_until) for i in ind] == [("cve", "CVE-2023-4966", "cisa_kev", None)]
        m = {x.alert_id: x for x in c.execute(text("SELECT * FROM novrsoc.ti_matches WHERE org_id = :o"), {"o": org})}
    assert set(m) == {a1, a2}
    assert m[a1].source_field == "data.vulnerability.cve" and m[a1].confidence_band == "high"
    assert m[a2].source_field == "full_log" and m[a2].confidence == 75                 # 90 - 15 for free text
    assert _counts(owner, org) == before                                              # no alert, case or run was created

    again = _run(app_engine, org, lambda c: kev.correlate(c, org, since=NOW - timedelta(days=1), now=NOW))
    assert again["indicators_new"] == 0 and again["new_matches"] == 0                  # idempotent
    with owner.begin() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.ti_indicators WHERE org_id = :o"), {"o": org}).scalar() == 1


def test_another_organisations_kev_knowledge_and_alerts_never_cross(owner, app_engine):
    alpha, beta = _org(owner), _org(owner)
    _record(owner, alpha, "CVE-2023-4966", True)
    beta_alert = _alert(owner, beta, "b1", {"data": {"vulnerability": {"cve": "CVE-2023-4966"}}})
    alpha_alert = _alert(owner, alpha, "a1", {"data": {"vulnerability": {"cve": "CVE-2023-4966"}}})

    ra = _run(app_engine, alpha, lambda c: kev.correlate(c, alpha, since=NOW - timedelta(days=1), now=NOW))
    rb = _run(app_engine, beta, lambda c: kev.correlate(c, beta, since=NOW - timedelta(days=1), now=NOW))
    assert ra["new_matches"] == 1 and rb["kev_cves"] == 0 and rb["new_matches"] == 0
    with owner.begin() as c:
        rows = c.execute(text("SELECT org_id, alert_id FROM novrsoc.ti_matches WHERE org_id IN (:a, :b)"), {"a": alpha, "b": beta}).all()
    assert [(r.org_id, r.alert_id) for r in rows] == [(alpha, alpha_alert)]
    assert beta_alert not in [r.alert_id for r in rows]


def test_indicator_expires_when_no_longer_kev_and_is_reactivated(owner, app_engine):
    org = _org(owner)
    _record(owner, org, "CVE-2023-4966", True, at=NOW - timedelta(days=3))
    _run(app_engine, org, lambda c: kev.sync_kev_indicators(c, org, now=NOW - timedelta(days=2)))
    _record(owner, org, "CVE-2023-4966", False, at=NOW - timedelta(days=1))           # the latest record no longer says KEV
    r = _run(app_engine, org, lambda c: kev.sync_kev_indicators(c, org, now=NOW))
    assert r["kev_cves"] == 0 and r["expired"] == 1
    with owner.begin() as c:
        assert c.execute(text("SELECT valid_until FROM novrsoc.ti_indicators WHERE org_id = :o"), {"o": org}).scalar() == NOW
    _record(owner, org, "CVE-2023-4966", True, at=NOW)                                # listed again
    r = _run(app_engine, org, lambda c: kev.sync_kev_indicators(c, org, now=NOW + timedelta(hours=1)))
    assert r["reactivated"] == 1 and r["expired"] == 0
    with owner.begin() as c:
        rows = c.execute(text("SELECT valid_until FROM novrsoc.ti_indicators WHERE org_id = :o"), {"o": org}).all()
    assert len(rows) == 1 and rows[0].valid_until is None


@pytest.mark.parametrize("minutes,expected", [(0, False), (15, True)])
def test_due_respects_the_switch_and_the_recorded_run(owner, app_engine, minutes, expected):
    org = _org(owner)
    assert _run(app_engine, org, lambda c: kev.due(c, minutes, now=NOW)) is expected
    if minutes:
        _run(app_engine, org, lambda c: kev.correlate(c, org, since=NOW - timedelta(days=1)))
        assert _run(app_engine, org, lambda c: kev.due(c, minutes)) is False          # just ran
        assert _run(app_engine, org, lambda c: kev.due(c, minutes, now=datetime.now(timezone.utc) + timedelta(minutes=16))) is True


def test_a_long_listed_kev_cve_is_not_discounted_for_age(owner, app_engine):
    """The matcher discounts indicators older than 180 days. A KEV listing is re-confirmed on every sync, so a CVE listed by
    CISA years ago (and recorded here long ago) still matches at full confidence."""
    org = _org(owner)
    _record(owner, org, "CVE-2021-44228", True, added=date(2021, 12, 10), at=NOW - timedelta(days=400))
    alert = _alert(owner, org, "old-1", {"data": {"vulnerability": {"cve": "CVE-2021-44228"}}})
    _run(app_engine, org, lambda c: kev.correlate(c, org, since=NOW - timedelta(days=1), now=NOW))
    with owner.begin() as c:
        ind = c.execute(text("SELECT valid_from FROM novrsoc.ti_indicators WHERE org_id = :o"), {"o": org}).one()
        m = c.execute(text("SELECT confidence, confidence_band FROM novrsoc.ti_matches WHERE org_id = :o AND alert_id = :a"),
                      {"o": org, "a": alert}).one()
    assert ind.valid_from == NOW
    assert (m.confidence, m.confidence_band) == (90, "high")


def test_kev_never_writes_alerts_cases_or_response_records_by_construction():
    """Static guard: the KEV module never writes to alert, case or SOAR tables (evidence only, owner policy)."""
    import inspect
    import re as _re
    src = inspect.getsource(kev).lower()
    for table in ("alerts", "cases", "case_alerts", "case_events", "soar_runs", "soar_steps", "soar_approvals", "soar_automation_events"):
        assert not _re.search(rf"(insert\s+into|update|delete\s+from)\s+novrsoc\.{table}\b", src), table


def test_a_kev_match_does_not_bypass_case_qualification(owner, app_engine, fixture_settings):
    """The jobs-worker path (correlate_kev) on, plus a full automation cycle: a KEV-matched alert whose rule is not in the
    verified catalogue stays an observation. No alert is created, no case, no automation decision, no SOAR run."""
    from app import jobs
    from app.soar import automation
    org = _org(owner)
    _run(app_engine, org, lambda c: automation.process(c, fixture_settings, org))          # automation starts now
    _record(owner, org, "CVE-2023-4966", True)
    alert = _alert(owner, org, "q1", {"data": {"vulnerability": {"cve": "CVE-2023-4966"}}}, when=datetime.now(timezone.utc))
    before = _counts(owner, org)
    totals: dict = {}
    jobs.correlate_kev(app_engine, fixture_settings.model_copy(update={"ti_kev_correlation_minutes": 15}), org, totals)
    _run(app_engine, org, lambda c: automation.process(c, fixture_settings, org))
    with owner.begin() as c:
        matched = c.execute(text("SELECT count(*) FROM novrsoc.ti_matches WHERE alert_id = :a"), {"a": alert}).scalar()
        decisions = c.execute(text("SELECT count(*) FROM novrsoc.soar_automation_events WHERE org_id = :o"), {"o": org}).scalar()
        linked = c.execute(text("SELECT count(*) FROM novrsoc.case_alerts WHERE alert_id = :a"), {"a": alert}).scalar()
    assert matched == 1                                                                   # the evidence is there
    assert _counts(owner, org) == before and decisions == 0 and linked == 0              # and nothing else
