"""CNII schedule state: a scheduled or recorded run is never an assessment (pure derivation, no database)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

from app.modules.cnii import schedule_state

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)


def sc(enabled=True, kind="availability", interval=60):
    return NS(enabled=enabled, check_kind=kind, interval_minutes=interval)


def chk(outcome, age=timedelta(minutes=5)):
    return NS(outcome=outcome, observed_at=NOW - age)


def test_disabled_schedule_is_not_scheduled():
    assert schedule_state(sc(enabled=False), None, NOW)[0] == "not_scheduled"


def test_enabled_without_a_run_is_only_scheduled():
    assert schedule_state(sc(), None, NOW)[0:1] == ("scheduled",) and schedule_state(sc(), None, NOW)[2] is None


def test_recorded_not_run_is_unavailable_or_not_run_and_has_no_evidence():
    st, _, ev = schedule_state(sc(), chk("not_run"), NOW)
    assert (st, ev) == ("unavailable", None)
    st, _, ev = schedule_state(sc(kind="vulnerability_scan"), chk("not_run"), NOW)
    assert (st, ev) == ("not_run", None)


def test_completed_then_stale():
    assert schedule_state(sc(), chk("up"), NOW)[0] == "completed"
    st, _, ev = schedule_state(sc(), chk("up", timedelta(hours=30)), NOW)
    assert st == "stale" and ev is not None
    assert schedule_state(sc(interval=43200), chk("down", timedelta(days=5)), NOW)[0] == "completed"      # twice a 30-day interval
