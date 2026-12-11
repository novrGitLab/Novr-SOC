"""The shared Wazuh fixture alerts are rebased onto a controlled test clock (tests/modules/conftest.py), so relative-window tests
("last 30 days", "last 744 hours") do not expire as the calendar moves. The clock is passed explicitly: nothing here reads today."""
from datetime import datetime, timedelta, timezone

from app.connectors.wazuh_fixture import load_fixture
from tests.modules.conftest import rebased_fixture_alerts

CLOCK = datetime(2030, 6, 15, 12, 0, tzinfo=timezone.utc)


def _t(a):
    return datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00"))


def test_newest_alert_sits_at_the_requested_age_before_the_clock():
    shifted = rebased_fixture_alerts(timedelta(hours=2), CLOCK)
    assert max(_t(a) for a in shifted) == CLOCK - timedelta(hours=2)
    assert all(_t(a) <= CLOCK for a in shifted)


def test_spacing_order_and_everything_else_are_preserved():
    original, shifted = load_fixture()["alerts"], rebased_fixture_alerts(timedelta(hours=2), CLOCK)
    assert [a["id"] for a in shifted] == [a["id"] for a in original]
    gaps = lambda rows: [_t(b) - _t(a) for a, b in zip(rows, rows[1:])]  # noqa: E731
    assert gaps(shifted) == gaps(original)
    assert [{k: v for k, v in a.items() if k != "timestamp"} for a in shifted] == [{k: v for k, v in a.items() if k != "timestamp"} for a in original]


def test_the_cached_fixture_is_not_mutated():
    before = [a["timestamp"] for a in load_fixture()["alerts"]]
    rebased_fixture_alerts(timedelta(hours=1), CLOCK)
    assert [a["timestamp"] for a in load_fixture()["alerts"]] == before
