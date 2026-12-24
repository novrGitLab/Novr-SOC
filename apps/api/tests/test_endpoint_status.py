"""Endpoint status facts are distinct: a failing indexer does not make the endpoint look disconnected, and a connected endpoint
that was never assessed is not shown as assessed. Pure functions: no database, no network."""
from datetime import datetime, timedelta, timezone

from app.assets import status
from novrsoc_contracts.v1.endpoints import ConnectorState

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
MGR = ConnectorState(connector="wazuh_manager", state="connected")


def facts(**kw):
    base = dict(manager=MGR, indexer=ConnectorState(connector="wazuh_indexer", state="connected"), agent_status="active", agent_version="4.9.0",
                last_keepalive_at=NOW - timedelta(minutes=2), last_seen_at=NOW - timedelta(minutes=5), last_assessed_at=NOW - timedelta(hours=1),
                manager_answered=True, now=NOW)
    base.update(kw)
    return {f.key: f for f in status.build(**base)}


def test_a_healthy_endpoint_is_ok_on_every_fact():
    f = facts()
    assert {k: v.state for k, v in f.items()} == {"endpoint_connectivity": "ok", "wazuh_service": "ok", "indexer_connectivity": "ok",
                                                  "data_freshness": "ok", "assessment_state": "ok"}


def test_an_unreachable_indexer_does_not_change_the_endpoints_own_connectivity():
    f = facts(indexer=ConnectorState(connector="wazuh_indexer", state="unavailable", detail="timeout"))
    assert f["indexer_connectivity"].state == "critical" and f["endpoint_connectivity"].state == "ok" and f["wazuh_service"].state == "ok"


def test_a_stale_keepalive_is_not_connected_but_the_service_state_is_the_managers_word():
    f = facts(last_keepalive_at=NOW - timedelta(hours=3), agent_status="disconnected", last_seen_at=NOW - timedelta(hours=3))
    assert f["endpoint_connectivity"].state == "critical" and f["wazuh_service"].value == "Disconnected"
    assert f["data_freshness"].value == "Stale"


def test_never_assessed_and_old_assessments_are_not_shown_as_assessed():
    assert facts(last_assessed_at=None)["assessment_state"].value == "Not assessed"
    assert facts(last_assessed_at=NOW - timedelta(days=3))["assessment_state"].state == "warning"


def test_when_the_manager_does_not_answer_nothing_is_claimed_about_the_endpoint():
    f = facts(manager=ConnectorState(connector="wazuh_manager", state="unavailable", detail="down"), manager_answered=False, agent_status=None,
              last_keepalive_at=None)
    assert f["endpoint_connectivity"].state == "unknown" and f["wazuh_service"].state == "unknown" and "manager_connectivity" in f
