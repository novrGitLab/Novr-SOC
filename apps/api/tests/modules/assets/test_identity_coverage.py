"""Pure-logic tests for the NovrAgent identity hierarchy and the independent coverage states. No database, no network."""
import uuid
from datetime import datetime, timedelta, timezone

from app.assets.coverage import (GREENBONE_ASSESSMENT_MAX_AGE, TargetOutcome, combine, greenbone_agent_state, network_state, wazuh_state)
from app.assets.identity import Binding, Evidence, clone_suspected, decide, normalize_serial, normalize_uuid

A, B = uuid.uuid4(), uuid.uuid4()
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
HW = "4c4c4544-0042-3510-8051-b8c04f4d3233"
HW2 = "4c4c4544-0042-3510-8052-b8c04f4d3299"


def ev(kind, value, scope=""):
    return Evidence(kind, value, "test", scope)


def held(asset, kind, value, scope=""):
    return Binding(asset, kind, value, scope)


# ---------------------------------------------------------------- identity
def test_placeholder_and_malformed_uuids_are_not_identities():
    assert normalize_uuid("03000200-0400-0500-0006-000700080009") is None
    assert normalize_uuid("00000000-0000-0000-0000-000000000000") is None
    assert normalize_uuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF") is None
    assert normalize_uuid("not a uuid") is None
    assert normalize_uuid("{" + HW.upper() + "}") == HW
    assert normalize_serial("To Be Filled By O.E.M.") is None and normalize_serial("abc") is None and normalize_serial(" c02xk1 ") == "C02XK1"


def test_unusable_hardware_uuid_never_binds_a_device():
    d = decide([ev("hardware_uuid", "03000200-0400-0500-0006-000700080009")], [held(A, "hardware_uuid", "03000200-0400-0500-0006-000700080009")])
    assert d.action == "create"          # the placeholder was discarded, nothing matched


def test_same_device_changed_ip_and_hostname_matches_on_durable_identifier():
    d = decide([ev("hardware_uuid", HW), ev("ip", "10.1.1.9", "site1"), ev("hostname", "new-name")],
               [held(A, "hardware_uuid", HW), held(A, "ip", "10.1.1.5", "site1"), held(A, "hostname", "old-name")])
    assert d.action == "match" and d.asset_id == A


def test_reinstalled_wazuh_agent_new_id_keeps_the_asset_via_hardware_uuid():
    d = decide([ev("wazuh_agent", "042"), ev("hardware_uuid", HW)], [held(A, "wazuh_agent", "017"), held(A, "hardware_uuid", HW)])
    assert d.action == "match" and d.asset_id == A


def test_reinstalled_greenbone_agent_new_id_keeps_the_asset_via_novragent_device():
    dev = str(uuid.uuid4())
    d = decide([ev("greenbone_agent", "gb-new"), ev("novragent_device", dev)], [held(A, "greenbone_agent", "gb-old"), held(A, "novragent_device", dev)])
    assert d.action == "match" and d.asset_id == A


def test_ip_alone_never_merges():
    d = decide([ev("ip", "10.1.1.5", "site1")], [held(A, "ip", "10.1.1.5", "site1")])
    assert d.action == "unresolved" and d.candidates == (A,)


def test_hostname_alone_never_merges():
    d = decide([ev("hostname", "web01")], [held(A, "hostname", "web01"), held(B, "hostname", "web01")])
    assert d.action == "unresolved" and set(d.candidates) == {A, B}


def test_weak_match_with_new_strong_identifier_creates_a_new_asset_for_review():
    d = decide([ev("hardware_uuid", HW2), ev("hostname", "web01")], [held(A, "hostname", "web01"), held(A, "hardware_uuid", HW)])
    assert d.action == "create" and d.candidates == (A,)


def test_private_ip_reused_at_another_site_is_a_different_scope():
    d = decide([ev("ip", "10.0.0.5", "site2")], [held(A, "ip", "10.0.0.5", "site1")])
    assert d.action == "create"


def test_durable_identifiers_pointing_at_two_assets_conflict():
    d = decide([ev("hardware_uuid", HW), ev("serial", "C02XK1")], [held(A, "hardware_uuid", HW), held(B, "serial", "C02XK1")])
    assert d.action == "conflict" and set(d.candidates) == {A, B}


def test_asset_holding_a_different_durable_value_conflicts():
    d = decide([ev("hardware_uuid", HW), ev("serial", "AAAA1111")], [held(A, "hardware_uuid", HW), held(A, "serial", "BBBB2222")])
    assert d.action == "conflict"


def test_concurrent_clone_registration_is_a_conflict_not_a_merge():
    d = decide([ev("hardware_uuid", HW)], [held(A, "hardware_uuid", HW)], duplicate_durable_in_flight=True)
    assert d.action == "conflict"


def test_revoked_binding_is_ignored():
    d = decide([ev("wazuh_agent", "017")], [Binding(A, "wazuh_agent", "017", revoked=True)])
    assert d.action == "create"


def test_concurrent_wazuh_and_greenbone_with_proven_registration_do_not_duplicate():
    dev = str(uuid.uuid4())
    first = decide([ev("novragent_device", dev), ev("wazuh_agent", "042")], [], registration_proven=True)
    assert first.action == "create"
    second = decide([ev("novragent_device", dev), ev("greenbone_agent", "gb1")], [held(A, "novragent_device", dev), held(A, "wazuh_agent", "042")])
    assert second.action == "match" and second.asset_id == A


def test_component_id_without_proven_registration_does_not_create_or_merge_by_itself():
    d = decide([ev("greenbone_agent", "gb1"), ev("ip", "10.1.1.5", "s")], [held(A, "ip", "10.1.1.5", "s")])
    assert d.action == "create" and d.candidates == (A,)         # weak candidate is only flagged, never merged


def test_component_identity_with_different_durable_value_conflicts():
    d = decide([ev("wazuh_agent", "017"), ev("hardware_uuid", HW2)], [held(A, "wazuh_agent", "017"), held(A, "hardware_uuid", HW)])
    assert d.action == "conflict"


def test_clone_detection_flags_copied_image_with_same_hardware_uuid_new_nics():
    assert clone_suspected("web01", "web02", {"aa:aa:aa:aa:aa:01"}, {"bb:bb:bb:bb:bb:02"}, "hardware_uuid")
    assert not clone_suspected("web01", "web01", {"aa:aa:aa:aa:aa:01"}, {"bb:bb:bb:bb:bb:02"}, "hardware_uuid")      # same name: a NIC swap
    assert not clone_suspected("web01", "web02", {"aa:aa:aa:aa:aa:01"}, {"aa:aa:aa:aa:aa:01"}, "hardware_uuid")     # same NIC
    assert not clone_suspected("web01", "web02", {"aa"}, {"bb"}, "novragent_device")                                  # not a hardware identifier


# ---------------------------------------------------------------- coverage
def test_wazuh_states_follow_the_manager_status_and_keepalive():
    k = NOW - timedelta(minutes=2)
    assert wazuh_state(enrolled=False, now=NOW).state == "not_installed"
    assert wazuh_state(enrolled=False, install_requested=True, now=NOW).state == "enrollment_pending"
    assert wazuh_state(enrolled=True, api_status="never_connected", now=NOW).state == "enrollment_pending"
    assert wazuh_state(enrolled=True, api_status="disconnected", last_keepalive=k, now=NOW).state == "disconnected"
    assert wazuh_state(enrolled=True, api_status="active", last_keepalive=NOW - timedelta(hours=2), now=NOW).state == "stale"
    assert wazuh_state(enrolled=True, api_status="active", last_keepalive=None, now=NOW).state == "stale"
    assert wazuh_state(enrolled=True, api_status="active", last_keepalive=k, now=NOW).current
    assert wazuh_state(enrolled=True, revoked=True, api_status="active", last_keepalive=k, now=NOW).state == "revoked"
    assert wazuh_state(enrolled=False, supported=False, now=NOW).state == "unsupported"


def gb(**kw):
    base = dict(controller_configured=True, installed=True, registered=True, authorized=True, heartbeat_active=True,
                last_heartbeat=NOW, last_report_at=NOW - timedelta(hours=3), now=NOW)
    base.update(kw)
    return greenbone_agent_state(**base)


def test_greenbone_agent_progression_never_skips_evidence():
    assert gb(controller_configured=False).state == "no_controller"
    assert gb(installed=False, registered=False, authorized=False, last_report_at=None).state == "not_installed"
    assert gb(registered=False, authorized=False, last_report_at=None).state == "enrollment_pending"
    assert gb(authorized=False, last_report_at=None).state == "awaiting_authorization"
    assert gb(last_report_at=None).state == "assessment_pending"          # enrollment without an assessment is not coverage
    assert gb(last_report_at=None, last_report_failed=True).state == "failed"
    assert gb(heartbeat_active=False).state == "disconnected"
    assert gb(last_report_at=NOW - GREENBONE_ASSESSMENT_MAX_AGE - timedelta(minutes=1)).state == "stale"
    assert gb().current
    assert gb(supported_platform=False).state == "unsupported" and gb(revoked=True).state == "revoked"
    assert gb().vendor_maturity.startswith("technology_preview")


def test_network_scan_credits_only_targets_that_answered():
    out = [TargetOutcome("10.0.0.1", True, NOW - timedelta(days=1), 3), TargetOutcome("10.0.0.2", False)]
    assert network_state(in_scope=True, outcomes=[out[0]], now=NOW).current
    assert network_state(in_scope=True, outcomes=[out[1]], now=NOW).state == "unreachable"       # zero results from a silent host
    assert network_state(in_scope=True, outcomes=[], now=NOW).state == "overdue"
    assert network_state(in_scope=True, outcomes=[TargetOutcome("a", True, NOW - timedelta(days=90))], now=NOW).state == "overdue"
    assert network_state(in_scope=False, now=NOW).state == "not_in_scope"
    assert network_state(in_scope=True, route_available=False, now=NOW).state == "awaiting_route"


def test_overall_coverage_combines_dimensions_without_substitution():
    w_ok = wazuh_state(enrolled=True, api_status="active", last_keepalive=NOW, now=NOW)
    w_none = wazuh_state(enrolled=False, now=NOW)
    g_ok, g_down = gb(), gb(heartbeat_active=False)
    n_ok = network_state(in_scope=True, outcomes=[TargetOutcome("a", True, NOW, 1)], now=NOW)
    assert combine(w_ok, g_ok, n_ok).overall == "full"
    c = combine(w_ok, g_down, n_ok)
    assert c.overall == "attention" and c.missing == ("greenbone_agent",)        # healthy Wazuh + disconnected Greenbone is not full
    c2 = combine(w_none, g_ok, n_ok)
    assert c2.overall == "partial" and c2.missing == ("wazuh",)
    c3 = combine(w_none, gb(installed=False, registered=False, authorized=False, last_report_at=None), n_ok)
    assert c3.overall == "partial" and set(c3.missing) == {"wazuh", "greenbone_agent"}   # a network scan is not an endpoint agent
    assert combine(w_none, gb(controller_configured=False), network_state(in_scope=False, now=NOW)).overall == "none"
    assert combine(w_ok, g_ok, network_state(in_scope=False, now=NOW), require_network=True).missing == ("network",)
