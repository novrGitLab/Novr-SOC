"""Source-scoped finding lifecycle: what a source says now, and who may close a finding.

Rules (deterministic, no model involved; tested in tests/modules/vms/test_unified_findings.py):
  1. A finding belongs to ONE source. Only that source's successful assessment of the asset can say "no longer detected".
  2. A source that could not assess the asset (agent disconnected, scan failed or did not reach the host, index unavailable) changes
     nothing except marking the finding `not_assessed`: silence is never evidence.
  3. Wazuh: an asset assessed by a COMPLETE snapshot that no longer lists a finding moves it to `not_detected`. A finding an operator
     already marked fixed_pending_verification is verified by that first confirmation. An open / acknowledged / in_progress / reopened
     finding is verified only after two consecutive successful assessments at least RECHECK_MINUTES apart (one snapshot is never enough).
  4. Scanners (Greenbone): a completed scan that reached the host and did not report the finding marks it `not_detected`; it is closed
     only through fixed_pending_verification by the existing scan verification, never automatically.
  5. Another source never closes a finding: queries below are always filtered by `source`.
  6. A finding seen again by its source is `detected`, and reopened when it had been verified or marked fixed.
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

RECHECK_MINUTES = 10
OPEN_STATES = ("open", "acknowledged", "in_progress", "reopened")
TERMINAL = ("verified", "risk_accepted", "false_positive")


def _mark_not_assessed(conn: Connection, assessed_asset_ids: list, all_wazuh_asset_ids: list) -> int:
    """Findings of Wazuh assets whose agent was not active/listed become `not_assessed` (a label only; nothing closes)."""
    return conn.execute(text("""
        UPDATE novrsoc.vms_findings SET detection_state = 'not_assessed'
        WHERE source = 'wazuh_agent' AND asset_id = ANY(:all) AND NOT (asset_id = ANY(:a)) AND detection_state = 'detected'
          AND status NOT IN ('verified', 'risk_accepted', 'false_positive')"""),
        {"all": all_wazuh_asset_ids, "a": assessed_asset_ids or []}).rowcount


def wazuh_reassessed(conn: Connection, assessed_asset_ids: list, all_wazuh_asset_ids: list, reported: int) -> dict[str, int]:
    """Apply one COMPLETE Wazuh snapshot. `assessed_asset_ids` are the assets whose agent was active and listed by the manager;
    findings of the other Wazuh assets become `not_assessed`. Findings this snapshot re-observed already carry last_seen_at = now()
    (the transaction time) and are left alone. Returns counts for the sync detail."""
    out = {"not_detected": 0, "verified": 0, "not_assessed": 0, "skipped": 0}
    if reported == 0:
        # A snapshot with nothing in it while findings exist is indistinguishable from an empty or rebuilt index: do not infer
        # that every vulnerability was fixed. The next snapshot that contains data resumes the lifecycle.
        n = conn.execute(text("""SELECT count(*) FROM novrsoc.vms_findings WHERE source = 'wazuh_agent'
                                 AND status NOT IN ('verified', 'risk_accepted', 'false_positive')""")).scalar()
        if n:
            out["skipped"] = int(n)
            out["not_assessed"] = _mark_not_assessed(conn, assessed_asset_ids, all_wazuh_asset_ids)
            return out
    if assessed_asset_ids:
        out["not_detected"] = conn.execute(text("""
            UPDATE novrsoc.vms_findings SET missed_observations = missed_observations + 1, detection_state = 'not_detected',
                   not_detected_since = coalesce(not_detected_since, now()), last_assessed_at = now()
            WHERE source = 'wazuh_agent' AND asset_id = ANY(:a) AND last_seen_at < now()
              AND status NOT IN ('verified', 'risk_accepted', 'false_positive')"""), {"a": assessed_asset_ids}).rowcount
        ids = [r.id for r in conn.execute(text(f"""
            UPDATE novrsoc.vms_findings SET status = 'verified', resolution_basis = 'source_reassessment', resolved_at = now()
            WHERE source = 'wazuh_agent' AND asset_id = ANY(:a) AND detection_state = 'not_detected' AND last_seen_at < now()
              AND ((status = 'fixed_pending_verification' AND missed_observations >= 1)
                   OR (status = ANY(:open) AND missed_observations >= 2
                       AND not_detected_since <= now() - make_interval(mins => {RECHECK_MINUTES})))
            RETURNING id"""), {"a": assessed_asset_ids, "open": list(OPEN_STATES)})]  # nosec B608  # RECHECK_MINUTES is a module constant
        out["verified"] = len(ids)
        if ids:
            conn.execute(text("""UPDATE novrsoc.vms_remediation_tasks SET status = 'done', updated_at = now()
                                 WHERE finding_id = ANY(:f) AND status <> 'done'"""), {"f": ids})
    out["not_assessed"] = _mark_not_assessed(conn, assessed_asset_ids, all_wazuh_asset_ids)
    return out


def scan_covered(conn: Connection, activity: str, hosts: list[str], job_id) -> int:
    """A scan of `activity` completed against these hosts: findings of the same source that it did not report are `not_detected`.
    Status is NOT changed (scan verification needs an operator's fixed_pending_verification first)."""
    return conn.execute(text("""
        UPDATE novrsoc.vms_findings SET detection_state = 'not_detected', not_detected_since = coalesce(not_detected_since, now()),
               last_assessed_at = now(), missed_observations = missed_observations + 1
        WHERE source = :activity AND host = ANY(:h) AND last_job_id IS DISTINCT FROM :j
          AND status NOT IN ('verified', 'risk_accepted', 'false_positive')"""), {"activity": activity, "h": hosts, "j": job_id}).rowcount
