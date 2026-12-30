"""Background jobs worker (Server 2, next to the API; consolidation).

  python -m app.jobs            loop (every NOVRSOC_JOBS_INTERVAL_SECONDS, default 60)
  python -m app.jobs --once     one cycle and exit

Per cycle, for every active organization, in its own transaction and organization context (RLS applies):
  * SLA escalation: open cases at risk or breached are marked once and the policy's role is notified;
  * VMS schedules: due, enabled schedules create scan jobs ONLY where scanning is enabled (disabled by default);
  * CNII schedules: due checks are recorded honestly (no probe is configured: `not_run` with the reason);
  * SOAR approvals: expired approvals expire their step and settle the run;
  * asset links: stored alerts and VMS findings without a canonical asset are reconciled (bounded per cycle);
  * asset sync: every 15 minutes (Settings.effective_asset_sync_minutes), the
    organization's agents and their vulnerability inventory are read (read-only) from the agent data source and reconciled into the canonical inventory
    shared with VMS. Each organization syncs in its OWN transaction; a failure is recorded as that organization's failed
    sync run (visible on its onboarding page) and never affects another organization.
  * SOAR orchestration (app.soar.automation; off unless the organization's automation policy is on): new alerts open
    or join automation cases and start approved automatic playbooks. A consequential step is dispatched to the
    NovrSOAR bridge only under the organization's pre-authorization policy (otherwise it waits for a person); the
    bridge applies its own tenant authorization, target guards and live-execution switch.
It never contacts a scanner, and runs as the API's database role.
A heartbeat in platform_heartbeats lets Platform Health show whether it is running.
"""
from __future__ import annotations

import logging
import os
import signal
import socket
import sys
import time
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.core.config import Settings
from app.db import session as db_session

log = logging.getLogger("novrsoc.jobs")


def _expire_approvals(conn, settings: Settings) -> int:
    """Expire undecided approvals, then resume each run: its later steps (verification and report) still run in order."""
    from app.modules.soar import _step, advance_run
    rows = conn.execute(text("""SELECT a.step_id, s.run_id FROM novrsoc.soar_approvals a JOIN novrsoc.soar_steps s ON s.id = a.step_id
                                WHERE a.decision IS NULL AND a.expires_at <= now() AND s.state = 'awaiting_approval'
                                FOR UPDATE OF s SKIP LOCKED""")).all()
    for r in rows:
        _step(conn, r.step_id, "expired", "The approval expired before a decision")
    for run_id in dict.fromkeys(r.run_id for r in rows):
        advance_run(conn, settings, run_id)
    return len(rows)


def run_cycle(engine: Engine, settings: Settings) -> dict:
    from app.modules.cnii import run_due_checks
    from app.modules.secops import escalate
    from app.modules.vms import run_due_schedules
    from app.assets.reconcile import link_unlinked
    totals = {"orgs": 0, "escalated": 0, "scan_jobs": 0, "cnii_checks": 0, "approvals_expired": 0, "assets_linked": 0, "errors": 0,
              "asset_syncs": 0, "asset_sync_errors": 0, "soar_alerts": 0, "soar_cases": 0, "soar_runs": 0, "soar_errors": 0}
    with engine.connect() as c:
        orgs = [r[0] for r in c.execute(text("SELECT * FROM novrsoc.jobs_org_ids()"))]
    for org in orgs:
        try:
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
                totals["escalated"] += escalate(conn, "jobs-worker").escalated
                totals["scan_jobs"] += run_due_schedules(conn, settings)
                totals["cnii_checks"] += run_due_checks(conn)
                totals["approvals_expired"] += _expire_approvals(conn, settings)
                totals["assets_linked"] += link_unlinked(conn)
                conn.execute(text("DELETE FROM novrsoc.user_presence WHERE last_seen_at < now() - interval '30 days'"))
            totals["orgs"] += 1
        except Exception:  # one organization's failure never stops the others
            totals["errors"] += 1
            log.exception("jobs cycle failed for an organization")
        sync_assets_if_due(engine, settings, org, totals)
        orchestrate(engine, settings, org, totals)
        enrich_cves(engine, settings, org, totals)
        maintain_cti_org(engine, org, totals)
        correlate_kev(engine, settings, org, totals)
        retention_dry_run(engine, settings, org, totals)
        maintain_vlm(engine, settings, org, totals)
        maintain_reporting(engine, settings, org, totals)
        maintain_networks(engine, settings, org, totals)
    maintain_cti(engine, totals)
    return totals


def maintain_cti(engine: Engine, totals: dict) -> None:
    """Public intelligence is global: each enabled, permitted source that is due runs once per cycle (own transaction; one failure stays local).
    A source is disabled by default, so a fresh installation imports nothing until an operator enables it."""
    from app.cti import feeds, runner
    adapters = {"nvd": lambda: runner.nvd_produce(runner.live_get), "cve_program": lambda: runner.cve_program_produce(runner.live_get, runner.live_download),
                "mitre_attack": lambda: feeds.attack_produce(runner.live_get), "infoblox": lambda: feeds.infoblox_produce(runner.live_get, feeds.live_text),
                "invictus_ir": lambda: feeds.invictus_produce(runner.live_get, feeds.live_text), "carpathian": lambda: feeds.carpathian_produce(runner.live_get, feeds.live_text)}
    totals.setdefault("cti_runs", 0)
    try:
        with engine.connect() as c:
            due = [r[0] for r in c.execute(text("""SELECT key FROM novrsoc.cti_sources WHERE enabled AND rights = 'permitted' AND key = ANY(:k)
                                                    AND (next_run_at IS NULL OR next_run_at <= now())"""), {"k": list(adapters)})]
    except Exception:  # noqa: BLE001
        log.exception("CTI due-source lookup failed")
        totals["errors"] += 1
        return
    for key in due:
        try:
            runner.run_source(engine, key, adapters[key]())
            totals["cti_runs"] += 1
        except Exception:  # noqa: BLE001  run_source records its own failures; this only guards the cycle
            log.exception("CTI source %s crashed", key)
            totals["errors"] += 1


def maintain_cti_org(engine: Engine, org, totals: dict) -> None:
    """Per organization: import findings of completed assessments, refresh exposure priorities, queue watch notifications (inbox only; own transaction)."""
    from app.cti import exposure, reporting, workflow
    totals.setdefault("cti_exposure_observations", 0)
    totals.setdefault("cti_notifications", 0)
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            totals["cti_exposure_observations"] += exposure.sync_assessments(conn)
            totals["cti_notifications"] += workflow.dispatch(conn)
            totals["cti_reports"] = totals.get("cti_reports", 0) + sum(reporting.maintain(conn).values())
    except Exception:  # noqa: BLE001
        log.exception("CTI exposure maintenance failed for one organization")
        totals["errors"] += 1


def enrich_cves(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """CISA KEV + FIRST EPSS for the organization's open findings, when due (own transaction; failures stay local)."""
    from app.insights import cti, feeds
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            if settings.ti_cve_sync_hours <= 0:
                return
            # The source catalogue decides: a disabled cisa_kev_epss row stops the sync; a retry request runs it now.
            src = conn.execute(text("SELECT enabled, retry_requested_at FROM novrsoc.ti_sources WHERE name = :n"), {"n": feeds.SOURCE}).first()
            if src is not None and not src.enabled:
                return
            if (src is not None and src.retry_requested_at is not None) or feeds.due(conn, settings):
                cti.ensure_source(conn, org, feeds.SOURCE, provider="cisa_kev_epss", kind="cves", runner="jobs_worker",
                                  registered_by="jobs worker (NOVRSOC_TI_CVE_SYNC_HOURS)")
                r = feeds.sync_org(conn, settings, org)
                cti.record_success(conn, feeds.SOURCE)
                totals["cve_enriched"] = totals.get("cve_enriched", 0) + r["stored"]
    except Exception as e:
        totals["cve_sync_errors"] = totals.get("cve_sync_errors", 0) + 1
        log.exception("CVE enrichment failed for an organization")
        try:                                       # the failed attempt is history and health too (own transaction)
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
                cti.ensure_source(conn, org, feeds.SOURCE, provider="cisa_kev_epss", kind="cves", runner="jobs_worker",
                                  registered_by="jobs worker (NOVRSOC_TI_CVE_SYNC_HOURS)")
                cti.record_failure(conn, org, feeds.SOURCE, collection="cve-enrichment", error_code="sync_failed",
                                   error=f"{type(e).__name__}: {e}")
        except Exception:
            log.exception("recording the CVE enrichment failure failed")


def correlate_kev(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """Relate the organization's known-exploited CVEs (CISA KEV) to its recent alerts. Evidence only: it opens no alert and no
    case and triggers no response. Off unless NOVRSOC_TI_KEV_CORRELATION_MINUTES is above 0. Own transaction; a failure stays
    local to the organization."""
    from datetime import timedelta
    from app.insights import kev
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            if kev.due(conn, settings.ti_kev_correlation_minutes):
                r = kev.correlate(conn, org, since=datetime.now(timezone.utc) - timedelta(days=settings.ti_kev_lookback_days))
                totals["kev_matches"] = totals.get("kev_matches", 0) + r["new_matches"]
    except Exception:
        totals["kev_errors"] = totals.get("kev_errors", 0) + 1
        log.exception("KEV correlation failed for an organization")


def maintain_vlm(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """VLM upkeep for one organization, in its own transaction: end risk acceptances that reached their expiry (the finding is open
    again), and, when formula 2.0 is enabled (NOVRSOC_VLM_RISK_V2), explain (never rewrite) the next batch of open findings and advance a running risk run."""
    from app.vlm import remediation as vlm_rem, scoring as vlm_scoring
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            totals["acceptances_expired"] = totals.get("acceptances_expired", 0) + vlm_rem.expire_acceptances(conn)
            if settings.vlm_risk_v2:
                totals["risk_explained"] = totals.get("risk_explained", 0) + vlm_scoring.refresh_stale_batch(conn, 500)
            # A person-started risk run advances one batch per cycle (resumable; the run itself is the control).
            running = conn.execute(text("SELECT id FROM novrsoc.vlm_risk_runs WHERE state = 'running' LIMIT 1")).first()
            if running:
                from app.vlm import risk_migration
                totals["risk_run_scanned"] = totals.get("risk_run_scanned", 0) + risk_migration.step(conn, running.id)["scanned"]
    except Exception:
        totals["vlm_errors"] = totals.get("vlm_errors", 0) + 1
        log.exception("VLM upkeep failed for an organization")


def maintain_networks(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """Private network upkeep for one organization, in its own transaction: record connectors that stopped reporting, and finish the peer
    cleanup of revoked connectors whose removal failed earlier."""
    from app.modules.private_networks import service as networks
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            totals["connectors_offline"] = totals.get("connectors_offline", 0) + networks.sweep_offline(conn, settings)
            if conn.execute(text("SELECT 1 FROM novrsoc.network_connectors WHERE status = 'revoked' AND NOT overlay_cleaned LIMIT 1")).first():
                totals["peers_cleaned"] = totals.get("peers_cleaned", 0) + networks.retry_cleanups(conn, settings)
            from app.modules.private_networks import discovery as net_discovery
            totals["discovery_runs_failed"] = totals.get("discovery_runs_failed", 0) + net_discovery.sweep_runs(conn)
            auto = net_discovery.auto_cycle(conn, networks.stale_seconds(settings))
            totals["discovery_runs_started"] = totals.get("discovery_runs_started", 0) + auto["started"]
            totals["discovered_assets_added"] = totals.get("discovered_assets_added", 0) + auto["adopted"]
            h = networks.refresh_health(conn, settings)
            totals["network_peers_checked"] = totals.get("network_peers_checked", 0) + h["peers_checked"]
            totals["network_sync_errors"] = totals.get("network_sync_errors", 0) + h["sync_errors"]
    except Exception:
        totals["network_errors"] = totals.get("network_errors", 0) + 1
        log.exception("private network upkeep failed for an organization")


def maintain_reporting(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """Reporting upkeep for one organization, each part in its own transaction so one failure never blocks the others: record today's posture
    snapshot, run due report schedules, then deliver pending notifications (with retries)."""
    from app import analytics as vlm_analytics, reporting
    from app.auth.deps import Principal  # noqa: F401
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            org_row = conn.execute(text("SELECT slug, name FROM novrsoc.organizations WHERE id = :o"), {"o": org}).one()
            from app.authz.catalog import permissions_for
            from app.authz.org_resolution import Membership
            home = Membership(org_id=org, org_slug=str(org_row.slug), org_name=org_row.name, role="super_admin", access_scope="home")
            p = Principal(user_id=org, email="posture-snapshot@system", display_name="System", role="super_admin", home=home, memberships=[home], org_id=org,
                          cross_org=False, permissions=permissions_for("super_admin"))
            totals["posture_snapshots"] = totals.get("posture_snapshots", 0) + int(vlm_analytics.snapshot_posture(conn, p))
    except Exception:
        totals["reporting_errors"] = totals.get("reporting_errors", 0) + 1
        log.exception("posture snapshot failed for an organization")
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            totals["report_schedules_run"] = totals.get("report_schedules_run", 0) + reporting.run_due(conn, settings)
            d = reporting.deliver_pending(conn, settings)
            totals["report_deliveries_sent"] = totals.get("report_deliveries_sent", 0) + d["sent"]
            totals["report_deliveries_failed"] = totals.get("report_deliveries_failed", 0) + d["failed"]
    except Exception:
        totals["reporting_errors"] = totals.get("reporting_errors", 0) + 1
        log.exception("report scheduling failed for an organization")


def retention_dry_run(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """Scheduled NON-destructive retention dry run for one organization, in its own transaction. Nothing is deleted: it
    counts what would be eligible and records the result. Disabled (no work, no record) while every period is 0. A failure
    is recorded with a fixed code in a second transaction and never stops the cycle."""
    from app.insights import retention
    if not retention.configured(settings):
        return
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            if retention.due(conn, settings):
                retention.run_dry_run(conn, settings, org)
                totals["retention_dry_runs"] = totals.get("retention_dry_runs", 0) + 1
    except Exception as exc:
        totals["retention_errors"] = totals.get("retention_errors", 0) + 1
        log.exception("retention dry run failed for an organization")
        try:
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
                retention.record_failure(conn, settings, org, retention.error_code(exc))
        except Exception:
            log.exception("could not record the retention dry-run failure")


def orchestrate(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """NovrSOAR policy-driven orchestration for one organization, in its OWN transaction (after the asset links of this
    cycle, so new alerts carry their canonical asset). Off unless the organization switched it on."""
    from app.protection import email_cases, email_investigations
    from app.soar import automation
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            # Email Security: qualifying events (high/critical, new) become canonical alerts first, so the engine
            # below decides their case in this same cycle.
            c = email_investigations.correlate(conn, org)
            totals["email_correlated"] = totals.get("email_correlated", 0) + c["correlated"]
            e = email_cases.promote(conn, org)
            totals["email_promoted"] = totals.get("email_promoted", 0) + e["promoted"]
            totals["email_promotion_failed"] = totals.get("email_promotion_failed", 0) + e["failed"]
            r = automation.process(conn, settings, org)
        totals["soar_alerts"] += r["alerts"]
        totals["soar_cases"] += r["cases"]
        totals["soar_runs"] += r["runs"]
        totals["soar_errors"] += r["failed"]
    except Exception:
        totals["soar_errors"] += 1
        log.exception("SOAR automation failed for an organization")


def _sync_due(conn, settings: Settings) -> bool:
    from app.modules.onboarding import asset_sync_status
    st = asset_sync_status(conn, settings)
    return st.next_due_at is not None and st.next_due_at <= datetime.now(timezone.utc)


def sync_assets_if_due(engine: Engine, settings: Settings, org, totals: dict) -> None:
    """The scheduled agent -> inventory sync of ONE organization, isolated from every other organization."""
    from app.connectors import registry
    from app.modules.assets import sync_wazuh
    from app.modules.endpoints import org_scope
    if registry.wazuh(settings) is None:
        return
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
            if not org_scope(conn, org, settings.collection_groups).wazuh_agent_groups or not _sync_due(conn, settings):
                return
            r = sync_wazuh(conn, settings, org, "scheduled sync")
            conn.execute(text("UPDATE novrsoc.collectors SET last_run_at = now(), last_outcome = :o WHERE kind = 'wazuh_sync'"), {"o": r.outcome})
            totals["asset_syncs"] += 1
            totals["asset_sync_errors"] += r.outcome != "completed"
    except Exception as e:  # recorded for THIS organization only; the next organization still syncs
        totals["asset_sync_errors"] += 1
        log.exception("scheduled asset sync failed for an organization")
        try:
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
                conn.execute(text("""INSERT INTO novrsoc.asset_sync_runs (org_id, source, source_state, finished_at, outcome, detail, requested_label)
                                     VALUES (:o, 'wazuh', 'error', now(), 'failed', :d, 'scheduled sync')"""),
                             {"o": org, "d": f"The scheduled sync failed ({type(e).__name__}); it is retried at the next interval."})
        except Exception:
            log.exception("could not record the failed asset sync")


def heartbeat(engine: Engine, instance: str, totals: dict) -> None:
    state = "ok" if not totals.get("errors") else "degraded"
    detail = ", ".join(f"{k} {v}" for k, v in totals.items())
    with engine.begin() as conn:
        conn.execute(text("SELECT novrsoc.platform_heartbeat('jobs_worker', :i, :s, :d)"), {"i": instance, "s": state, "d": detail[:500]})


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","event":"%(message)s"}')
    settings = Settings()  # type: ignore[call-arg]
    engine = db_session.init_engine(settings.database_url.get_secret_value())
    instance = f"{socket.gethostname()[:40]}:{os.getpid()}"
    interval = max(15, int(os.environ.get("NOVRSOC_JOBS_INTERVAL_SECONDS", "60")))
    stopping = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stopping.__setitem__("flag", True))
    while True:
        try:
            totals = run_cycle(engine, settings)
            heartbeat(engine, instance, totals)
            log.info("jobs cycle %s", totals)
        except Exception:
            log.exception("jobs cycle failed")
        if "--once" in argv or stopping["flag"]:
            return 0
        for _ in range(interval):
            if stopping["flag"]:
                return 0
            time.sleep(1)


if __name__ == "__main__":
    raise SystemExit(main())
