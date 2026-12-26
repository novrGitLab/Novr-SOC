"""Connector worker: scheduled collection from vendor APIs and live protection checks, OUTSIDE the API and jobs worker.

  python -m app.connectors.worker            loop (compose service connector-worker)
  python -m app.connectors.worker --once     one cycle and exit

It is the ONLY process that holds the provider secrets (NOVRSOC_M365_CLIENT_SECRET_FILE,
NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE) and the only one with egress to the providers, RDAP, crt.sh and DoH. Per cycle,
for every active organization, in that organization's own transaction (RLS):
  * API connectors (Microsoft Graph, Google Workspace) due for collection: verify on first use, collect since the
    cursor, store email_events (idempotent), advance the cursor ONLY after the events are stored;
  * Brand Protection: each active domain watch subject due (NOVRSOC_PROTECTION_INTERVAL_HOURS) gets a monitoring run;
  * Email Security: each registered email domain due gets an SPF/DKIM/DMARC/MX check (needs NOVRSOC_DOH_URL).
A failure is recorded on its connector / run and never stops the other organizations. A heartbeat is written.
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import time
from datetime import timedelta

from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.connectors import email_providers as ep
from app.core.config import Settings, get_settings
from app.db import session as db_session
from app.protection import live, ops

log = logging.getLogger("novrsoc.connectors.worker")
_stop = False


def _collect(conn, settings: Settings, org, c, totals: dict) -> None:
    conn.execute(text("UPDATE novrsoc.integration_connectors SET last_attempt_at = now() WHERE id = :i"), {"i": c.id})
    try:
        if c.status == "pending_consent" or c.auth_state != "authenticated":
            ep.verify(settings, c.provider, c.external_tenant_id)
            conn.execute(text("""UPDATE novrsoc.integration_connectors SET status = 'connected', auth_state = 'authenticated', last_error = ''
                                 WHERE id = :i"""), {"i": c.id})
        events, cursor, fetched = ep.sync(settings, c.provider, c.external_tenant_id, (c.cursor or {}).get("since"))
        new = ops.store_email_events(conn, org, c, events)
        conn.execute(text("""UPDATE novrsoc.integration_connectors SET status = 'connected', auth_state = 'authenticated', last_error = '',
                             last_success_at = now(), records_received = records_received + :n,
                             cursor = jsonb_set(cursor, '{since}', to_jsonb(CAST(:c AS text))) WHERE id = :i"""),
                     {"n": new, "c": cursor, "i": c.id})
        totals["events"] += new
        log.info("connector collected provider=%s fetched=%s new=%s", c.provider, fetched, new)
    except ep.ConnectorNotConfigured as e:
        conn.execute(text("UPDATE novrsoc.integration_connectors SET last_error = :e WHERE id = :i"), {"e": str(e)[:500], "i": c.id})
    except (ep.ConnectorAuthError, ep.ConnectorPermissionError) as e:
        conn.execute(text("""UPDATE novrsoc.integration_connectors SET status = 'error', auth_state = 'refused', last_error = :e
                             WHERE id = :i"""), {"e": str(e)[:500], "i": c.id})
        totals["errors"] += 1
    except Exception as e:
        conn.execute(text("UPDATE novrsoc.integration_connectors SET last_error = :e WHERE id = :i"),
                     {"e": f"collection failed ({type(e).__name__})", "i": c.id})
        totals["errors"] += 1
        log.exception("connector collection failed")


def run_cycle(engine: Engine, settings: Settings) -> dict:
    totals = {"orgs": 0, "events": 0, "brand_runs": 0, "domain_checks": 0, "errors": 0}
    with engine.connect() as c:
        orgs = [r[0] for r in c.execute(text("SELECT * FROM novrsoc.jobs_org_ids()"))]
    every = timedelta(minutes=settings.connector_interval_minutes)
    daily = timedelta(hours=settings.protection_interval_hours)
    for org in orgs:
        totals["orgs"] += 1
        try:
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
                due = conn.execute(text("""SELECT * FROM novrsoc.integration_connectors WHERE disconnected_at IS NULL
                                           AND provider IN ('microsoft_graph', 'google_workspace')
                                           AND (last_attempt_at IS NULL OR last_attempt_at < now() - :e)"""), {"e": every}).all()
                for c in due:
                    with conn.begin_nested():
                        _collect(conn, settings, org, c, totals)
                if settings.brand_resolver != "unconfigured":
                    subjects = conn.execute(text("""SELECT s.* FROM novrsoc.brand_watch_subjects s WHERE s.active AND s.type = 'domain'
                        AND NOT EXISTS (SELECT 1 FROM novrsoc.brand_monitoring_runs r WHERE r.subject_id = s.id
                                        AND r.started_at > now() - :d) LIMIT 5"""), {"d": daily}).all()
                    for s in subjects:
                        try:
                            with conn.begin_nested():
                                outcome, new, source, results = ops.monitor(conn, settings, org, s)
                                ops.record_run(conn, org, s.id, source, outcome, new, results)
                                totals["brand_runs"] += 1
                        except Exception:
                            totals["errors"] += 1
                            log.exception("brand monitoring failed")
                if settings.doh_url:
                    domains = conn.execute(text("""SELECT * FROM novrsoc.email_domains WHERE auth_checked_at IS NULL
                                                   OR auth_checked_at < now() - :d LIMIT 10"""), {"d": daily}).all()
                    for d in domains:
                        try:
                            with conn.begin_nested():
                                ops.check_email_domain(conn, settings, d)
                                totals["domain_checks"] += 1
                        except live.LookupFailed as e:
                            log.warning("domain check failed: %s", e)
        except Exception:
            totals["errors"] += 1
            log.exception("connector cycle failed for an organization")
    return totals


def heartbeat(engine: Engine, instance: str, totals: dict) -> None:
    state = "ok" if not totals["errors"] else "degraded"
    detail = (f"orgs {totals['orgs']}, email events {totals['events']}, brand runs {totals['brand_runs']}, "
              f"domain checks {totals['domain_checks']}, errors {totals['errors']}")
    with engine.begin() as conn:
        conn.execute(text("SELECT novrsoc.platform_heartbeat('connector_worker', :i, :s, :d)"), {"i": instance, "s": state, "d": detail[:500]})


def main(argv=None) -> int:
    global _stop
    ap = argparse.ArgumentParser(prog="python -m app.connectors.worker")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=os.environ.get("NOVRSOC_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    engine = db_session.init_engine(settings.database_url.get_secret_value())
    instance = socket.gethostname()

    def _sig(*_):
        global _stop
        _stop = True
    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    while True:
        totals = run_cycle(engine, settings)
        try:
            heartbeat(engine, instance, totals)
        except Exception:
            log.exception("heartbeat failed")
        if args.once or _stop:
            return 0
        for _ in range(60):
            if _stop:
                return 0
            time.sleep(1)


if __name__ == "__main__":
    raise SystemExit(main())
