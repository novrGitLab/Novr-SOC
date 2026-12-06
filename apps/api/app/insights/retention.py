"""Threat-intelligence indicator and AI usage retention: DRY RUN ONLY.

Nothing is deleted or archived by this module. The retention period is a management decision (DEC-12) and
the destructive path does not exist yet. `plan()` reports what a future purge would affect, so the decision can be made
on real numbers. The setting `retention_apply_enabled` is read and refused here: enabling it has no effect until the
purge is implemented and approved.

Scheduling: the jobs worker calls `run_if_due()` for each organization. It runs only while at least one retention period
is above 0 (0 = disabled = no run), at most once per `retention_dry_run_interval_hours` (a failed run is retried after one
hour), counts eligible rows by category, and records one row in `novrsoc.retention_dry_runs` (migration 0028). A failed run
records a fixed error code, never an exception message. Reading the history is `latest()` / `history()`.
"""
from __future__ import annotations

import time
import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError

from app.nhai import usage


class RetentionNotApproved(RuntimeError):
    """Raised when destructive retention is requested. DEC-12 must be approved and the purge implemented first."""


def plan(conn: Connection, retention_days: int) -> dict:
    """Counts of indicators whose validity ended more than `retention_days` ago, and how many of them have matches.

    Read-only. RLS limits the counts to the current organization.
    """
    if retention_days <= 0:
        return {"enabled": False, "candidates": 0, "with_matches": 0, "deleted": 0}
    row = conn.execute(text("""
        SELECT count(*) AS candidates,
               count(*) FILTER (WHERE EXISTS (SELECT 1 FROM novrsoc.ti_matches m WHERE m.indicator_id = i.id)) AS with_matches
        FROM novrsoc.ti_indicators i
        WHERE i.valid_until IS NOT NULL AND i.valid_until < now() - make_interval(days => :d)"""),
        {"d": retention_days}).one()
    return {"enabled": True, "candidates": int(row.candidates), "with_matches": int(row.with_matches), "deleted": 0}


def apply(retention_days: int, retention_apply_enabled: bool) -> None:
    """Destructive retention is not available in this release. Always raises."""
    raise RetentionNotApproved(
        "Indicator purge is not implemented: DEC-12 (retention periods) must be approved first. "
        f"Requested retention_days={retention_days}, retention_apply_enabled={retention_apply_enabled}.")


FAILURE_RETRY_HOURS = 1


def configured(settings) -> bool:
    """False when every retention period is 0: the scheduled dry run is then disabled and records nothing."""
    return settings.retention_indicators_days > 0 or settings.retention_ai_usage_days > 0


def due(conn: Connection, settings) -> bool:
    if not configured(settings):
        return False
    last = conn.execute(text("SELECT status, ran_at FROM novrsoc.retention_dry_runs ORDER BY ran_at DESC LIMIT 1")).first()
    if last is None:
        return True
    hours = FAILURE_RETRY_HOURS if last.status == "failed" else settings.retention_dry_run_interval_hours
    return bool(conn.execute(text("SELECT :t < now() - make_interval(hours => :h)"), {"t": last.ran_at, "h": hours}).scalar())


def run_dry_run(conn: Connection, settings, org_id: uuid.UUID) -> dict:
    """Count eligible rows by category and record the result. Read-only against the data; writes one history row."""
    started = time.monotonic()
    ind = plan(conn, settings.retention_indicators_days)
    ai = usage.retention_plan(conn, settings.retention_ai_usage_days)
    result = {"status": "succeeded", "indicator_candidates": ind["candidates"], "indicator_with_matches": ind["with_matches"],
              "ai_usage_candidates": ai["candidates"]}
    conn.execute(text("""INSERT INTO novrsoc.retention_dry_runs
        (org_id, status, indicators_days, ai_usage_days, indicator_candidates, indicator_with_matches, ai_usage_candidates, duration_ms)
        VALUES (:o, 'succeeded', :id, :ad, :ic, :im, :ac, :ms)"""),
        {"o": org_id, "id": settings.retention_indicators_days, "ad": settings.retention_ai_usage_days, "ic": ind["candidates"],
         "im": ind["with_matches"], "ac": ai["candidates"], "ms": int((time.monotonic() - started) * 1000)})
    return result


def error_code(exc: BaseException) -> str:
    """A fixed code for the history. Never the exception text, which can carry data."""
    return "database_error" if isinstance(exc, SQLAlchemyError) else "unexpected_error"


def record_failure(conn: Connection, settings, org_id: uuid.UUID, code: str) -> None:
    conn.execute(text("""INSERT INTO novrsoc.retention_dry_runs (org_id, status, indicators_days, ai_usage_days, error_code)
                         VALUES (:o, 'failed', :id, :ad, :c)"""),
                 {"o": org_id, "id": settings.retention_indicators_days, "ad": settings.retention_ai_usage_days, "c": code})


def history(conn: Connection, limit: int = 10) -> list:
    return conn.execute(text("""SELECT id, ran_at, status, indicators_days, ai_usage_days, indicator_candidates, indicator_with_matches,
                                       ai_usage_candidates, duration_ms, error_code
                                  FROM novrsoc.retention_dry_runs ORDER BY ran_at DESC LIMIT :n"""), {"n": limit}).all()
