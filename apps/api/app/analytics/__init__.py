"""Analytics aggregations. Pure read queries over the caller's organization (row-level security does the tenant isolation); every window is
bounded (1 to 366 days), every group is bounded, and a metric that has no source data is left out and named in `notes`."""
from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from novrsoc_contracts.v1.analytics import (AlertAnalytics, AssetAnalytics, BrandAnalytics, CaseAnalytics, CniiAnalytics, EmailAnalytics, IntelAnalytics, PlaybookCount, PostureHistory, PosturePoint,
                                           ReportAnalytics, RuleCount, SoarAnalytics, TrendBucket, VulnerabilityAnalytics)

_CLOSED_F = "('verified', 'risk_accepted', 'false_positive')"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _unit(bucket: str) -> str:
    return "week" if bucket == "week" else "day"          # a closed set: never user text in SQL


def _dist(rows) -> dict[str, int]:
    return {str(r[0]): int(r[1]) for r in rows}


def _trend(conn: Connection, sql: str, params: dict, keys: list[str]) -> list[TrendBucket]:
    """`sql` selects period (date), key, n. Missing keys are zero so every bucket has the same series."""
    acc: dict[date, dict[str, int]] = {}
    for period, key, n in conn.execute(text(sql), params):
        acc.setdefault(period, {k: 0 for k in keys})[key] = int(n)
    return [TrendBucket(period_start=d, values=v) for d, v in sorted(acc.items())]


def alerts(conn: Connection, days: int, bucket: str) -> AlertAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.alerts WHERE observed_at >= {since}"), w).scalar() or 0  # nosec B608  # `since` is a constant
    prev = conn.execute(text("SELECT count(*) FROM novrsoc.alerts WHERE observed_at >= now() - make_interval(days => :d2) AND observed_at < now() - make_interval(days => :d)"), {"d": days, "d2": days * 2}).scalar() or 0
    trend = _trend(conn, f"SELECT date_trunc('{u}', observed_at)::date, severity, count(*) FROM novrsoc.alerts WHERE observed_at >= {since} GROUP BY 1, 2 ORDER BY 1",  # nosec B608  # u and since are constants
                   w, ["critical", "high", "medium", "low"])
    sev = _dist(conn.execute(text(f"SELECT severity, count(*) FROM novrsoc.alerts WHERE observed_at >= {since} GROUP BY 1"), w))  # nosec B608
    st = _dist(conn.execute(text(f"SELECT status, count(*) FROM novrsoc.alerts WHERE observed_at >= {since} GROUP BY 1"), w))  # nosec B608
    rules = [RuleCount(rule_id=r[0], description=(r[1] or "")[:300], count=int(r[2])) for r in conn.execute(text(
        f"SELECT rule_id, max(rule_description), count(*) FROM novrsoc.alerts WHERE observed_at >= {since} AND rule_id <> '' GROUP BY 1 ORDER BY 3 DESC LIMIT 10"), w)]  # nosec B608
    return AlertAnalytics(days=days, bucket=bucket, generated_at=_now(), total=int(total), trend=trend, by_severity=sev, by_status=st, top_rules=rules, previous_total=int(prev),
                          notes=["Counts are by the time the event was observed. Detection latency (the gap between an event and its detection) is not recorded, so no MTTD is computed."])


def cases(conn: Connection, days: int, bucket: str) -> CaseAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    opened = conn.execute(text(f"SELECT count(*) FROM novrsoc.cases WHERE created_at >= {since}"), w).scalar() or 0  # nosec B608
    closed = conn.execute(text(f"SELECT count(*) FROM novrsoc.cases WHERE closed_at >= {since}"), w).scalar() or 0  # nosec B608
    prev = conn.execute(text("SELECT count(*) FROM novrsoc.cases WHERE created_at >= now() - make_interval(days => :d2) AND created_at < now() - make_interval(days => :d)"), {"d": days, "d2": days * 2}).scalar() or 0
    open_now = conn.execute(text("SELECT count(*) FROM novrsoc.cases WHERE status IN ('open', 'in_progress')")).scalar() or 0
    trend = _trend(conn, f"""SELECT date_trunc('{u}', t)::date, k, count(*) FROM (
                               SELECT created_at AS t, 'opened' AS k FROM novrsoc.cases WHERE created_at >= {since}
                               UNION ALL SELECT closed_at, 'closed' FROM novrsoc.cases WHERE closed_at >= {since}) x GROUP BY 1, 2 ORDER BY 1""", w, ["opened", "closed"])  # nosec B608
    by_status = _dist(conn.execute(text("SELECT status, count(*) FROM novrsoc.cases GROUP BY 1")))
    by_sev = _dist(conn.execute(text(f"SELECT severity, count(*) FROM novrsoc.cases WHERE created_at >= {since} GROUP BY 1"), w))  # nosec B608
    med = conn.execute(text(f"SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM closed_at - created_at) / 60) FROM novrsoc.cases WHERE closed_at >= {since}"), w).scalar()  # nosec B608
    ages = conn.execute(text("""SELECT count(*) FILTER (WHERE age < interval '1 day'), count(*) FILTER (WHERE age >= interval '1 day' AND age < interval '7 days'),
                                       count(*) FILTER (WHERE age >= interval '7 days' AND age < interval '30 days'), count(*) FILTER (WHERE age >= interval '30 days')
                                FROM (SELECT now() - created_at AS age FROM novrsoc.cases WHERE status IN ('open', 'in_progress')) a""")).one()
    return CaseAnalytics(days=days, bucket=bucket, generated_at=_now(), opened=int(opened), closed=int(closed), open_now=int(open_now), trend=trend, by_status=by_status, by_severity=by_sev,
                         median_resolution_minutes=round(float(med), 1) if med is not None else None,
                         open_age_buckets={"under_1_day": ages[0], "1_to_7_days": ages[1], "7_to_30_days": ages[2], "over_30_days": ages[3]}, previous_opened=int(prev),
                         notes=["Resolution time is closed_at minus created_at. Time to first response is in SLA performance."])


def vulnerabilities(conn: Connection, days: int, bucket: str) -> VulnerabilityAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    open_total = conn.execute(text(f"SELECT count(*) FROM novrsoc.vms_findings WHERE status NOT IN {_CLOSED_F}")).scalar() or 0  # nosec B608  # constant
    trend = _trend(conn, f"""SELECT date_trunc('{u}', t)::date, k, count(*) FROM (
                               SELECT first_seen_at AS t, 'new' AS k FROM novrsoc.vms_findings WHERE first_seen_at >= {since}
                               UNION ALL SELECT updated_at, 'resolved' FROM novrsoc.vms_remediation_tasks WHERE status = 'done' AND updated_at >= {since}) x GROUP BY 1, 2 ORDER BY 1""", w, ["new", "resolved"])  # nosec B608
    by_status = _dist(conn.execute(text("SELECT status, count(*) FROM novrsoc.vms_findings GROUP BY 1")))
    matrix: dict[str, dict[str, int]] = {}
    for sev, pri, n in conn.execute(text(f"SELECT severity, priority, count(*) FROM novrsoc.vms_findings WHERE status NOT IN {_CLOSED_F} GROUP BY 1, 2")):  # nosec B608
        matrix.setdefault(sev, {})[pri] = int(n)
    ages = conn.execute(text(f"""SELECT count(*) FILTER (WHERE age < interval '7 days'), count(*) FILTER (WHERE age >= interval '7 days' AND age < interval '30 days'),
                                        count(*) FILTER (WHERE age >= interval '30 days' AND age < interval '90 days'), count(*) FILTER (WHERE age >= interval '90 days')
                                 FROM (SELECT now() - first_seen_at AS age FROM novrsoc.vms_findings WHERE status NOT IN {_CLOSED_F}) a""")).one()  # nosec B608
    overdue = conn.execute(text("SELECT count(*) FROM novrsoc.vms_remediation_tasks WHERE status IN ('open', 'in_progress') AND due_at < now()")).scalar() or 0
    fix = conn.execute(text("""SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM t.updated_at - f.first_seen_at) / 86400)
                               FROM novrsoc.vms_remediation_tasks t JOIN novrsoc.vms_findings f ON f.id = t.finding_id WHERE t.status = 'done'""")).scalar()
    return VulnerabilityAnalytics(days=days, bucket=bucket, generated_at=_now(), open_total=int(open_total), trend=trend, by_status=by_status, severity_by_priority=matrix,
                                  age_buckets={"under_7_days": ages[0], "7_to_30_days": ages[1], "30_to_90_days": ages[2], "over_90_days": ages[3]},
                                  overdue_remediation=int(overdue), median_days_to_fix=round(float(fix), 1) if fix is not None else None,
                                  notes=["Resolved counts are remediation tasks verified fixed in the window. Age is time since first detection."])


def assets(conn: Connection, days: int, bucket: str) -> AssetAnalytics:
    u, w = _unit(bucket), {"d": days}
    base = "FROM novrsoc.assets WHERE status = 'active'"
    total = conn.execute(text(f"SELECT count(*) {base}")).scalar() or 0  # nosec B608
    def dist(col: str) -> dict[str, int]:                      # col is one of four literals below
        return _dist(conn.execute(text(f"SELECT {col}::text, count(*) {base} GROUP BY 1")))  # nosec B608
    seen = conn.execute(text(f"SELECT count(*) {base} AND last_seen_at >= now() - interval '7 days'")).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', first_seen_at)::date, 'discovered', count(*) {base} AND first_seen_at >= now() - make_interval(days => :d) GROUP BY 1 ORDER BY 1", w, ["discovered"])  # nosec B608
    return AssetAnalytics(days=days, bucket=bucket, generated_at=_now(), total=int(total), by_kind=dist("kind"), by_exposure=dist("exposure"), by_criticality=dist("criticality"),
                          by_classification=dist("classification"), seen_last_7_days=int(seen), never_seen_recently=int(total) - int(seen), discovered_trend=trend,
                          notes=["Endpoint (agent) coverage by asset is in the endpoints API; this view counts inventory records."])


def soar(conn: Connection, days: int, bucket: str) -> SoarAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.soar_runs WHERE created_at >= {since}"), w).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', created_at)::date, state, count(*) FROM novrsoc.soar_runs WHERE created_at >= {since} GROUP BY 1, 2 ORDER BY 1", w,  # nosec B608
                   ["succeeded", "failed", "awaiting_approval", "cancelled"])
    st = _dist(conn.execute(text(f"SELECT state, count(*) FROM novrsoc.soar_runs WHERE created_at >= {since} GROUP BY 1"), w))  # nosec B608
    mode = _dist(conn.execute(text(f"SELECT mode, count(*) FROM novrsoc.soar_runs WHERE created_at >= {since} GROUP BY 1"), w))  # nosec B608
    med = conn.execute(text(f"SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM updated_at - created_at) / 60) FROM novrsoc.soar_runs WHERE state IN ('succeeded', 'failed') AND created_at >= {since}"), w).scalar()  # nosec B608
    top = [PlaybookCount(playbook=r[0], runs=int(r[1]), failed=int(r[2])) for r in conn.execute(text(
        f"""SELECT p.name, count(*), count(*) FILTER (WHERE r.state = 'failed') FROM novrsoc.soar_runs r JOIN novrsoc.soar_playbooks p ON p.id = r.playbook_id AND p.org_id = r.org_id
            WHERE r.created_at >= {since} GROUP BY 1 ORDER BY 2 DESC LIMIT 10"""), w)]  # nosec B608
    wait = conn.execute(text("SELECT count(*) FROM novrsoc.soar_runs WHERE state = 'awaiting_approval'")).scalar() or 0
    return SoarAnalytics(days=days, bucket=bucket, generated_at=_now(), total=int(total), trend=trend, by_state=st, by_mode=mode, median_elapsed_minutes=round(float(med), 1) if med is not None else None,
                         top_playbooks=top, awaiting_approval=int(wait), notes=["Elapsed time runs from the request to the last update of the run; time saved by automation is not measured."])


def intel(conn: Connection, days: int, bucket: str) -> IntelAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    n = conn.execute(text(f"SELECT count(*) FROM novrsoc.ti_matches WHERE matched_at >= {since}"), w).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', matched_at)::date, confidence_band, count(*) FROM novrsoc.ti_matches WHERE matched_at >= {since} GROUP BY 1, 2 ORDER BY 1", w, ["high", "medium", "low"])  # nosec B608
    def dist(col: str) -> dict[str, int]:
        return _dist(conn.execute(text(f"SELECT {col}, count(*) FROM novrsoc.ti_matches WHERE matched_at >= {since} GROUP BY 1 ORDER BY 2 DESC LIMIT 12"), w))  # nosec B608
    return IntelAnalytics(days=days, bucket=bucket, generated_at=_now(), matches=int(n), trend=trend, by_verdict=dist("verdict"), by_observable=dist("observable_type"), by_confidence=dist("confidence_band"))


def reports(conn: Connection, days: int, bucket: str) -> ReportAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    n = conn.execute(text(f"SELECT count(*) FROM novrsoc.report_requests WHERE requested_at >= {since}"), w).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', requested_at)::date, CASE status WHEN 'ready' THEN 'generated' WHEN 'failed' THEN 'failed' ELSE 'pending' END, count(*) FROM novrsoc.report_requests WHERE requested_at >= {since} GROUP BY 1, 2 ORDER BY 1", w, ["generated", "failed", "pending"])  # nosec B608
    by_status = _dist(conn.execute(text(f"SELECT status, count(*) FROM novrsoc.report_requests WHERE requested_at >= {since} GROUP BY 1"), w))  # nosec B608
    by_type = _dist(conn.execute(text(f"SELECT report_type, count(*) FROM novrsoc.report_requests WHERE requested_at >= {since} GROUP BY 1 ORDER BY 2 DESC LIMIT 15"), w))  # nosec B608
    en = conn.execute(text("SELECT count(*) FILTER (WHERE enabled), count(*) FILTER (WHERE enabled AND consecutive_failures > 0) FROM novrsoc.report_schedules")).one()
    dl = _dist(conn.execute(text(f"SELECT status, count(*) FROM novrsoc.report_deliveries WHERE created_at >= {since} GROUP BY 1"), w))  # nosec B608
    return ReportAnalytics(days=days, bucket=bucket, generated_at=_now(), reports=int(n), trend=trend, by_status=by_status, by_type=by_type, schedules_enabled=int(en[0]), schedules_failing=int(en[1]), deliveries_by_status=dl)


def posture_history(conn: Connection, days: int) -> PostureHistory:
    rows = conn.execute(text("SELECT taken_on, score, state, coverage_percent, gaps FROM novrsoc.posture_snapshots WHERE taken_on >= current_date - :d ORDER BY taken_on"), {"d": days}).all()
    pts = [PosturePoint(taken_on=r.taken_on, score=r.score, state=r.state, coverage_percent=r.coverage_percent, gaps=r.gaps) for r in rows]
    scored = [p.score for p in pts if p.score is not None]
    latest = conn.execute(text("SELECT measures FROM novrsoc.posture_snapshots ORDER BY taken_on DESC LIMIT 1")).scalar() or []
    notes = ["One snapshot is recorded per day by the jobs worker; days without a snapshot have no point. A withheld score (insufficient data) has no value: it is never shown as secure."]
    if not pts:
        notes.append("No snapshot has been recorded yet.")
    return PostureHistory(days=days, bucket="day", generated_at=_now(), points=pts, change=(scored[-1] - scored[0]) if len(scored) >= 2 else None, latest_measures=latest, notes=notes)


def snapshot_posture(conn: Connection, p) -> bool:
    """Record today's posture for the organization of `p` (idempotent per day). Returns whether a row was written."""
    import json
    from app.modules.posture import _gaps, measures, score
    ms = measures(conn, p)
    sc = score(ms)
    n_gaps = len(_gaps(conn, p))
    slim = [{"key": m.key, "label": m.label, "state": m.state, "value": m.value} for m in ms]
    r = conn.execute(text("""INSERT INTO novrsoc.posture_snapshots (org_id, taken_on, score, state, coverage_percent, measures, gaps)
                             VALUES (:o, current_date, :s, :st, :c, CAST(:m AS jsonb), :g) ON CONFLICT (org_id, taken_on) DO NOTHING"""),
                     {"o": p.org_id, "s": sc.score, "st": sc.state, "c": sc.coverage_percent, "m": json.dumps(slim), "g": n_gaps})
    return bool(r.rowcount)


def email(conn: Connection, days: int, bucket: str) -> EmailAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    n = conn.execute(text(f"SELECT count(*) FROM novrsoc.email_events WHERE received_at >= {since}"), w).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', received_at)::date, action, count(*) FROM novrsoc.email_events WHERE received_at >= {since} GROUP BY 1, 2 ORDER BY 1", w, ["allow", "flag", "quarantine", "block"])  # nosec B608
    by_action = _dist(conn.execute(text(f"SELECT action, count(*) FROM novrsoc.email_events WHERE received_at >= {since} GROUP BY 1"), w))  # nosec B608
    f = conn.execute(text(f"""SELECT count(*) FILTER (WHERE spf IN ('fail', 'softfail')), count(*) FILTER (WHERE dkim = 'fail'), count(*) FILTER (WHERE dmarc = 'fail')
                              FROM novrsoc.email_events WHERE received_at >= {since}"""), w).one()  # nosec B608
    doms = _dist(conn.execute(text(f"SELECT sender_domain, count(*) FROM novrsoc.email_events WHERE received_at >= {since} AND sender_domain <> '' AND action <> 'allow' GROUP BY 1 ORDER BY 2 DESC LIMIT 10"), w))  # nosec B608
    inv = _dist(conn.execute(text("SELECT status, count(*) FROM novrsoc.email_investigations WHERE last_seen_at >= now() - make_interval(days => :d) GROUP BY 1"), w))
    dm = conn.execute(text("SELECT coalesce(sum(messages_total), 0), coalesce(sum(messages_failing), 0) FROM novrsoc.dmarc_reports WHERE period_end >= now() - make_interval(days => :d)"), w).one()
    pol = _dist(conn.execute(text("SELECT coalesce(dmarc_policy, 'unknown'), count(*) FROM novrsoc.email_domains GROUP BY 1")))
    return EmailAnalytics(days=days, bucket=bucket, generated_at=_now(), events=int(n), trend=trend, by_action=by_action,
                          authentication_failures={"spf": int(f[0]), "dkim": int(f[1]), "dmarc": int(f[2])}, top_sender_domains=doms,
                          investigations_by_status=inv, dmarc_messages=int(dm[0]), dmarc_failing=int(dm[1]), domains_by_policy=pol,
                          notes=["Actions are those the mail provider recorded. A domain with no DMARC policy found is shown as unknown, not as protected."])


def brand(conn: Connection, days: int, bucket: str) -> BrandAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    n = conn.execute(text(f"SELECT count(*) FROM novrsoc.brand_findings WHERE observed_at >= {since}"), w).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', observed_at)::date, severity, count(*) FROM novrsoc.brand_findings WHERE observed_at >= {since} GROUP BY 1, 2 ORDER BY 1", w, ["critical", "high", "medium", "low"])  # nosec B608
    def dist(col: str) -> dict[str, int]:
        return _dist(conn.execute(text(f"SELECT {col}, count(*) FROM novrsoc.brand_findings WHERE observed_at >= {since} GROUP BY 1 ORDER BY 2 DESC LIMIT 12"), w))  # nosec B608
    subj = conn.execute(text("SELECT count(*) FROM novrsoc.brand_watch_subjects WHERE active")).scalar() or 0
    runs = _dist(conn.execute(text(f"SELECT coalesce(outcome, 'running'), count(*) FROM novrsoc.brand_monitoring_runs WHERE started_at >= {since} GROUP BY 1"), w))  # nosec B608
    return BrandAnalytics(days=days, bucket=bucket, generated_at=_now(), findings=int(n), trend=trend, by_severity=dist("severity"), by_status=dist("status"),
                          by_source=dist("source"), watch_subjects_active=int(subj), monitoring_runs_by_outcome=runs,
                          notes=["A source that is not configured is reported as a run outcome (source_unconfigured), never as a clean result."])


def cnii(conn: Connection, days: int, bucket: str) -> CniiAnalytics:
    u, w = _unit(bucket), {"d": days}
    since = "now() - make_interval(days => :d)"
    assets = conn.execute(text("SELECT count(*) FROM novrsoc.cnii_monitored_assets WHERE status = 'active'")).scalar() or 0
    sect = _dist(conn.execute(text("SELECT sector, count(*) FROM novrsoc.cnii_monitored_assets WHERE status = 'active' GROUP BY 1 ORDER BY 2 DESC LIMIT 20")))
    n = conn.execute(text(f"SELECT count(*) FROM novrsoc.cnii_checks WHERE observed_at >= {since}"), w).scalar() or 0  # nosec B608
    trend = _trend(conn, f"SELECT date_trunc('{u}', observed_at)::date, outcome, count(*) FROM novrsoc.cnii_checks WHERE observed_at >= {since} GROUP BY 1, 2 ORDER BY 1", w, ["up", "degraded", "down", "not_run"])  # nosec B608
    out = _dist(conn.execute(text(f"SELECT outcome, count(*) FROM novrsoc.cnii_checks WHERE observed_at >= {since} GROUP BY 1"), w))  # nosec B608
    ran = out.get("up", 0) + out.get("degraded", 0) + out.get("down", 0)
    lat = conn.execute(text(f"SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FROM novrsoc.cnii_checks WHERE observed_at >= {since} AND outcome = 'up' AND latency_ms IS NOT NULL"), w).scalar()  # nosec B608
    return CniiAnalytics(days=days, bucket=bucket, generated_at=_now(), monitored_assets=int(assets), assets_by_sector=sect, checks=int(n), trend=trend, by_outcome=out,
                         availability_percent=round(100.0 * out.get("up", 0) / ran, 2) if ran else None,
                         median_latency_ms=round(float(lat), 1) if lat is not None else None,
                         notes=["Availability counts only checks that ran. Checks that did not run are shown separately and are not counted as up."])
