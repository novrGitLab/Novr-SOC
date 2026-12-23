"""NovrVMS assessment reports: the persisted, historical read side.

A report is built from facts stored WITH the assessment (outcome, collection steps, coverage, inventory snapshot, finding snapshot), plus the
current state of each finding for context. A later scan never rewrites an earlier report. Nothing is filled in to make a report look complete:
when a fact was not recorded it is absent, and an assessment that did not cover something says so.
"""
from __future__ import annotations

import csv
import io
import json
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.errors import ApiError, not_found
from app.novrvms import service as svc

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}
REPORT_FINDING_LIMIT = 500

LIST_COLUMNS = """a.id, a.assessment_id, a.asset_id, s.display_name AS asset_name, a.kind, a.state, a.outcome, a.agent_version, a.package_count, a.collected_at,
                  a.started_at, a.duration_ms, a.received_at, a.processed_at, a.new_findings, a.updated_findings, a.resolved_findings, a.uncertain_matches,
                  a.unsupported_packages, a.error, a.findings_summary, jsonb_array_length(a.warnings) AS warning_count, jsonb_array_length(a.errors) AS error_count"""


def list_assessments(conn: Connection, *, asset_id: uuid.UUID | None, outcome: str | None, kind: str | None, state: str | None,
                     limit: int, offset: int) -> tuple[list[Any], int, dict[str, int]]:
    where = """(CAST(:a AS uuid) IS NULL OR a.asset_id = :a) AND (CAST(:o AS text) IS NULL OR a.outcome = :o)
               AND (CAST(:k AS text) IS NULL OR a.kind = :k) AND (CAST(:s AS text) IS NULL OR a.state = :s)"""
    prm = {"a": asset_id, "o": outcome, "k": kind, "s": state}
    rows = conn.execute(text(f"""SELECT {LIST_COLUMNS} FROM novrsoc.novrvms_assessments a JOIN novrsoc.assets s ON s.id = a.asset_id
                                 WHERE {where} ORDER BY a.collected_at DESC, a.received_at DESC LIMIT :l OFFSET :f"""), {**prm, "l": limit, "f": offset}).all()  # nosec B608
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.novrvms_assessments a WHERE {where}"), prm).scalar() or 0  # nosec B608
    by = {(r.outcome or "pending"): r.n for r in conn.execute(text(
        f"SELECT outcome, count(*) AS n FROM novrsoc.novrvms_assessments a WHERE {where} GROUP BY outcome"), prm).all()}  # nosec B608
    return rows, total, by


def _conclusion(a, findings_live: int, coverage: dict) -> tuple[str, str]:
    if a.state in ("queued", "processing"):
        return "pending", "The assessment was received and is waiting to be processed. No result exists yet."
    if a.outcome == "interrupted":
        return "interrupted", "Processing started but never finished. No result exists; retry the assessment."
    if a.state in ("failed", "rejected") or a.outcome == "failed":
        return "failed", "The assessment failed. No vulnerability result exists, and this is NOT evidence that the endpoint is clean."
    if findings_live:
        extra = " The assessment was partial, so further findings may exist." if a.outcome == "partial" else ""
        return "vulnerabilities_found", f"{findings_live} vulnerable package(s) were observed in this assessment.{extra}"
    if a.outcome == "partial":
        return "incomplete", "No vulnerabilities were matched, but part of the inventory could not be collected: this is not a complete clean result."
    if (coverage.get("vulnerability_matching") or {}).get("state") != "assessed":
        return "not_assessed", ("Packages were inventoried but no advisory data was available to match them against. "
                                "This is NOT evidence that the endpoint is free of vulnerabilities.")
    note = " Some packages or matches were not assessed (see warnings)." if a.outcome == "completed_with_warnings" else ""
    return "no_vulnerabilities_detected", "No vulnerable package was matched against the loaded advisories." + note


def _finding(conn: Connection, r, resolved_only: bool = False) -> dict:
    g = r.guidance or {}
    ok, why = svc.automated_support(conn, r)
    act = conn.execute(text("""SELECT state, exit_code, error_code, finished_at FROM novrsoc.remediation_actions WHERE vulnerability_id = :v
                               ORDER BY created_at DESC LIMIT 1"""), {"v": r.vid}).first()
    verification = ""
    result = failure = ""
    if act is not None:
        verification = act.state if act.state in ("verification_pending", "verified", "verification_failed") else ""
        if act.exit_code is not None:
            result = f"exit code {act.exit_code}"
        failure = act.error_code or ""
    return {"finding_id": r.vid, "cve_id": r.cve_id, "title": f"{r.cve_id} in {r.package_name}", "description": r.adv_summary or "", "change": r.change,
            "severity": r.severity, "previous_severity": r.previous_severity, "cvss": float(r.cvss) if r.cvss is not None else None,
            "package_name": r.package_name, "ecosystem": r.ecosystem, "installed_version": r.installed_version, "previous_version": r.previous_version,
            "fixed_version": r.fixed_version, "sources": list(r.detection_sources or []), "advisory_reference": r.adv_reference or g.get("reference", ""),
            "advisory_imported_at": r.adv_imported_at, "match_confidence": r.confidence, "match_rationale": r.match_reason or "",
            "evidence": r.evidence, "first_detected_at": r.first_detected_at, "last_observed_at": r.last_observed_at, "status": r.status_now,
            "status_at_assessment": r.status_after, "remediation_recommendation": g.get("recommendation", ""),
            "remediation_eligible": ok, "remediation_note": "" if ok else why, "remediation_state": act.state if act else None,
            "remediation_result": result, "remediation_failure": failure, "verification_state": verification}


_FINDING_SQL = """SELECT f.vulnerability_id AS vid, f.change, f.cve_id, f.ecosystem, f.package_name, f.severity, f.previous_severity, f.installed_version,
                         f.previous_version, f.fixed_version, f.confidence AS snap_confidence, f.status_after, f.evidence,
                         v.cvss, v.status AS status_now, v.first_detected_at, v.last_observed_at, v.detection_sources, v.match_reason, v.guidance,
                         v.asset_id, v.confidence, adv.summary AS adv_summary, adv.reference AS adv_reference, adv.imported_at AS adv_imported_at
                  FROM novrsoc.novrvms_assessment_findings f JOIN novrsoc.asset_vulnerabilities v ON v.id = f.vulnerability_id
                  LEFT JOIN LATERAL (SELECT summary, reference, imported_at FROM novrsoc.vuln_advisories d WHERE d.cve_id = f.cve_id
                                     AND lower(d.package_name) = lower(f.package_name) ORDER BY (d.summary <> '') DESC, d.imported_at DESC LIMIT 1) adv ON true
                  WHERE f.assessment_pk = :k"""


def build_report(conn: Connection, pk: uuid.UUID, *, finding_limit: int | None = REPORT_FINDING_LIMIT) -> dict:
    a = conn.execute(text(f"""SELECT {LIST_COLUMNS}, a.os, a.coverage, a.warnings, a.errors, a.inventory_delta, a.previous_assessment, a.hostname,
                                     a.requested_by_command, a.component_id
                              FROM novrsoc.novrvms_assessments a JOIN novrsoc.assets s ON s.id = a.asset_id WHERE a.id = :i"""), {"i": pk}).first()  # nosec B608
    if a is None:
        raise not_found("Assessment not found")
    rows = conn.execute(text(_FINDING_SQL + " ORDER BY f.change = 'resolved', f.severity, f.cve_id"), {"k": pk}).all()  # nosec B608
    rows = sorted(rows, key=lambda r: (r.change == "resolved", _RANK.get(r.severity, 9), r.cve_id, r.package_name))
    live = [r for r in rows if r.change != "resolved"]
    gone = [r for r in rows if r.change == "resolved"]
    shown = live if finding_limit is None else live[:finding_limit]
    coverage = a.coverage or {}
    conclusion, detail = _conclusion(a, len(live), coverage)
    delta = a.inventory_delta or {}
    prev = None
    if a.previous_assessment:
        prev = conn.execute(text("SELECT id, collected_at FROM novrsoc.novrvms_assessments WHERE id = :i"), {"i": a.previous_assessment}).first()
    counts = {c: sum(1 for r in rows if r.change == c) for c in ("new", "continuing", "resolved", "reopened")}
    if a.state != "processed":
        comparison = {"available": False, "reason_unavailable": "The assessment has not been processed."}
    elif prev is None or not delta.get("baseline"):
        comparison = {"available": False, "reason_unavailable": "There is no earlier processed assessment of this asset to compare with."}
    else:
        comparison = {"available": True, "previous_assessment_id": prev.id, "previous_collected_at": prev.collected_at, **counts,
                      "severity_changed": sum(1 for r in rows if r.previous_severity), "packages_added": delta.get("added", 0),
                      "packages_changed": delta.get("changed", 0), "packages_removed": delta.get("removed", 0)}
    ids = conn.execute(text("SELECT kind, value FROM novrsoc.asset_identifiers WHERE asset_id = :a ORDER BY kind, value LIMIT 30"), {"a": a.asset_id}).all()
    view = {"id": a.id, "assessment_id": a.assessment_id, "asset_id": a.asset_id, "asset_name": a.asset_name, "kind": a.kind, "state": a.state, "outcome": a.outcome,
            "started_at": a.started_at, "duration_ms": a.duration_ms, "warning_count": a.warning_count, "error_count": a.error_count,
            "findings_summary": a.findings_summary or {}, "agent_version": a.agent_version, "package_count": a.package_count, "collected_at": a.collected_at,
            "received_at": a.received_at, "processed_at": a.processed_at, "new_findings": a.new_findings, "updated_findings": a.updated_findings,
            "resolved_findings": a.resolved_findings, "uncertain_matches": a.uncertain_matches, "unsupported_packages": a.unsupported_packages, "error": a.error}
    return {"assessment": view, "asset": {"id": a.asset_id, "name": a.asset_name, "hostname": a.hostname, "identifiers": [{"kind": i.kind, "value": i.value} for i in ids],
                                          "os": a.os or {}},
            "conclusion": conclusion, "conclusion_detail": detail,
            "severity_counts": {sv: sum(1 for r in live if r.severity == sv) for sv in SEVERITIES},
            "inventory": {"package_count": a.package_count, "by_ecosystem": delta.get("by_ecosystem", {}), "added": delta.get("added", 0),
                          "changed": delta.get("changed", 0), "removed": delta.get("removed", 0), "unchanged": delta.get("unchanged", 0),
                          "baseline_available": bool(delta.get("baseline"))},
            "coverage": coverage, "warnings": a.warnings or [], "errors": a.errors or [], "comparison": comparison,
            "findings": [_finding(conn, r) for r in shown], "findings_total": len(live), "resolved": [_finding(conn, r) for r in gone],
            "processing": {"state": a.state, "received_at": a.received_at, "processed_at": a.processed_at, "collected_at": a.collected_at,
                           "requested_by_command": str(a.requested_by_command) if a.requested_by_command else None, "error": a.error}}


def packages_page(conn: Connection, pk: uuid.UUID, *, change: str | None, q: str | None, limit: int, offset: int) -> dict:
    if conn.execute(text("SELECT 1 FROM novrsoc.novrvms_assessments WHERE id = :i"), {"i": pk}).first() is None:
        raise not_found("Assessment not found")
    where = "assessment_pk = :k AND (CAST(:c AS text) IS NULL OR change = :c) AND (CAST(:q AS text) IS NULL OR name ILIKE '%' || :q || '%')"
    prm = {"k": pk, "c": change, "q": (q or "").replace("%", "").replace("_", "") or None}
    rows = conn.execute(text(f"""SELECT name, version, ecosystem, arch, publisher, change, previous_version FROM novrsoc.novrvms_assessment_packages
                                 WHERE {where} ORDER BY change = 'unchanged', change, lower(name) LIMIT :l OFFSET :f"""), {**prm, "l": limit, "f": offset}).mappings().all()  # nosec B608
    total = conn.execute(text(f"SELECT count(*) FROM novrsoc.novrvms_assessment_packages WHERE {where}"), prm).scalar() or 0  # nosec B608
    return {"items": [dict(r) for r in rows], "total": total}


def _cell(v: Any) -> str:
    """Neutralise spreadsheet formula injection: a cell that starts with = + - @ (or tab / CR) is prefixed so it stays text."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def export(conn: Connection, pk: uuid.UUID, *, fmt: str, section: str) -> tuple[bytes, str, str]:
    """(content, media type, file name). Tenant isolation comes from the row level security of the connection; the assessment must be visible to it."""
    if fmt == "json":
        rep = build_report(conn, pk, finding_limit=None)
        return json.dumps(rep, default=str, indent=2).encode(), "application/json", f"novrvms-report-{rep['assessment']['assessment_id']}.json"
    if fmt != "csv":
        raise ApiError(422, "format_unavailable", "Only JSON and CSV exports are available in this release.")
    head = conn.execute(text("SELECT assessment_id FROM novrsoc.novrvms_assessments WHERE id = :i"), {"i": pk}).first()
    if head is None:
        raise not_found("Assessment not found")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    if section == "inventory":
        w.writerow(["package", "version", "ecosystem", "arch", "publisher", "change", "previous_version"])
        for r in conn.execute(text("""SELECT name, version, ecosystem, arch, publisher, change, previous_version FROM novrsoc.novrvms_assessment_packages
                                      WHERE assessment_pk = :k ORDER BY lower(name)"""), {"k": pk}).all():
            w.writerow([_cell(x) for x in (r.name, r.version, r.ecosystem, r.arch, r.publisher, r.change, r.previous_version)])
    elif section == "findings":
        w.writerow(["cve", "package", "ecosystem", "installed_version", "fixed_version", "severity", "previous_severity", "cvss", "change", "status_at_assessment",
                    "current_status", "confidence", "rationale", "first_detected_at", "last_observed_at", "advisory_reference"])
        for r in conn.execute(text(_FINDING_SQL + " ORDER BY f.severity, f.cve_id"), {"k": pk}).all():  # nosec B608
            w.writerow([_cell(x) for x in (r.cve_id, r.package_name, r.ecosystem, r.installed_version, r.fixed_version, r.severity, r.previous_severity, r.cvss,
                                           r.change, r.status_after, r.status_now, r.confidence, r.match_reason, r.first_detected_at, r.last_observed_at,
                                           r.adv_reference or (r.guidance or {}).get("reference", ""))])
    else:
        raise ApiError(422, "invalid_section", "section must be findings or inventory")
    return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", f"novrvms-{section}-{head.assessment_id}.csv"


def observations(conn: Connection, vid: uuid.UUID) -> list[dict]:
    rows = conn.execute(text("""SELECT f.assessment_pk, a.assessment_id, a.collected_at, f.change, f.severity, f.installed_version, f.status_after
                                FROM novrsoc.novrvms_assessment_findings f JOIN novrsoc.novrvms_assessments a ON a.id = f.assessment_pk
                                WHERE f.vulnerability_id = :v ORDER BY a.collected_at DESC LIMIT 100"""), {"v": vid}).mappings().all()
    return [dict(r) for r in rows]
