"""NovrVMS processing and remediation lifecycle (database side). Every function runs inside the caller's tenant transaction (RLS).

Result path:   submit_assessment (validate, dedupe, store as `queued`) -> process_assessment (inventory, matching, findings,
               reconciliation) -> state `processed`. A failure ends in `failed` with a short error and never loses the stored payload.
Remediation:   propose -> awaiting_approval -> approve (-> scheduled) -> command delivered -> running -> result
               -> verification_pending (an `assess` command follows) -> verified | verification_failed.
A finding becomes `remediated` only when a later assessment shows the vulnerable package version gone or fixed.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.assets import components as comp
from app.core.errors import ApiError
from app.novrvms import matching, priority as prio, versions

INLINE_LIMIT = 1500                      # larger inventories are queued for the jobs worker
ASSESSMENT_INTERVAL_MINUTES = 360
HEARTBEAT_SECONDS = 300
COMMAND_TTL = timedelta(hours=24)
OPEN_REMEDIATION = ("awaiting_approval", "approved", "scheduled", "dispatched", "running", "verification_pending")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,299}$")
SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~^-]{0,199}$")
_MATCH_ECO = {"dpkg": "dpkg", "rpm": "rpm", "generic": "generic", "windows": "generic"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _event(conn: Connection, vid: uuid.UUID, kind: str, *, frm: str = "", to: str = "", actor: str = "novrvms", assessment: uuid.UUID | None = None,
           details: dict | None = None) -> None:
    conn.execute(text("""INSERT INTO novrsoc.asset_vulnerability_events (org_id, vulnerability_id, kind, from_status, to_status, actor_label,
                         assessment_id, details) VALUES (novrsoc.app_org(), :v, :k, :f, :t, :a, :s, CAST(:d AS jsonb))"""),
                 {"v": vid, "k": kind, "f": frm, "t": to, "a": actor[:200], "s": assessment, "d": json.dumps(details or {}, default=str)})


# ---------------------------------------------------------------------------------------------------- agent side

def register_agent(conn: Connection, asset_id: uuid.UUID, report: dict) -> uuid.UUID:
    cid = comp.upsert_component(conn, asset_id, "novrvms", status="enrolled", version=report["version"], platform=report["platform"],
                                architecture=report["architecture"], actor="novrvms")
    conn.execute(text("UPDATE novrsoc.asset_components SET last_seen_at = now(), last_error_code = '' WHERE id = :i"), {"i": cid})
    _remember_capabilities(conn, cid, asset_id, report.get("capabilities") or {})
    return cid


def _remember_capabilities(conn: Connection, cid: uuid.UUID, asset_id: uuid.UUID, caps: dict) -> None:
    """Capabilities are kept as history rows; only a CHANGE writes a new row."""
    doc = json.dumps(caps, sort_keys=True)
    last = conn.execute(text("""SELECT details FROM novrsoc.asset_component_events WHERE component_id = :c AND status = 'capabilities'
                                ORDER BY occurred_at DESC LIMIT 1"""), {"c": cid}).first()
    if last is not None and json.dumps(last.details, sort_keys=True) == doc:
        return
    conn.execute(text("""INSERT INTO novrsoc.asset_component_events (org_id, component_id, asset_id, kind, status, actor_label, details)
                         VALUES (novrsoc.app_org(), :c, :a, 'report_received', 'capabilities', 'novrvms', CAST(:d AS jsonb))"""),
                 {"c": cid, "a": asset_id, "d": doc})


def novrvms_component(conn: Connection, asset_id: uuid.UUID):
    return conn.execute(text("""SELECT id, status, version FROM novrsoc.asset_components WHERE asset_id = :a AND component = 'novrvms'
                                AND status NOT IN ('removed', 'revoked') ORDER BY created_at DESC LIMIT 1"""), {"a": asset_id}).first()


def remediation_capability(conn: Connection, component_id: uuid.UUID) -> tuple[bool, list[str]]:
    row = conn.execute(text("""SELECT details FROM novrsoc.asset_component_events WHERE component_id = :c AND status = 'capabilities'
                               ORDER BY occurred_at DESC LIMIT 1"""), {"c": component_id}).first()
    caps = (row.details if row else {}) or {}
    return bool(caps.get("remediation_enabled")), list(caps.get("package_managers") or [])


def heartbeat(conn: Connection, asset_id: uuid.UUID, report: dict) -> dict:
    comp_row = novrvms_component(conn, asset_id)
    if comp_row is None:
        raise ApiError(409, "not_registered", "This device has not registered a NovrVMS agent yet.")
    status = "failed" if report["state"] == "degraded" else "enrolled"
    conn.execute(text("""UPDATE novrsoc.asset_components SET last_seen_at = now(), status = :s, version = :v, updated_at = now(),
                         last_error_code = CASE WHEN :s = 'failed' THEN 'agent_degraded' ELSE '' END WHERE id = :i"""),
                 {"s": status, "v": report["version"][:80], "i": comp_row.id})
    if comp_row.status != status:
        comp.component_event(conn, comp_row.id, asset_id, "health_changed", status=status, actor="novrvms")
    _remember_capabilities(conn, comp_row.id, asset_id, report.get("capabilities") or {})
    now = _now()
    conn.execute(text("UPDATE novrsoc.agent_commands SET state = 'expired', finished_at = now() WHERE asset_id = :a AND state = 'pending' AND expires_at <= :n"),
                 {"a": asset_id, "n": now})
    pending = conn.execute(text("SELECT count(*) FROM novrsoc.agent_commands WHERE asset_id = :a AND state IN ('pending', 'delivered')"),
                           {"a": asset_id}).scalar()
    assess_now = bool(conn.execute(text("""SELECT 1 FROM novrsoc.agent_commands WHERE asset_id = :a AND kind = 'assess' AND state = 'pending'
                                           AND not_before <= :n"""), {"a": asset_id, "n": now}).first())
    return {"pending_commands": int(pending or 0), "assess_now": assess_now}


def request_assessment(conn: Connection, asset_id: uuid.UUID, *, reason: str = "") -> uuid.UUID:
    existing = conn.execute(text("SELECT id FROM novrsoc.agent_commands WHERE asset_id = :a AND kind = 'assess' AND state IN ('pending', 'delivered')"),
                            {"a": asset_id}).scalar()
    if existing:
        return existing
    return conn.execute(text("""INSERT INTO novrsoc.agent_commands (org_id, asset_id, kind, params, expires_at)
                                VALUES (novrsoc.app_org(), :a, 'assess', CAST(:p AS jsonb), :e) RETURNING id"""),
                        {"a": asset_id, "p": json.dumps({"reason": reason[:300]}), "e": _now() + COMMAND_TTL}).scalar()


def submit_assessment(conn: Connection, asset_id: uuid.UUID, component_id: uuid.UUID, body: dict, *, inline: bool = True) -> dict:
    """Validate, deduplicate and store. Idempotent per assessment_id; the same id with a different payload is refused."""
    packages = body["packages"]
    canonical = json.dumps({"k": body["kind"], "p": sorted((p["ecosystem"], p["name"], p["version"], p.get("arch", "")) for p in packages),
                            "r": sorted(body.get("removed", []))}, sort_keys=True)
    sha = hashlib.sha256(canonical.encode()).hexdigest()
    old = conn.execute(text("""SELECT id, state, payload_sha256, new_findings, updated_findings, resolved_findings, error FROM novrsoc.novrvms_assessments
                               WHERE assessment_id = :a"""), {"a": body["assessment_id"]}).first()
    if old is not None:
        if old.payload_sha256 != sha:
            raise ApiError(409, "assessment_conflict", "This assessment id was already submitted with different content.")
        return {"assessment_id": body["assessment_id"], "state": old.state, "duplicate": True, "new_findings": old.new_findings,
                "updated_findings": old.updated_findings, "resolved_findings": old.resolved_findings, "error": old.error}
    clean = [p for p in packages if p["ecosystem"] == "windows" or SAFE_NAME.match(p["name"])]
    if body["kind"] == "full" and not clean:
        raise ApiError(422, "empty_inventory", "A full assessment must contain at least one package.")
    started = body.get("started_at")
    duration = None
    if started:
        try:
            t0 = datetime.fromisoformat(str(started).replace("Z", "+00:00"))
            t1 = datetime.fromisoformat(str(body["collected_at"]).replace("Z", "+00:00"))
            duration = max(0, int((t1 - t0).total_seconds() * 1000))
        except ValueError:
            started = None
    row = conn.execute(text("""INSERT INTO novrsoc.novrvms_assessments (org_id, asset_id, component_id, assessment_id, kind, agent_version, os,
                               package_count, payload_sha256, inventory, requested_by_command, collected_at, started_at, hostname, collection, duration_ms)
                               VALUES (novrsoc.app_org(), :a, :c, :i, :k, :v, CAST(:o AS jsonb), :n, :h, CAST(:inv AS jsonb), :cmd, :t, :st, :hn,
                                       CAST(:col AS jsonb), :d) RETURNING id"""),
                       {"a": asset_id, "c": component_id, "i": body["assessment_id"], "k": body["kind"], "v": body.get("agent_version", "")[:80],
                        "o": json.dumps(body["os"]), "n": len(clean), "h": sha, "cmd": body.get("command_id"), "t": body["collected_at"],
                        "inv": json.dumps({"packages": clean, "removed": body.get("removed", [])}), "st": started,
                        "hn": (body.get("hostname") or "")[:120], "col": json.dumps(body.get("collection") or {}), "d": duration}).scalar()
    conn.execute(text("UPDATE novrsoc.asset_components SET last_report_at = now() WHERE id = :c"), {"c": component_id})
    if body.get("command_id"):
        conn.execute(text("UPDATE novrsoc.agent_commands SET state = 'completed', finished_at = now() WHERE id = :c AND asset_id = :a AND kind = 'assess'"),
                     {"c": body["command_id"], "a": asset_id})
    if inline and len(clean) <= INLINE_LIMIT:
        return process_assessment(conn, row)
    return {"assessment_id": body["assessment_id"], "state": "queued", "duplicate": False, "new_findings": 0, "updated_findings": 0,
            "resolved_findings": 0, "error": ""}


def record_failed_collection(conn: Connection, asset_id: uuid.UUID, component_id: uuid.UUID, body: dict) -> dict:
    """The agent could not build an inventory at all. Stored as a failed assessment (outcome failed) so the failure is part of the history."""
    old = conn.execute(text("SELECT state, error FROM novrsoc.novrvms_assessments WHERE assessment_id = :a AND asset_id = :s"),
                       {"a": body["assessment_id"], "s": asset_id}).first()
    if old is not None:
        return {"assessment_id": body["assessment_id"], "state": old.state, "duplicate": True, "new_findings": 0, "updated_findings": 0, "resolved_findings": 0,
                "error": old.error}
    err = str(body.get("error", ""))[:400]
    sha = hashlib.sha256(json.dumps({"failed": body["assessment_id"], "e": err}, sort_keys=True).encode()).hexdigest()
    started = body.get("started_at")
    conn.execute(text("""INSERT INTO novrsoc.novrvms_assessments (org_id, asset_id, component_id, assessment_id, kind, state, agent_version, os, package_count,
                         payload_sha256, collected_at, started_at, hostname, collection, outcome, error, errors, processed_at)
                         VALUES (novrsoc.app_org(), :a, :c, :i, 'full', 'failed', :v, CAST(:o AS jsonb), 0, :h, :t, :st, :hn, CAST(:col AS jsonb), 'failed', :e,
                                 CAST(:er AS jsonb), now())"""),
                 {"a": asset_id, "c": component_id, "i": body["assessment_id"], "v": (body.get("agent_version") or "")[:80], "o": json.dumps(body["os"]), "h": sha,
                  "t": body["collected_at"], "st": started, "hn": (body.get("hostname") or "")[:120], "col": json.dumps(body.get("collection") or {}), "e": err,
                  "er": json.dumps([{"code": "collection_failed", "message": err}])})
    comp.component_event(conn, component_id, asset_id, "report_failed", error_code="collection_failed", actor="novrvms")
    return {"assessment_id": body["assessment_id"], "state": "failed", "duplicate": False, "new_findings": 0, "updated_findings": 0, "resolved_findings": 0, "error": err}


# ---------------------------------------------------------------------------------------------------- processing

def process_queued(conn: Connection, limit: int = 5) -> int:
    ids = conn.execute(text("""SELECT id FROM novrsoc.novrvms_assessments WHERE state = 'queued' OR (state = 'processing' AND received_at < now() - interval '15 minutes')
                               ORDER BY received_at LIMIT :n FOR UPDATE SKIP LOCKED"""), {"n": limit}).scalars().all()
    for i in ids:
        process_assessment(conn, i)
    return len(ids)


def _ti(conn: Connection, cves: list[str]) -> dict[str, Any]:
    if not cves:
        return {}
    rows = conn.execute(text("""SELECT DISTINCT ON (cve_id) cve_id, cvss_v3, epss, kev FROM novrsoc.ti_cve_records WHERE cve_id = ANY(:c)
                                ORDER BY cve_id, captured_at DESC"""), {"c": cves}).all()
    return {r.cve_id: r for r in rows}


def process_assessment(conn: Connection, assessment_pk: uuid.UUID) -> dict:
    a = conn.execute(text("SELECT * FROM novrsoc.novrvms_assessments WHERE id = :i FOR UPDATE"), {"i": assessment_pk}).mappings().first()
    if a is None:
        raise ApiError(404, "not_found", "Assessment not found")
    if a["state"] in ("processed", "rejected"):
        return {"assessment_id": a["assessment_id"], "state": a["state"], "duplicate": True, "new_findings": a["new_findings"],
                "updated_findings": a["updated_findings"], "resolved_findings": a["resolved_findings"], "error": ""}
    conn.execute(text("UPDATE novrsoc.novrvms_assessments SET state = 'processing' WHERE id = :i"), {"i": assessment_pk})
    sp = conn.begin_nested()
    try:
        out = _process(conn, dict(a))
        sp.commit()
    except Exception as exc:                      # the stored payload stays; the failure is visible and can be retried
        sp.rollback()
        msg = f"{type(exc).__name__}: {str(exc)[:300]}"
        conn.execute(text("""UPDATE novrsoc.novrvms_assessments SET state = 'failed', error = :e, processed_at = now(), outcome = 'failed',
                             errors = CAST(:er AS jsonb) WHERE id = :i"""),
                     {"e": msg[:500], "i": assessment_pk, "er": json.dumps([{"code": "processing_failed", "message": msg[:500]}])})
        if a["component_id"]:
            comp.component_event(conn, a["component_id"], a["asset_id"], "report_failed", error_code="processing_failed", actor="novrvms")
        return {"assessment_id": a["assessment_id"], "state": "failed", "duplicate": False, "new_findings": 0, "updated_findings": 0,
                "resolved_findings": 0, "error": msg[:500]}
    rep_ = _finalize(conn, dict(a), out)
    conn.execute(text("""UPDATE novrsoc.novrvms_assessments SET state = 'processed', processed_at = now(), new_findings = :n, updated_findings = :u,
                         resolved_findings = :r, uncertain_matches = :q, unsupported_packages = :s, inventory = NULL, error = '', outcome = :oc,
                         coverage = CAST(:cv AS jsonb), warnings = CAST(:w AS jsonb), errors = CAST(:er AS jsonb), inventory_delta = CAST(:dl AS jsonb),
                         findings_summary = CAST(:fs AS jsonb), previous_assessment = :pv WHERE id = :i"""),
                 {"n": out["new"], "u": out["updated"], "r": out["resolved"], "q": out["uncertain"], "s": out["unsupported"], "i": assessment_pk,
                  "oc": rep_["outcome"], "cv": json.dumps(rep_["coverage"]), "w": json.dumps(rep_["warnings"]), "er": json.dumps(rep_["errors"]),
                  "dl": json.dumps(out.get("delta") or {}), "fs": json.dumps(out.get("summary") or {}), "pv": out.get("previous")})
    if a["component_id"]:
        comp.component_event(conn, a["component_id"], a["asset_id"], "report_received", status="processed", actor="novrvms")
    return {"assessment_id": a["assessment_id"], "state": "processed", "duplicate": False, "new_findings": out["new"],
            "updated_findings": out["updated"], "resolved_findings": out["resolved"], "error": ""}


def retry_failed(conn: Connection, assessment_pk: uuid.UUID) -> dict:
    n = conn.execute(text("UPDATE novrsoc.novrvms_assessments SET state = 'queued', error = '' WHERE id = :i AND state = 'failed' AND inventory IS NOT NULL"),
                     {"i": assessment_pk}).rowcount
    if not n:
        raise ApiError(409, "invalid_state", "Only a failed assessment whose payload is retained can be retried.")
    return process_assessment(conn, assessment_pk)


def _process(conn: Connection, a: dict) -> dict:
    asset_id, aid = a["asset_id"], a["id"]
    inv = a["inventory"] or {"packages": [], "removed": []}
    newest = conn.execute(text("""SELECT max(collected_at) FROM novrsoc.novrvms_assessments WHERE asset_id = :a AND state = 'processed' AND id <> :i"""),
                          {"a": asset_id, "i": aid}).scalar()
    if newest is not None and a["collected_at"] < newest:
        return {"new": 0, "updated": 0, "resolved": 0, "uncertain": 0, "unsupported": 0, "superseded": True,    # an older queued result: the inventory is already newer
                "delta": {}, "summary": {}, "previous": None}
    previous = conn.execute(text("""SELECT id FROM novrsoc.novrvms_assessments WHERE asset_id = :a AND state = 'processed' AND id <> :i
                                    AND collected_at <= :t ORDER BY collected_at DESC LIMIT 1"""), {"a": asset_id, "i": aid, "t": a["collected_at"]}).scalar()
    delta = _record_inventory(conn, a, inv, previous)
    for p in inv["packages"]:
        conn.execute(text("""INSERT INTO novrsoc.asset_packages (org_id, asset_id, ecosystem, name, version, arch, source_name, publisher, last_assessment)
                             VALUES (novrsoc.app_org(), :a, :e, :n, :v, :ar, :s, :pub, :i)
                             ON CONFLICT (org_id, asset_id, ecosystem, name, arch) DO UPDATE SET version = EXCLUDED.version, source_name = EXCLUDED.source_name,
                               publisher = EXCLUDED.publisher, last_seen_at = now(), last_assessment = EXCLUDED.last_assessment, present = true"""),
                     {"a": asset_id, "e": p["ecosystem"], "n": p["name"][:300], "v": p["version"][:200], "ar": (p.get("arch") or "")[:40],
                      "s": (p.get("source") or "")[:300], "pub": (p.get("publisher") or "")[:300], "i": aid})
    if a["kind"] == "full":
        conn.execute(text("UPDATE novrsoc.asset_packages SET present = false WHERE asset_id = :a AND present AND last_assessment IS DISTINCT FROM :i"),
                     {"a": asset_id, "i": aid})
    else:
        for name in inv.get("removed", []):
            conn.execute(text("UPDATE novrsoc.asset_packages SET present = false WHERE asset_id = :a AND name = :n AND present"), {"a": asset_id, "n": name})
    out = _match_asset(conn, a)
    out["delta"], out["previous"] = delta, previous
    return out


def _record_inventory(conn: Connection, a: dict, inv: dict, previous: uuid.UUID | None) -> dict:
    """Store what THIS assessment submitted and how it differs from the inventory held before it (never overwritten by a later scan)."""
    asset_id, aid = a["asset_id"], a["id"]
    held = {(r.ecosystem, r.name, r.arch): r.version for r in
            conn.execute(text("SELECT ecosystem, name, arch, version FROM novrsoc.asset_packages WHERE asset_id = :a AND present"), {"a": asset_id}).all()}
    rows, seen = [], set()
    for p in inv["packages"]:
        key = (p["ecosystem"], p["name"][:300], (p.get("arch") or "")[:40])
        seen.add(key)
        old = held.get(key)
        change = "added" if old is None else ("changed" if old != p["version"] else "unchanged")
        rows.append({"k": aid, "e": key[0], "n": key[1], "ar": key[2], "v": p["version"][:200], "pub": (p.get("publisher") or "")[:300], "c": change,
                     "pv": (old or "") if change == "changed" else ""})
    removed_names = set(inv.get("removed", []))
    for key, ver in held.items():
        if key in seen:
            continue
        if a["kind"] == "full" or key[1] in removed_names:
            rows.append({"k": aid, "e": key[0], "n": key[1], "ar": key[2], "v": ver, "pub": "", "c": "removed", "pv": ""})
    conn.execute(text("DELETE FROM novrsoc.novrvms_assessment_packages WHERE assessment_pk = :k"), {"k": aid})
    if rows:
        conn.execute(text("""INSERT INTO novrsoc.novrvms_assessment_packages (org_id, assessment_pk, ecosystem, name, arch, version, publisher, change, previous_version)
                             VALUES (novrsoc.app_org(), :k, :e, :n, :ar, :v, :pub, :c, :pv) ON CONFLICT DO NOTHING"""), rows)
    count = lambda c: sum(1 for r in rows if r["c"] == c)  # noqa: E731
    by_eco: dict[str, int] = {}
    for r in rows:
        if r["c"] != "removed":
            by_eco[r["e"]] = by_eco.get(r["e"], 0) + 1
    return {"baseline": bool(held), "added": count("added"), "changed": count("changed"), "removed": count("removed"), "unchanged": count("unchanged"),
            "by_ecosystem": by_eco, "compared_with": str(previous) if previous else None}


_CLOSED = ("remediated", "accepted_risk", "false_positive")
LIMITATIONS = ["NovrVMS assesses installed packages and updates against vulnerability advisories only. It does not assess configuration weaknesses, "
               "network exposure, kernel or firmware issues beyond package versions, or software that is not in the package inventory."]
WINDOWS_LIMITATIONS = ["Windows: installed programs and hotfix identifiers (KB numbers) are inventoried. Programs are matched only against the advisories "
                       "loaded in NovrSOC; hotfixes are recorded but are not matched against Microsoft advisories in this release.",
                       "Windows remediation is not supported: findings carry a manual remediation path."]


def _finalize(conn: Connection, a: dict, out: dict) -> dict:
    """Decide the outcome and the coverage of a processed assessment. An incomplete assessment is never reported as a clean scan."""
    steps = list((a.get("collection") or {}).get("steps") or [])
    failed = [x for x in steps if x.get("status") in ("failed", "skipped")]
    errors, warnings = [], []
    for x in failed:
        errors.append({"code": "collection_step_failed", "message": f"Collection step '{x.get('name', '?')}' {x.get('status')}"
                                                                    + (f": {x.get('detail')}" if x.get("detail") else "")})
    if not steps:
        warnings.append({"code": "no_collection_detail", "message": "The agent did not report its collection steps (agent older than 1.1.0), "
                                                                    "so completeness of the inventory cannot be confirmed."})
    if out.get("superseded"):
        warnings.append({"code": "superseded", "message": "A newer assessment of this asset was already processed; this older result was recorded but "
                                                           "did not change the inventory or the findings."})
    if out["unsupported"]:
        warnings.append({"code": "unsupported_packages", "message": f"{out['unsupported']} package(s) use a package format that cannot be matched and were not assessed."})
    if out["uncertain"]:
        warnings.append({"code": "uncertain_matches", "message": f"{out['uncertain']} match(es) could not be decided (unparseable version or unclear advisory range)."})
    ecos = sorted({e for e in (_MATCH_ECO.get(k) for k in (out.get("delta") or {}).get("by_ecosystem", {})) if e})
    advisories = conn.execute(text("SELECT count(*) FROM novrsoc.vuln_advisories WHERE ecosystem = ANY(:e)"), {"e": ecos}).scalar() if ecos else 0
    matching_state = "assessed" if advisories else "not_assessed"
    if not advisories:
        warnings.append({"code": "no_advisory_data", "message": "No vulnerability advisory data is loaded for this operating system's package ecosystem, so packages "
                                                                 "were not matched. An empty result here is NOT evidence that the endpoint is free of vulnerabilities."})
    windows = (a.get("os") or {}).get("family") == "windows"
    outcome = "partial" if failed else ("completed_with_warnings" if warnings else "completed")
    coverage = {
        "inventory": {"state": "incomplete" if failed else ("assessed" if steps else "unknown"), "kind": a["kind"], "packages_submitted": a["package_count"],
                      "by_ecosystem": (out.get("delta") or {}).get("by_ecosystem", {}), "steps": steps},
        "vulnerability_matching": {"state": matching_state, "advisory_count": advisories, "ecosystems": ecos},
        "unsupported_packages": out["unsupported"], "uncertain_matches": out["uncertain"],
        "remediation": {"automated_supported": not windows, "reason": "Windows remediation is not supported." if windows else "Linux package upgrades are approval-gated."},
        "limitations": LIMITATIONS + (WINDOWS_LIMITATIONS if windows else [])}
    return {"outcome": outcome, "coverage": coverage, "warnings": warnings, "errors": errors}


def _asset_distro(os_info: dict) -> str:
    fam, vid = (os_info or {}).get("family", ""), (os_info or {}).get("version_id", "")
    return f"{fam}:{vid}" if fam and vid else ""


def _match_asset(conn: Connection, a: dict, *, record: bool = True) -> dict:
    """Match the asset's WHOLE present inventory against all intelligence and reconcile its findings. `a` carries id, asset_id,
    component_id, collected_at and os of the assessment that triggered it."""
    asset_id, aid = a["asset_id"], a["id"]
    asset = conn.execute(text("SELECT criticality, exposure FROM novrsoc.assets WHERE id = :a"), {"a": asset_id}).first()
    rows = conn.execute(text("SELECT ecosystem, name, version, arch, source_name FROM novrsoc.asset_packages WHERE asset_id = :a AND present"), {"a": asset_id}).all()
    pkgs, unsupported = [], 0
    for r in rows:
        eco = _MATCH_ECO.get(r.ecosystem)
        if eco is None:
            unsupported += 1
            continue
        pkgs.append(matching.Package(r.name, r.version, eco, r.arch, r.source_name))
    names = list({n.lower() for p in pkgs for n in (p.name, p.source) if n})
    adv_rows = conn.execute(text("SELECT * FROM novrsoc.vuln_advisories WHERE lower(package_name) = ANY(:n)"), {"n": names}).mappings().all() if names else []
    advs = [matching.Advisory(r["cve_id"], r["ecosystem"], r["package_name"], r["distro"], r["status"], r["introduced"], r["fixed_version"],
                              r["last_affected"], r["source"], r["reference"], r["severity"], float(r["cvss"]) if r["cvss"] is not None else None) for r in adv_rows]
    result = matching.match(pkgs, advs, distro=_asset_distro(a.get("os") or {}))
    ti = _ti(conn, list({m.advisory.cve_id for m in result.matches}))
    conf_rank = {"high": 3, "medium": 2, "low": 1}
    best: dict[tuple[str, str, str], matching.Match] = {}
    sources: dict[tuple[str, str, str], set[str]] = {}
    for m in result.matches:
        key = (m.advisory.cve_id, m.package.ecosystem, m.package.name)
        sources.setdefault(key, {"novrvms"}).add(m.advisory.source)
        if key not in best or conf_rank[m.confidence] > conf_rank[best[key].confidence]:
            best[key] = m
    existing = {(r.cve_id, r.ecosystem, r.package_name): r for r in
                conn.execute(text("SELECT * FROM novrsoc.asset_vulnerabilities WHERE asset_id = :a"), {"a": asset_id}).all()}
    counts = {"new": 0, "updated": 0, "resolved": 0, "uncertain": len(result.uncertain), "unsupported": unsupported}
    snap: list[dict] = []                    # per-finding record of THIS assessment (kept with the assessment, never overwritten)
    collected = a["collected_at"]
    for key, m in best.items():
        t = ti.get(m.advisory.cve_id)
        cvss = float(t.cvss_v3) if t is not None and t.cvss_v3 is not None else m.advisory.cvss
        epss = float(t.epss) if t is not None and t.epss is not None else None
        kev = bool(t.kev) if t is not None else False
        sev = prio.severity_from_cvss(cvss, m.advisory.severity)
        pr = prio.prioritise(cvss=cvss, kev=kev, epss=epss, asset_criticality=asset.criticality if asset else None, fix_available=bool(m.fixed_version),
                             confidence=m.confidence, exposure=asset.exposure if asset else None)
        rng = (f">= {m.advisory.introduced} " if m.advisory.introduced else "") + (f"< {m.fixed_version}" if m.fixed_version else
                                                                                   f"<= {m.advisory.last_affected}" if m.advisory.last_affected else "no fix published")
        guidance = _guidance(m)
        srcs = sorted(sources[key])
        old = existing.get(key)
        common = {"iv": m.package.version, "rg": rng, "fv": m.fixed_version, "sev": sev, "cvss": cvss, "epss": epss, "kev": kev, "p": pr.label, "ps": pr.score,
                  "pf": json.dumps(pr.factors), "cf": m.confidence, "mr": m.reason, "g": json.dumps(guidance), "as_": aid}
        if old is None:
            status = "open" if m.confidence == "low" else ("remediation_recommended" if m.fixed_version else "prioritised")
            vid = conn.execute(text("""INSERT INTO novrsoc.asset_vulnerabilities (org_id, asset_id, component_id, cve_id, ecosystem, package_name, installed_version,
                                       affected_range, fixed_version, severity, cvss, epss, kev, priority, priority_score, priority_factors, confidence,
                                       match_reason, status, detection_sources, guidance, last_assessment)
                                       VALUES (novrsoc.app_org(), :a, :c, :cve, :eco, :pn, :iv, :rg, :fv, :sev, :cvss, :epss, :kev, :p, :ps, CAST(:pf AS jsonb), :cf,
                                       :mr, :st, :src, CAST(:g AS jsonb), :as_) RETURNING id"""),
                               {**common, "a": asset_id, "c": a["component_id"], "cve": key[0], "eco": key[1], "pn": key[2], "st": status, "src": srcs}).scalar()
            _event(conn, vid, "detected", to=status, assessment=aid, details={"installed": m.package.version, "fixed": m.fixed_version, "confidence": m.confidence,
                                                                             "reason": m.reason, "sources": srcs, "priority_missing": pr.missing})
            counts["new"] += 1
            snap.append({"v": vid, "c": "new", "cve": key[0], "eco": key[1], "pn": key[2], "sev": sev, "psev": None, "iv": m.package.version, "pv": "",
                         "fv": m.fixed_version, "cf": m.confidence, "st": status, "ev": m.reason})
            continue
        status = old.status
        if old.status == "remediated":
            status = "reopened"
            _event(conn, old.id, "reappeared", frm=old.status, to=status, assessment=aid, details={"installed": m.package.version})
        changed = (old.installed_version != m.package.version or old.fixed_version != m.fixed_version or old.severity != sev or old.priority != pr.label
                   or old.confidence != m.confidence)
        conn.execute(text("""UPDATE novrsoc.asset_vulnerabilities SET installed_version = :iv, affected_range = :rg, fixed_version = :fv, severity = :sev, cvss = :cvss,
                             epss = :epss, kev = :kev, priority = :p, priority_score = :ps, priority_factors = CAST(:pf AS jsonb), confidence = :cf, match_reason = :mr,
                             detection_sources = :src, guidance = CAST(:g AS jsonb), status = :st, last_assessment = :as_, last_observed_at = now(), updated_at = now(),
                             closed_at = CASE WHEN :st = 'reopened' THEN NULL ELSE closed_at END WHERE id = :i"""),
                     {**common, "i": old.id, "src": sorted(set(old.detection_sources) | set(srcs)), "st": status})
        snap.append({"v": old.id, "c": "reopened" if old.status == "remediated" else "continuing", "cve": key[0], "eco": key[1], "pn": key[2], "sev": sev,
                     "psev": old.severity if old.severity != sev else None, "iv": m.package.version, "pv": old.installed_version if old.installed_version != m.package.version else "",
                     "fv": m.fixed_version, "cf": m.confidence, "st": status, "ev": m.reason})
        if changed:
            _event(conn, old.id, "updated", assessment=aid, details={"installed": m.package.version, "fixed": m.fixed_version, "severity": sev, "priority": pr.label})
            counts["updated"] += 1
        _verify_after_match(conn, old, aid, collected, still_vulnerable=True)
    # findings that no longer match: close only on evidence
    pkg_now = {(r.ecosystem, r.name): r.version for r in rows}
    for key, old in existing.items():
        if key in best or old.status in ("remediated", "accepted_risk", "false_positive"):
            continue
        now_v = next((pkg_now[(e, key[2])] for e in ("dpkg", "rpm", "windows", "generic", "apk") if (e, key[2]) in pkg_now), None)
        if now_v is None:
            reason, new_status = "the vulnerable package is no longer installed", "remediated"
        elif now_v != old.installed_version:
            reason, new_status = f"the installed version changed from {old.installed_version} to {now_v} and is no longer affected", "remediated"
        else:
            reason, new_status = "the vulnerability intelligence no longer lists this package version as affected", "false_positive"
        if new_status == "remediated":
            conn.execute(text("""UPDATE novrsoc.asset_vulnerabilities SET status = 'remediated', closed_at = now(), closed_by_label = 'novrvms assessment',
                                 last_assessment = :s, updated_at = now() WHERE id = :i"""), {"i": old.id, "s": aid})
        else:
            conn.execute(text("""UPDATE novrsoc.asset_vulnerabilities SET status = 'false_positive', closed_at = now(), closed_by_label = 'novrvms assessment',
                                 justification = :j, last_assessment = :s, updated_at = now() WHERE id = :i"""),
                         {"i": old.id, "s": aid, "j": ("Closed automatically: " + reason)[:2000]})
        _event(conn, old.id, "not_observed", frm=old.status, to=new_status, assessment=aid, details={"reason": reason, "installed_now": now_v})
        snap.append({"v": old.id, "c": "resolved", "cve": key[0], "eco": key[1], "pn": key[2], "sev": old.severity, "psev": None, "iv": now_v or old.installed_version,
                     "pv": old.installed_version, "fv": old.fixed_version, "cf": old.confidence, "st": new_status, "ev": reason})
        _verify_after_match(conn, old, aid, collected, still_vulnerable=False)
        counts["resolved"] += 1
    if record:
        conn.execute(text("DELETE FROM novrsoc.novrvms_assessment_findings WHERE assessment_pk = :k"), {"k": aid})
        if snap:
            conn.execute(text("""INSERT INTO novrsoc.novrvms_assessment_findings (org_id, assessment_pk, vulnerability_id, change, cve_id, ecosystem, package_name, severity,
                                 previous_severity, installed_version, previous_version, fixed_version, confidence, status_after, evidence)
                                 VALUES (novrsoc.app_org(), :k, :v, :c, :cve, :eco, :pn, :sev, :psev, :iv, :pv, :fv, :cf, :st, :ev) ON CONFLICT DO NOTHING"""),
                         [{**x, "k": aid, "ev": (x["ev"] or "")[:600]} for x in snap])
    live = [x for x in snap if x["c"] != "resolved"]
    counts["summary"] = {"total_observed": len(live),
                         "by_severity": {sv: sum(1 for x in live if x["sev"] == sv) for sv in ("critical", "high", "medium", "low", "info")},
                         "by_change": {c: sum(1 for x in snap if x["c"] == c) for c in ("new", "continuing", "reopened", "resolved")},
                         "severity_changed": sum(1 for x in snap if x["psev"])}
    return counts


def _verify_after_match(conn: Connection, old, aid, collected: datetime, *, still_vulnerable: bool) -> None:
    """A remediation is verified only by an assessment collected AFTER the action finished."""
    act = conn.execute(text("""SELECT id, finished_at FROM novrsoc.remediation_actions WHERE vulnerability_id = :v AND state = 'verification_pending'
                               FOR UPDATE"""), {"v": old.id}).first()
    if act is None or act.finished_at is None or collected < act.finished_at:
        return
    if still_vulnerable:
        conn.execute(text("UPDATE novrsoc.remediation_actions SET state = 'verification_failed', verification_assessment = :s, updated_at = now() WHERE id = :i"),
                     {"i": act.id, "s": aid})
        conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = 'failed', updated_at = now() WHERE id = :i"), {"i": old.id})
        _event(conn, old.id, "verification_failed", frm="verification_pending", to="failed", assessment=aid,
               details={"remediation_id": str(act.id), "note": "The reassessment still shows the vulnerable version."})
    else:
        conn.execute(text("UPDATE novrsoc.remediation_actions SET state = 'verified', verification_assessment = :s, updated_at = now() WHERE id = :i"),
                     {"i": act.id, "s": aid})
        _event(conn, old.id, "verified", frm="verification_pending", to="remediated", assessment=aid, details={"remediation_id": str(act.id)})


def _guidance(m: matching.Match) -> dict:
    g: dict[str, Any] = {"fixed_version": m.fixed_version, "reference": m.advisory.reference,
                         "verification": "Run a NovrVMS reassessment: the installed version must be at or above the fixed version, or the package removed."}
    if m.fixed_version:
        g["recommendation"] = f"Upgrade {m.package.name} to {m.fixed_version} or later using the endpoint's package manager."
        g["manual_path"] = (f"Update {m.package.name} to {m.fixed_version} or later through your distribution's update channel, schedule any required restart, "
                            "then reassess.")
    else:
        g["recommendation"] = "No fixed version is published yet. Apply the vendor's mitigation or accept the risk with a recorded justification."
        g["manual_path"] = "Follow the vendor advisory for mitigations; there is no package fix to apply."
    return g


# ---------------------------------------------------------------------------------------------------- remediation

def automated_support(conn: Connection, vuln) -> tuple[bool, str]:
    if vuln.ecosystem not in ("dpkg", "rpm"):
        return False, "Automated remediation is supported only for dpkg and rpm packages; follow the manual path."
    if not vuln.fixed_version:
        return False, "No fixed version is published."
    if vuln.confidence == "low":
        return False, "The finding is unconfirmed (upstream range only). Confirm it first."
    c = novrvms_component(conn, vuln.asset_id)
    if c is None or c.status in ("failed", "disconnected"):
        return False, "The NovrVMS agent on this asset is not healthy."
    enabled, mgrs = remediation_capability(conn, c.id)
    if not enabled:
        return False, "Remediation is disabled in this endpoint's local agent policy."
    wanted = {"apt"} if vuln.ecosystem == "dpkg" else {"dnf", "yum"}
    if mgrs and not wanted & set(mgrs):
        return False, "The endpoint reports no matching package manager."
    return True, ""


def propose_remediation(conn: Connection, vuln_id: uuid.UUID, *, actor: str, actor_id: uuid.UUID | None, note: str = "") -> uuid.UUID:
    v = conn.execute(text("""SELECT v.*, a.display_name AS asset_name FROM novrsoc.asset_vulnerabilities v JOIN novrsoc.assets a ON a.id = v.asset_id
                             WHERE v.id = :i FOR UPDATE OF v"""), {"i": vuln_id}).first()
    if v is None:
        raise ApiError(404, "not_found", "Finding not found")
    if v.status not in ("confirmed", "prioritised", "remediation_recommended", "reopened", "failed"):
        raise ApiError(409, "invalid_state", f"A finding in status '{v.status}' cannot be remediated now.")
    ok, why = automated_support(conn, v)
    if not ok:
        raise ApiError(409, "manual_remediation", why)
    if not SAFE_NAME.match(v.package_name) or not SAFE_VERSION.match(v.fixed_version):
        raise ApiError(409, "manual_remediation", "The package name or fixed version has characters that are not safe to hand to an agent.")
    preview = (f"Upgrade package {v.package_name} ({v.ecosystem}) from {v.installed_version} to {v.fixed_version} or later on {v.asset_name} "
               f"using the endpoint's package manager. The endpoint is reassessed afterwards; the finding closes only if the reassessment confirms it.")
    rid = conn.execute(text("""INSERT INTO novrsoc.remediation_actions (org_id, vulnerability_id, asset_id, operation, params, preview, requested_by, requested_label)
                               VALUES (novrsoc.app_org(), :v, :a, 'package_upgrade', CAST(:p AS jsonb), :pv, :u, :l) RETURNING id"""),
                       {"v": vuln_id, "a": v.asset_id, "p": json.dumps({"package": v.package_name, "ecosystem": v.ecosystem, "target_version": v.fixed_version,
                                                                        "note": note[:1000]}), "pv": preview, "u": actor_id, "l": actor[:200]}).scalar()
    conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = 'awaiting_approval', updated_at = now() WHERE id = :i"), {"i": vuln_id})
    _event(conn, vuln_id, "remediation", frm=v.status, to="awaiting_approval", actor=actor, details={"remediation_id": str(rid), "preview": preview})
    return rid


def decide_remediation(conn: Connection, rid: uuid.UUID, *, approve: bool, actor: str, actor_id: uuid.UUID | None, note: str = "",
                       scheduled_for: datetime | None = None) -> str:
    a = conn.execute(text("SELECT * FROM novrsoc.remediation_actions WHERE id = :i FOR UPDATE"), {"i": rid}).first()
    if a is None:
        raise ApiError(404, "not_found", "Remediation action not found")
    if a.state != "awaiting_approval":
        raise ApiError(409, "invalid_state", f"The action is '{a.state}', not awaiting approval.")
    v = conn.execute(text("SELECT * FROM novrsoc.asset_vulnerabilities WHERE id = :i FOR UPDATE"), {"i": a.vulnerability_id}).first()
    if approve and actor_id is not None and a.requested_by == actor_id:
        raise ApiError(409, "self_approval", "A remediation cannot be approved by the person who proposed it.")
    if not approve:
        conn.execute(text("""UPDATE novrsoc.remediation_actions SET state = 'rejected', decided_by = :u, decided_label = :l, decided_at = now(),
                             decision_note = :n, updated_at = now() WHERE id = :i"""), {"i": rid, "u": actor_id, "l": actor[:200], "n": note[:1000]})
        _restore_status(conn, v, actor, "rejected")
        return "rejected"
    ok, why = automated_support(conn, v)
    if not ok:
        raise ApiError(409, "manual_remediation", why)
    now = _now()
    when = scheduled_for if scheduled_for and scheduled_for > now else None
    if when and when > now + timedelta(days=30):
        raise ApiError(422, "invalid_schedule", "A remediation can be scheduled at most 30 days ahead.")
    state = "scheduled" if when else "approved"
    conn.execute(text("""UPDATE novrsoc.remediation_actions SET state = :s, decided_by = :u, decided_label = :l, decided_at = now(), decision_note = :n,
                         scheduled_for = :w, updated_at = now() WHERE id = :i"""), {"i": rid, "s": state, "u": actor_id, "l": actor[:200], "n": note[:1000], "w": when})
    conn.execute(text("""INSERT INTO novrsoc.agent_commands (org_id, asset_id, kind, remediation_id, params, not_before, expires_at)
                         VALUES (novrsoc.app_org(), :a, 'remediate', :r, CAST(:p AS jsonb), :nb, :e)"""),
                 {"a": a.asset_id, "r": rid, "p": json.dumps(a.params), "nb": when or now, "e": (when or now) + COMMAND_TTL})
    conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = :s, updated_at = now() WHERE id = :i"), {"i": v.id, "s": state})
    _event(conn, v.id, "remediation", frm="awaiting_approval", to=state, actor=actor, details={"remediation_id": str(rid), "approved": True, "scheduled_for": when})
    return state


def _restore_status(conn: Connection, v, actor: str, why: str) -> None:
    back = "remediation_recommended" if v.fixed_version and v.confidence != "low" else "prioritised"
    conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = :s, updated_at = now() WHERE id = :i"), {"s": back, "i": v.id})
    _event(conn, v.id, "remediation", frm=v.status, to=back, actor=actor, details={"outcome": why})


def cancel_remediation(conn: Connection, rid: uuid.UUID, *, actor: str) -> None:
    a = conn.execute(text("SELECT * FROM novrsoc.remediation_actions WHERE id = :i FOR UPDATE"), {"i": rid}).first()
    if a is None:
        raise ApiError(404, "not_found", "Remediation action not found")
    if a.state not in ("awaiting_approval", "approved", "scheduled"):
        raise ApiError(409, "invalid_state", f"An action that is '{a.state}' can no longer be cancelled.")
    cur = conn.execute(text("UPDATE novrsoc.agent_commands SET state = 'cancelled', finished_at = now() WHERE remediation_id = :r AND state = 'pending'"), {"r": rid}).rowcount
    if a.state != "awaiting_approval" and cur == 0:
        raise ApiError(409, "invalid_state", "The agent already collected this command and it cannot be cancelled.")
    conn.execute(text("UPDATE novrsoc.remediation_actions SET state = 'cancelled', updated_at = now() WHERE id = :i"), {"i": rid})
    v = conn.execute(text("SELECT * FROM novrsoc.asset_vulnerabilities WHERE id = :i FOR UPDATE"), {"i": a.vulnerability_id}).first()
    _restore_status(conn, v, actor, "cancelled")


def retry_remediation(conn: Connection, rid: uuid.UUID, *, actor: str, actor_id: uuid.UUID | None) -> uuid.UUID:
    """A retry is a NEW proposal that needs approval again; the attempt count carries over."""
    a = conn.execute(text("SELECT * FROM novrsoc.remediation_actions WHERE id = :i FOR UPDATE"), {"i": rid}).first()
    if a is None:
        raise ApiError(404, "not_found", "Remediation action not found")
    if a.state not in ("failed", "verification_failed", "expired"):
        raise ApiError(409, "invalid_state", "Only a failed or expired action can be retried.")
    if a.attempts >= a.max_attempts:
        raise ApiError(409, "retries_exhausted", "The attempt limit was reached; remediate manually or accept the risk.")
    new = propose_remediation(conn, a.vulnerability_id, actor=actor, actor_id=actor_id, note=f"retry of {rid}")
    conn.execute(text("UPDATE novrsoc.remediation_actions SET attempts = :n, max_attempts = :m WHERE id = :i"), {"n": a.attempts, "m": a.max_attempts, "i": new})
    return new


def fetch_commands(conn: Connection, asset_id: uuid.UUID) -> list[dict]:
    """Hand the agent its due commands. Each is delivered once (`delivered`) and never repeated."""
    now = _now()
    conn.execute(text("UPDATE novrsoc.agent_commands SET state = 'expired', finished_at = now() WHERE asset_id = :a AND state = 'pending' AND expires_at <= :n"),
                 {"a": asset_id, "n": now})
    rows = conn.execute(text("""SELECT c.id, c.kind, c.params, c.expires_at, c.remediation_id, r.timeout_seconds FROM novrsoc.agent_commands c
                                LEFT JOIN novrsoc.remediation_actions r ON r.id = c.remediation_id
                                WHERE c.asset_id = :a AND c.state = 'pending' AND c.not_before <= :n AND
                                      (c.remediation_id IS NULL OR r.state IN ('approved', 'scheduled'))
                                ORDER BY c.created_at LIMIT 5 FOR UPDATE OF c SKIP LOCKED"""), {"a": asset_id, "n": now}).all()
    out = []
    for r in rows:
        conn.execute(text("UPDATE novrsoc.agent_commands SET state = 'delivered', delivered_at = now() WHERE id = :i"), {"i": r.id})
        item = {"id": r.id, "kind": r.kind, "expires_at": r.expires_at, "timeout_seconds": r.timeout_seconds or 900}
        if r.kind == "remediate":
            p = r.params
            item.update(operation="package_upgrade", package=p["package"], ecosystem=p["ecosystem"], target_version=p["target_version"])
            conn.execute(text("""UPDATE novrsoc.remediation_actions SET state = 'running', started_at = now(), attempts = attempts + 1, updated_at = now() WHERE id = :i"""),
                         {"i": r.remediation_id})
            vid = conn.execute(text("""UPDATE novrsoc.asset_vulnerabilities SET status = 'in_progress', updated_at = now() WHERE id =
                                       (SELECT vulnerability_id FROM novrsoc.remediation_actions WHERE id = :i) RETURNING id"""), {"i": r.remediation_id}).scalar()
            _event(conn, vid, "remediation", to="in_progress", details={"remediation_id": str(r.remediation_id), "command": str(r.id)})
        out.append(item)
    return out


def command_result(conn: Connection, asset_id: uuid.UUID, command_id: uuid.UUID, body: dict) -> str:
    c = conn.execute(text("SELECT * FROM novrsoc.agent_commands WHERE id = :i AND asset_id = :a FOR UPDATE"), {"i": command_id, "a": asset_id}).first()
    if c is None:
        raise ApiError(404, "not_found", "Command not found")
    if c.state in ("completed", "failed"):
        return c.state                                      # idempotent: a repeated report changes nothing
    if c.state != "delivered":
        raise ApiError(409, "invalid_state", f"The command is '{c.state}'.")
    ok = body["outcome"] == "succeeded"
    conn.execute(text("UPDATE novrsoc.agent_commands SET state = :s, finished_at = now() WHERE id = :i"), {"s": "completed" if ok else "failed", "i": command_id})
    if c.remediation_id is None:
        return "completed" if ok else "failed"
    act = conn.execute(text("SELECT * FROM novrsoc.remediation_actions WHERE id = :i FOR UPDATE"), {"i": c.remediation_id}).first()
    tail = (body.get("output_tail") or "")[-4000:]
    new_state = "verification_pending" if ok else "failed"
    conn.execute(text("""UPDATE novrsoc.remediation_actions SET state = :s, finished_at = now(), exit_code = :x, error_code = :e,
                         result = CAST(:r AS jsonb), updated_at = now() WHERE id = :i"""),
                 {"s": new_state, "x": body.get("exit_code"), "e": (body.get("error_code") or "")[:60],
                  "r": json.dumps({"outcome": body["outcome"], "output_tail": tail}), "i": act.id})
    vstatus = "verification_pending" if ok else "failed"
    conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = :s, updated_at = now() WHERE id = :i"), {"s": vstatus, "i": act.vulnerability_id})
    _event(conn, act.vulnerability_id, "remediation", frm="in_progress", to=vstatus,
           details={"remediation_id": str(act.id), "outcome": body["outcome"], "exit_code": body.get("exit_code")})
    if ok:
        request_assessment(conn, asset_id, reason=f"verify remediation {act.id}")          # verification is a fresh assessment, not the agent's word
    return new_state


def sweep(conn: Connection) -> dict:
    """Jobs worker: expire commands the agent never collected and fail ones it collected but never reported (timeout)."""
    pending = conn.execute(text("""UPDATE novrsoc.agent_commands SET state = 'expired', finished_at = now() WHERE state = 'pending' AND expires_at <= now()
                                   RETURNING remediation_id""")).all()
    for r in pending:
        if r.remediation_id:
            a = conn.execute(text("""UPDATE novrsoc.remediation_actions SET state = 'expired', updated_at = now() WHERE id = :i AND state IN ('approved', 'scheduled')
                                     RETURNING vulnerability_id"""), {"i": r.remediation_id}).first()
            if a:
                conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = 'failed', updated_at = now() WHERE id = :i"), {"i": a.vulnerability_id})
                _event(conn, a.vulnerability_id, "remediation", to="failed",
                       details={"remediation_id": str(r.remediation_id), "reason": "the agent never collected the command"})
    timed = conn.execute(text("""UPDATE novrsoc.agent_commands c SET state = 'failed', finished_at = now() FROM novrsoc.remediation_actions r
                                 WHERE c.remediation_id = r.id AND c.state = 'delivered' AND r.state = 'running'
                                   AND c.delivered_at + make_interval(secs => r.timeout_seconds + 120) < now() RETURNING c.remediation_id""")).all()
    for r in timed:
        a = conn.execute(text("""UPDATE novrsoc.remediation_actions SET state = 'failed', error_code = 'timeout', finished_at = now(), updated_at = now()
                                 WHERE id = :i RETURNING vulnerability_id"""), {"i": r.remediation_id}).first()
        conn.execute(text("UPDATE novrsoc.asset_vulnerabilities SET status = 'failed', updated_at = now() WHERE id = :i"), {"i": a.vulnerability_id})
        _event(conn, a.vulnerability_id, "remediation", to="failed", details={"remediation_id": str(r.remediation_id), "reason": "timeout"})
    stuck = conn.execute(text("""UPDATE novrsoc.novrvms_assessments SET state = 'failed', outcome = 'interrupted', processed_at = now(),
                                 error = 'Processing was interrupted and did not finish.',
                                 errors = '[{"code": "interrupted", "message": "Processing started but never finished (the worker stopped); retry the assessment."}]'::jsonb
                                 WHERE state = 'processing' AND received_at < now() - interval '1 hour'""")).rowcount
    return {"expired": len(pending), "timed_out": len(timed), "interrupted": stuck}


def change_status(conn: Connection, vid: uuid.UUID, status: str, justification: str, *, actor: str) -> str:
    v = conn.execute(text("SELECT * FROM novrsoc.asset_vulnerabilities WHERE id = :i FOR UPDATE"), {"i": vid}).first()
    if v is None:
        raise ApiError(404, "not_found", "Finding not found")
    if conn.execute(text("SELECT 1 FROM novrsoc.remediation_actions WHERE vulnerability_id = :i AND state = ANY(:s)"), {"i": vid, "s": list(OPEN_REMEDIATION)}).first():
        raise ApiError(409, "remediation_open", "Cancel or finish the open remediation action first.")
    if status in ("accepted_risk", "false_positive") and len(justification.strip()) < 10:
        raise ApiError(422, "justification_required", "A justification of at least 10 characters is required.")
    if status == "confirmed" and v.status != "open":
        raise ApiError(409, "invalid_state", "Only an unconfirmed finding can be confirmed.")
    if status == "reopened" and v.status not in ("accepted_risk", "false_positive", "remediated"):
        raise ApiError(409, "invalid_state", "Only a closed finding can be reopened.")
    final = status
    if status == "confirmed":
        final = "remediation_recommended" if v.fixed_version else "prioritised"
    conn.execute(text("""UPDATE novrsoc.asset_vulnerabilities SET status = :s, justification = CASE WHEN :s IN ('accepted_risk', 'false_positive') THEN :j ELSE justification END,
                         closed_at = CASE WHEN :s IN ('accepted_risk', 'false_positive') THEN now() WHEN :s = 'reopened' THEN NULL ELSE closed_at END,
                         closed_by_label = CASE WHEN :s IN ('accepted_risk', 'false_positive') THEN :a ELSE closed_by_label END, updated_at = now() WHERE id = :i"""),
                 {"s": final, "j": justification.strip()[:2000], "a": actor[:200], "i": vid})
    _event(conn, vid, "status", frm=v.status, to=final, actor=actor, details={"requested": status, "justification": justification.strip()[:2000]})
    return final


def import_advisories(conn: Connection, source: str, items: list[dict], *, actor_id: uuid.UUID | None) -> dict:
    imported = updated = 0
    for it in items:
        if it["status"] == "fixed" and not it.get("fixed_version"):
            raise ApiError(422, "invalid_advisory", f"{it['cve_id']}: a 'fixed' advisory needs a fixed_version.")
        for f in ("fixed_version", "introduced", "last_affected"):
            if it.get(f):
                try:
                    versions.compare(it["ecosystem"], it[f], it[f])
                except ValueError:
                    raise ApiError(422, "invalid_advisory", f"{it['cve_id']}: {f} is not a valid {it['ecosystem']} version.")
        inserted = conn.execute(text("""INSERT INTO novrsoc.vuln_advisories (org_id, cve_id, ecosystem, package_name, distro, status, introduced, fixed_version, last_affected,
                                 severity, cvss, source, reference, summary, imported_by)
                                 VALUES (novrsoc.app_org(), :cve, :eco, :pn, :d, :st, :i, :f, :l, :sev, :cvss, :src, :ref, :sum, :u)
                                 ON CONFLICT (org_id, cve_id, ecosystem, lower(package_name), distro, source) DO UPDATE SET status = EXCLUDED.status,
                                   introduced = EXCLUDED.introduced, fixed_version = EXCLUDED.fixed_version, last_affected = EXCLUDED.last_affected,
                                   severity = EXCLUDED.severity, cvss = EXCLUDED.cvss, reference = EXCLUDED.reference, summary = EXCLUDED.summary,
                                   imported_at = now() RETURNING (xmax = 0) AS inserted"""),
                                {"cve": it["cve_id"], "eco": it["ecosystem"], "pn": it["package_name"], "d": it.get("distro", ""), "st": it["status"],
                                 "i": it.get("introduced"), "f": it.get("fixed_version"), "l": it.get("last_affected"), "sev": it.get("severity", "medium"),
                                 "cvss": it.get("cvss"), "src": source, "ref": it.get("reference", ""), "sum": it.get("summary", ""), "u": actor_id}).scalar()
        imported += 1 if inserted else 0
        updated += 0 if inserted else 1
    assets = conn.execute(text("SELECT DISTINCT asset_id FROM novrsoc.asset_packages WHERE present AND lower(name) = ANY(:n)"),
                          {"n": list({i["package_name"].lower() for i in items})}).scalars().all()
    for aid in assets:                                      # new intelligence is applied to inventories already held
        last = conn.execute(text("""SELECT id, asset_id, component_id, collected_at, os FROM novrsoc.novrvms_assessments WHERE asset_id = :a AND state = 'processed'
                                    ORDER BY collected_at DESC LIMIT 1"""), {"a": aid}).mappings().first()
        if last is not None:
            _match_asset(conn, dict(last), record=False)         # new intelligence changes the CURRENT findings, never an earlier assessment's report
    return {"imported": imported, "updated": updated, "rematched_assets": len(assets)}
