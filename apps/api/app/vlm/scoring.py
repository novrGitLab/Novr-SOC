"""Finding scoring and evidence: CVE intelligence lookup, formula 2.0 refresh, per-source evidence.

Stored risk follows NOVRSOC_VLM_RISK_V2. With it off `refresh_*` only fills the explanation columns (`exploitability`,
`risk_factors`) and never touches `risk_score` or `priority`. With it on, findings a scan has just reported are stored with formula 2.0
and every changed score is first copied to `vlm_risk_history`. Findings that already exist are NOT bulk-rewritten here: the background
batch only explains them; moving their stored score is a controlled, resumable run (`app.vlm.risk_migration`) that is dry-run first.
"""
from __future__ import annotations

import hashlib
import json
import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.config import get_settings
from app.vlm import risk

_CLOSED = "('verified', 'risk_accepted', 'false_positive')"


def intel_for(conn: Connection, cves: list[str]) -> tuple[bool, float | None, bool]:
    """(kev, highest EPSS, intelligence known) over the CVEs, from the newest record of each CVE."""
    if not cves:
        return False, None, False
    rows = conn.execute(text("""SELECT DISTINCT ON (cve_id) cve_id, kev, epss FROM novrsoc.ti_cve_records WHERE cve_id = ANY(:c)
                                ORDER BY cve_id, captured_at DESC"""), {"c": cves}).all()
    if not rows:
        return False, None, False
    epss = [float(r.epss) for r in rows if r.epss is not None]
    return any(r.kev for r in rows), (max(epss) if epss else None), True


def _context(conn: Connection, f) -> dict:
    a = conn.execute(text("SELECT criticality, exposure FROM novrsoc.assets WHERE id = :i"), {"i": f.asset_id}).first() if f.asset_id else None
    sources = conn.execute(text("""SELECT count(DISTINCT source) FROM novrsoc.vms_findings WHERE group_key = :g AND status NOT IN """ + _CLOSED),  # nosec B608 - _CLOSED is a module constant
                           {"g": f.group_key}).scalar() or 1
    kev, epss, known = intel_for(conn, list(f.cves or []))
    return {"severity": f.severity, "cvss": float(f.cvss) if f.cvss is not None else None, "epss": epss, "kev": kev,
            "exposure": a.exposure if a else "unknown", "criticality": a.criticality if a else "medium", "sources": sources,
            "authenticated": bool(f.authenticated_confirmation), "cves": list(f.cves or []), "intel_known": known}


def explain_row(conn: Connection, f) -> dict:
    out = risk.explain(**_context(conn, f))
    out["stored_score"], out["stored_priority"] = f.risk_score, f.priority
    out["applied"] = f.risk_factors.get("formula_version") == risk.FORMULA if f.risk_factors else False
    return out


def refresh_findings(conn: Connection, where_sql: str, params: dict, limit: int = 500, *, allow_apply: bool = True) -> int:
    """Recompute the explanation of open findings matching a FIXED where clause (callers pass constants only)."""
    apply = get_settings().vlm_risk_v2 and allow_apply
    rows = conn.execute(text("SELECT * FROM novrsoc.vms_findings WHERE status NOT IN " + _CLOSED + " AND (" + where_sql + ") LIMIT :n"),  # nosec B608  # where_sql is a constant of this module's callers; values bound
                        {**params, "n": limit}).all()
    for f in rows:
        e = risk.explain(**_context(conn, f))
        factors = {"formula_version": risk.FORMULA, "base": e["base"], "factors": e["factors"], "missing": e["missing"], "epss": e["epss"]}
        if apply:
            if (f.risk_score, f.priority) != (e["score"], e["priority"]):
                conn.execute(text("""INSERT INTO novrsoc.vlm_risk_history (org_id, run_id, finding_id, old_score, old_priority, new_score, new_priority, applied)
                                     VALUES (:o, NULL, :i, :os, :op, :ns, :np, true)"""), {"o": f.org_id, "i": f.id, "os": f.risk_score, "op": f.priority, "ns": e["score"], "np": e["priority"]})
            conn.execute(text("""UPDATE novrsoc.vms_findings SET exploitability = :x, risk_factors = CAST(:rf AS jsonb), risk_score = :s, priority = :p
                                 WHERE id = :i"""), {"x": e["exploitability"], "rf": json.dumps(factors), "s": e["score"], "p": e["priority"], "i": f.id})
            conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET priority = :p WHERE finding_id = :i AND status IN ('open', 'in_progress')"),
                         {"p": e["priority"], "i": f.id})
        else:
            conn.execute(text("UPDATE novrsoc.vms_findings SET exploitability = :x, risk_factors = CAST(:rf AS jsonb) WHERE id = :i"),
                         {"x": e["exploitability"], "rf": json.dumps(factors), "i": f.id})
    return len(rows)


def refresh_for_job(conn: Connection, job_id: uuid.UUID) -> int:
    return refresh_findings(conn, "last_job_id = :j", {"j": job_id}, limit=5000)


def refresh_stale_batch(conn: Connection, limit: int = 500) -> int:
    """Findings never explained (or explained before the current formula): the jobs worker calls this a batch at a time."""
    return refresh_findings(conn, "coalesce(risk_factors->>'formula_version', '') <> :v", {"v": risk.FORMULA}, limit=limit, allow_apply=False)


def record_evidence(conn: Connection, finding_id: uuid.UUID, *, source: str, engine: str, authenticated: bool, summary: str, detail: str,
                    job_id: uuid.UUID | None, solution: str = "", qod: int | None = None) -> None:
    """Keep what one source reported for a finding. Idempotent: the same content from the same source is stored once."""
    summary, detail = (summary or "")[:2000], (detail or "")[:4000]
    solution = (solution or "")[:2000]
    h = hashlib.sha256(f"{source}|{engine}|{summary}|{detail}|{solution}".encode()).hexdigest()
    conn.execute(text("""INSERT INTO novrsoc.vlm_finding_evidence (org_id, finding_id, source, engine, authenticated, summary, detail, solution, qod,
                                                                    evidence_hash, job_id)
                         VALUES (novrsoc.app_org(), :f, :s, :e, :a, :su, :d, :so, :q, :h, :j)
                         ON CONFLICT (finding_id, source, evidence_hash) DO UPDATE SET observed_at = now(), job_id = EXCLUDED.job_id"""),
                 {"f": finding_id, "s": source[:40], "e": engine[:40], "a": authenticated, "su": summary, "d": detail, "so": solution, "q": qod,
                  "h": h, "j": job_id})
    if authenticated:
        conn.execute(text("UPDATE novrsoc.vms_findings SET authenticated_confirmation = true WHERE id = :i AND NOT authenticated_confirmation"),
                     {"i": finding_id})
