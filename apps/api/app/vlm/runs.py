"""Scan runs: one guided request becomes a plan, the plan becomes VMS scan jobs, a finished stage releases the next.

A run never runs anything itself. Each executable stage is an ordinary `vms_scan_jobs` row, so every existing control applies
unchanged: the approved scope (checked at request, at claim and at ingest), the organization's scan policy (windows, protected
networks, caps), the platform concurrency limits, and the audit trail. The run row only records the plan and ties the jobs together.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.config import Settings
from app.vlm import profiles

_NS = uuid.UUID("5d6b0d9e-6a53-4f5d-9d0e-4f6a3b2c1a01")


def run_id_for(org_id: uuid.UUID, key: str) -> uuid.UUID:
    return uuid.uuid5(_NS, f"{org_id}|{key}")


def capabilities(settings: Settings) -> profiles.Capabilities:
    return profiles.Capabilities(discovery_engines=settings.vlm_discovery, nuclei=False,
                                 wazuh_live=settings.wazuh_mode == "live")


def stage_key(run_id: uuid.UUID, stage: str) -> str:
    return f"vlm-{run_id}-{stage}"[:128]


def create_job(conn: Connection, *, run_id: uuid.UUID, org_id: uuid.UUID, scope_id: uuid.UUID, stage: dict, targets: list[str],
               requested_by: uuid.UUID, rate: int | None, credential_id: uuid.UUID | None, profile: str) -> uuid.UUID:
    gb_profile = stage.get("profile") or "standard"
    row = conn.execute(text("""INSERT INTO novrsoc.vms_scan_jobs (org_id, scope_id, activity, targets, profile, idempotency_key, requested_by,
                                                                  max_rate_pps, progress, credential_id, vlm_run_id, vlm_stage)
                               VALUES (:o, :s, :a, :t, :pr, :k, :u, :rate, CAST(:pg AS jsonb), :cred, :run, :st)
                               ON CONFLICT (org_id, idempotency_key) DO UPDATE SET idempotency_key = EXCLUDED.idempotency_key
                               RETURNING id"""),
                       {"o": org_id, "s": scope_id, "a": stage["activity"], "t": [t.lower() for t in targets],
                        "pr": gb_profile if stage["activity"] in ("vuln_openvas", "ports") else "standard",
                        "k": stage_key(run_id, stage["key"]), "u": requested_by, "rate": rate,
                        "pg": json.dumps({"targets_total": len(targets), "targets_reported": 0, "outcomes": {}, "vlm_profile": profile}),
                        "cred": credential_id if stage["activity"] == "vuln_openvas" else None, "run": run_id, "st": stage["key"]}).one()
    return row.id


def _wazuh_state(conn: Connection, created_at: datetime) -> tuple[str, str, datetime | None]:
    r = conn.execute(text("""SELECT finished_at, outcome, observed FROM novrsoc.asset_sync_runs WHERE source = 'wazuh' AND finished_at >= :c
                             ORDER BY finished_at LIMIT 1"""), {"c": created_at}).first()
    if r is None:
        return "waiting", "Waiting for the next automatic Wazuh sync (every 15 minutes)", None
    if r.outcome == "completed":
        return "completed", f"Wazuh snapshot read ({r.observed} asset(s))", r.finished_at
    return "failed", f"The Wazuh sync ended {r.outcome}", r.finished_at


def view(conn: Connection, run) -> dict:
    """The run with its stages' live state, derived only from the jobs, the sync runs and the stored plan."""
    jobs = {j.vlm_stage: j for j in conn.execute(text("SELECT * FROM novrsoc.vms_scan_jobs WHERE vlm_run_id = :r"), {"r": run.id})}
    stages, states = [], []
    for st in run.plan:
        j = jobs.get(st["key"])
        item = {"key": st["key"], "engine": st["engine"], "activity": st["activity"], "state": st["state"], "reason": st.get("reason", ""),
                "job_id": None, "started_at": None, "finished_at": None, "detail": ""}
        if st["activity"] == "wazuh_snapshot" and st["state"] != "skipped":
            item["state"], item["detail"], item["finished_at"] = _wazuh_state(conn, run.created_at)
        elif j is not None:
            item.update(job_id=j.id, state=j.state, started_at=j.claimed_at, finished_at=j.finished_at,
                        detail=(j.error or (j.outcome or {}).get("detail") or "")[:200])
            if j.state == "completed" and (j.outcome or {}).get("targets_scanned") == 0:
                item["state"], item["detail"] = "failed", "The scanner reported zero targets scanned"
        stages.append(item)
        states.append(item["state"])
    live = [s for s in states if s != "skipped"]
    if any(s == "running" for s in live):
        state = "running"
    elif any(s in ("queued", "waiting", "planned") for s in live):
        state = "queued" if not any(s == "completed" for s in live) else "running"
    elif live and all(s == "completed" for s in live):
        state = "completed"
    elif live and all(s in ("failed", "cancelled") for s in live):
        state = "cancelled" if all(s == "cancelled" for s in live) else "failed"
    else:
        state = "partial" if live else "completed"
    job_ids = [j.id for j in jobs.values()]
    found = conn.execute(text("SELECT count(*) FROM novrsoc.vms_findings WHERE last_job_id = ANY(:j)"), {"j": job_ids}).scalar() if job_ids else 0
    hosts = conn.execute(text("SELECT count(*) FROM novrsoc.vlm_discovered_hosts WHERE job_id = ANY(:j)"), {"j": job_ids}).scalar() if job_ids else 0
    finished = max((s["finished_at"] for s in stages if s["finished_at"]), default=None) if state in ("completed", "failed", "cancelled", "partial") else None
    return {"run_id": run.id, "profile": run.profile, "state": state, "scope_id": run.scope_id, "targets": list(run.targets), "stages": stages,
            "created_at": run.created_at, "finished_at": finished, "requested_label": run.requested_label, "findings_found": found or 0,
            "hosts_discovered": hosts or 0, "authenticated": bool(run.credential_ids)}


def advance(conn: Connection, settings: Settings, job, finished_outcome: str, *, in_scope, target_allowed, protected_check, max_targets: int,
            rate: int | None) -> None:
    """Called when a run's job finished. Release the stages waiting on it: scan the hosts discovery registered inside the range."""
    if job.vlm_run_id is None:
        return
    run = conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs WHERE id = :i FOR UPDATE"), {"i": job.vlm_run_id}).first()
    if run is None:
        return
    plan = [dict(s) for s in run.plan]
    changed = False
    for st in plan:
        if st["state"] != "waiting" or st.get("depends_on") != job.vlm_stage:
            continue
        if finished_outcome != "completed":
            st["state"], st["reason"], changed = "skipped", f"Discovery did not complete ({finished_outcome}); nothing to assess", True
            continue
        scope = conn.execute(text("SELECT * FROM novrsoc.vms_scopes WHERE id = :i"), {"i": run.scope_id}).first()
        hosts = []
        for h in conn.execute(text("""SELECT host, addresses FROM novrsoc.vlm_discovered_hosts WHERE job_id = :j AND decision = 'registered'
                                      ORDER BY host"""), {"j": job.id}):
            addr = next((a for a in (h.addresses or []) if profiles.target_kind(a) == "ip"), None) or (h.host if profiles.target_kind(h.host) == "ip" else None)
            if addr:
                hosts.append(addr)
        direct = [t for t in st.get("targets", [])]
        wanted = list(dict.fromkeys(direct + hosts))
        ok = [t for t in wanted if scope is not None and scope.valid_until > datetime.now(timezone.utc) and in_scope(t, scope.kind, scope.value)
              and target_allowed(t) and not protected_check(t)][:max_targets]
        if not ok:
            st["state"], st["reason"], changed = "skipped", "Discovery registered no host inside the range that can be assessed", True
            continue
        cred = run.credential_ids[0] if run.credential_ids and st["engine"] == "greenbone" else None
        create_job(conn, run_id=run.id, org_id=run.org_id, scope_id=run.scope_id, stage=st, targets=ok, requested_by=run.requested_by,
                   rate=rate, credential_id=cred, profile=run.profile)
        st["state"], st["targets"], st["reason"], changed = "planned", ok, f"{len(ok)} host(s) from discovery", True
    if changed:
        conn.execute(text("UPDATE novrsoc.vlm_scan_runs SET plan = CAST(:p AS jsonb) WHERE id = :i"), {"p": json.dumps(plan), "i": run.id})
