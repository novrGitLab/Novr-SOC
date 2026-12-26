"""VLM scan runs, discovery registration and the engine matrix (Discover, Assess).

Every run stage is an ordinary VMS scan job: scope, scan policy, windows, protected networks, concurrency and audit apply unchanged.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.audit import service as audit
from app.auth.deps import Principal, ServicePrincipal, client_ip, current_service, require
from app.core.config import Settings, get_settings
from app.core.errors import ApiError, not_found
from app.db.session import request_connection
from app.modules import vms
from app.routers._responses import ERRORS
from app.vlm import discovery, engines as vengines, profiles, runs
from app.vms import policy as vpolicy
from novrsoc_contracts.v1.vlm import (DiscoveredAck, DiscoveredBatch, DiscoveredHostList, DiscoveredHostView, EngineMatrix,
                                      EngineReportBatch, ScanPlan, ScanPlanRequest, ScanProfileList, ScanRunCreate, ScanRunList,
                                      ScanRunView)
from novrsoc_contracts.v1.vms import VmsScanCancel

router = APIRouter(responses=ERRORS)
MAX_DISCOVERY_PREFIX_V4, MAX_DISCOVERY_PREFIX_V6 = 22, 118


def _now() -> datetime:
    return datetime.now(timezone.utc)


@router.get("/profiles", response_model=ScanProfileList, summary="The six scan profiles and whether this installation can run them")
def list_profiles(p: Principal = Depends(require("vms:read")), settings: Settings = Depends(get_settings)) -> ScanProfileList:
    return ScanProfileList(items=profiles.catalog(runs.capabilities(settings)))


def _resolve(conn: Connection, settings: Settings, p: Principal, body: ScanPlanRequest) -> tuple[dict, object | None, dict]:
    """The plan for a request plus every check that applies before anything is queued. Nothing is written."""
    scope = conn.execute(text("SELECT * FROM novrsoc.vms_scopes WHERE id = :i"), {"i": body.scope_id}).first()
    if scope is None:
        raise not_found("Scope not found")
    targets = [t.strip().lower() for t in body.targets if t.strip()]
    caps = runs.capabilities(settings)
    plan = profiles.resolve(body.profile, targets, list(body.credential_ids), caps, set(scope.allowed_activities))
    blockers, warnings = list(plan["blockers"]), list(plan["warnings"])
    pol = None
    if not vms._enabled(settings):
        blockers.append("Scanning is disabled in this installation")
    if scope.valid_until <= _now():
        blockers.append("The scope has expired")
    outside = [t for t in targets if not vms.in_scope(t, scope.kind, scope.value)]
    if outside:
        blockers.append(f"{len(outside)} target(s) are outside the approved scope: {', '.join(outside[:5])}")
    for t in targets:
        if profiles.target_kind(t) == "cidr":
            n = ipaddress.ip_network(t, strict=False)
            if n.prefixlen < (MAX_DISCOVERY_PREFIX_V4 if n.version == 4 else MAX_DISCOVERY_PREFIX_V6):
                blockers.append(f"{t} is wider than a discovery range may be (/{MAX_DISCOVERY_PREFIX_V4} IPv4, /{MAX_DISCOVERY_PREFIX_V6} IPv6)")
    if vms._authorized(settings):
        pol, _ = vpolicy.load(conn)
        if not pol["enabled"]:
            blockers.append("The organization's scan policy is not enabled (VMS > Scan policy)")
        else:
            refused = [t for t in targets if not vms._target_allowed(settings, t) or vpolicy.touches_protected(t, pol["protected_networks"])]
            if refused:
                blockers.append(f"{len(refused)} target(s) are protected or not scannable: {', '.join(refused[:5])}")
            direct = [t for t in targets if profiles.target_kind(t) != "cidr"]
            if len(direct) > pol["max_targets_per_scan"]:
                blockers.append(f"The scan policy allows at most {pol['max_targets_per_scan']} listed targets per scan")
    creds = []
    if body.credential_ids:
        if len(body.credential_ids) > 1:
            blockers.append("A Greenbone task takes one credential: choose one")
        for cid in body.credential_ids:
            c = conn.execute(text("""SELECT c.id, c.name, c.kind, EXISTS (SELECT 1 FROM novrsoc.vlm_credential_bindings b
                                       WHERE b.credential_id = c.id AND b.scope_id = :s) AS bound
                                     FROM novrsoc.credential_vault c WHERE c.id = :i AND c.purpose = 'vms_scan' AND c.revoked_at IS NULL"""),
                             {"i": cid, "s": scope.id}).first()
            if c is None:
                blockers.append("A selected credential does not exist or is revoked")
            elif not c.bound:
                blockers.append(f"Credential '{c.name}' is not bound to this scope (Credential vault > bind to scope)")
            else:
                creds.append(c)
        if not p.has("vms:scope"):
            blockers.append("Using a credential needs the vms:scope permission")
    if body.profile == "authenticated_assessment" and not creds and not any("credential" in b for b in blockers):
        blockers.append("Select the vault credential this assessment uses")
    stages = []
    for st in plan["stages"]:
        stages.append({"key": st.key, "engine": st.engine, "activity": st.activity, "state": st.state, "reason": st.reason})
    return ({"profile": body.profile, "stages": stages, "targets": targets, "blockers": blockers, "warnings": warnings,
             "estimated_targets": len(targets), "runnable": not blockers}, scope, {"plan": plan, "pol": pol, "creds": creds})


@router.post("/scans/plan", response_model=ScanPlan, summary="Check a scan request and show exactly what it would run (writes nothing)")
def plan_scan(body: ScanPlanRequest, p: Principal = Depends(require("vms:scan")), conn: Connection = Depends(request_connection),
              settings: Settings = Depends(get_settings)) -> ScanPlan:
    out, _, _ = _resolve(conn, settings, p, body)
    out["blockers"], out["warnings"] = [b[:200] for b in out["blockers"]], [w[:200] for w in out["warnings"]]
    return ScanPlan(**out)


@router.post("/scans", response_model=ScanRunView, status_code=201, summary="Start a scan run from a profile (vms:scan)")
def create_run(body: ScanRunCreate, request: Request, p: Principal = Depends(require("vms:scan")), conn: Connection = Depends(request_connection),
               settings: Settings = Depends(get_settings)) -> ScanRunView:
    rid = runs.run_id_for(p.org_id, body.idempotency_key)
    existing = conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs WHERE id = :i"), {"i": rid}).first()
    if existing:
        return ScanRunView(**runs.view(conn, existing))
    out, scope, ctx = _resolve(conn, settings, p, ScanPlanRequest(profile=body.profile, scope_id=body.scope_id, targets=body.targets,
                                                                  credential_ids=body.credential_ids))
    if out["blockers"]:
        raise ApiError(422, "scan_plan_blocked", "; ".join(out["blockers"])[:400], {"blockers": out["blockers"]})
    plan = [st.as_dict() for st in ctx["plan"]["stages"]]
    rate = ctx["pol"]["max_rate_pps"] if ctx["pol"] else None
    conn.execute(text("""INSERT INTO novrsoc.vlm_scan_runs (id, org_id, idempotency_key, profile, scope_id, targets, credential_ids, plan, requested_by, requested_label)
                         VALUES (:i, :o, :k, :pr, :s, :t, :c, CAST(:pl AS jsonb), :u, :l)"""),
                 {"i": rid, "o": p.org_id, "k": body.idempotency_key, "pr": body.profile, "s": scope.id, "t": out["targets"],
                  "c": [c.id for c in ctx["creds"]], "pl": json.dumps(plan), "u": p.user_id, "l": p.email})
    cred_id = ctx["creds"][0].id if ctx["creds"] else None
    for st in plan:
        if st["state"] == "planned" and st["activity"] in ("ports", "discovery", "vuln_openvas", "vuln_nuclei") and st["targets"]:
            runs.create_job(conn, run_id=rid, org_id=p.org_id, scope_id=scope.id, stage=st, targets=st["targets"], requested_by=p.user_id,
                            rate=rate, credential_id=cred_id if st["engine"] == "greenbone" else None, profile=body.profile)
        elif st["state"] == "planned" and st["activity"] != "wazuh_snapshot":
            st["state"], st["reason"] = "skipped", "No target for this stage"
    conn.execute(text("UPDATE novrsoc.vlm_scan_runs SET plan = CAST(:pl AS jsonb) WHERE id = :i"), {"pl": json.dumps(plan), "i": rid})
    audit.record("VLM_SCAN_RUN_REQUESTED", "success", org_id=p.org_id, actor_id=p.user_id, actor_label=p.email, resource_type="vlm_scan_run",
                 resource_id=str(rid), request_id=request.state.request_id, ip=client_ip(request),
                 details={"profile": body.profile, "targets": len(out["targets"]), "authenticated": bool(cred_id),
                          "credential_id": str(cred_id) if cred_id else None, "stages": [s["key"] for s in plan if s["state"] != "skipped"]})
    return ScanRunView(**runs.view(conn, conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs WHERE id = :i"), {"i": rid}).one()))


@router.get("/runs", response_model=ScanRunList, summary="Scan runs, newest first")
def list_runs(limit: int = Query(50, ge=1, le=200), p: Principal = Depends(require("vms:read")),
              conn: Connection = Depends(request_connection)) -> ScanRunList:
    rows = conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs ORDER BY created_at DESC LIMIT :n"), {"n": limit}).all()
    return ScanRunList(items=[ScanRunView(**runs.view(conn, r)) for r in rows])


@router.get("/runs/{run_id}", response_model=ScanRunView, summary="One scan run with its stages")
def get_run(run_id: uuid.UUID, p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection)) -> ScanRunView:
    r = conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs WHERE id = :i"), {"i": run_id}).first()
    if r is None:
        raise not_found("Scan run not found")
    return ScanRunView(**runs.view(conn, r))


@router.post("/runs/{run_id}/cancel", response_model=ScanRunView, summary="Cancel every queued or running stage of a run (vms:scan)")
def cancel_run(run_id: uuid.UUID, request: Request, p: Principal = Depends(require("vms:scan")),
               conn: Connection = Depends(request_connection)) -> ScanRunView:
    r = conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs WHERE id = :i FOR UPDATE"), {"i": run_id}).first()
    if r is None:
        raise not_found("Scan run not found")
    for j in conn.execute(text("SELECT id FROM novrsoc.vms_scan_jobs WHERE vlm_run_id = :r AND state IN ('queued', 'running')"), {"r": run_id}).all():
        vms.cancel_scan(j.id, VmsScanCancel(reason="run cancelled"), request, p, conn)
    plan = [dict(s) for s in r.plan]
    for st in plan:
        if st["state"] == "waiting":
            st["state"], st["reason"] = "skipped", "The run was cancelled before this stage started"
    conn.execute(text("UPDATE novrsoc.vlm_scan_runs SET plan = CAST(:p AS jsonb) WHERE id = :i"), {"p": json.dumps(plan), "i": run_id})
    return ScanRunView(**runs.view(conn, conn.execute(text("SELECT * FROM novrsoc.vlm_scan_runs WHERE id = :i"), {"i": run_id}).one()))


# ---------------------------------------------------------------- discovered hosts
@router.get("/discovered", response_model=DiscoveredHostList, summary="Hosts discovery engines saw, and what was decided about each")
def list_discovered(decision: str | None = Query(None, pattern=r"^(registered|pending_authorization|protected_network|shared_address)$"),
                    limit: int = Query(200, ge=1, le=500), p: Principal = Depends(require("vms:read")),
                    conn: Connection = Depends(request_connection)) -> DiscoveredHostList:
    rows = conn.execute(text("""SELECT * FROM novrsoc.vlm_discovered_hosts WHERE (CAST(:d AS text) IS NULL OR decision = :d)
                                ORDER BY last_seen_at DESC LIMIT :n"""), {"d": decision, "n": limit}).all()
    by = {r[0]: r[1] for r in conn.execute(text("SELECT decision, count(*) FROM novrsoc.vlm_discovered_hosts GROUP BY decision"))}
    return DiscoveredHostList(items=[DiscoveredHostView(id=r.id, host=r.host, addresses=list(r.addresses), source=r.source, decision=r.decision,
                                                        reason=r.reason, asset_id=r.asset_id, scope_id=r.scope_id, first_seen_at=r.first_seen_at,
                                                        last_seen_at=r.last_seen_at, attributes=r.attributes or {}) for r in rows],
                              total=sum(by.values()), by_decision=by)


@router.post("/worker/jobs/{job_id}/discovered", response_model=DiscoveredAck, summary="Discovery worker: report the hosts it saw (the API decides)")
def worker_discovered(job_id: uuid.UUID, body: DiscoveredBatch, request: Request, s: ServicePrincipal = Depends(current_service),
                      conn: Connection = Depends(request_connection), settings: Settings = Depends(get_settings)) -> DiscoveredAck:
    vms._worker(s, request, conn)
    job = vms._running_job(conn, s, job_id)
    if job.activity not in ("ports", "discovery"):
        raise ApiError(409, "conflict", "Only a discovery job reports discovered hosts")
    if job.state != "running":
        raise ApiError(409, "conflict", "The job is not running")
    prior = conn.execute(text("SELECT observations FROM novrsoc.vms_result_batches WHERE batch_id = :b"), {"b": body.batch_id}).first()
    if prior:
        return DiscoveredAck(received=prior.observations, registered=0, pending_authorization=0, protected_network=0, shared_address=0,
                             refused_out_of_scope=0, replayed=True)
    pol = vpolicy.load(conn)[0] if vms._authorized(settings) else None
    protected = pol["protected_networks"] if pol else []
    scope = conn.execute(text("SELECT * FROM novrsoc.vms_scopes WHERE id = :i"), {"i": job.scope_id}).one()
    counts = discovery.record(conn, job_id=job_id, scope=scope, observations=body.hosts, protected=protected, in_scope=vms.in_scope)
    conn.execute(text("""INSERT INTO novrsoc.vms_result_batches (org_id, batch_id, job_id, observations, new_findings)
                         VALUES (novrsoc.app_org(), :b, :j, :o, 0)"""), {"b": body.batch_id, "j": job_id, "o": len(body.hosts)})
    pg = dict(job.progress or {})
    pg.update(hosts_discovered=int(pg.get("hosts_discovered", 0)) + counts["registered"], results_at=_now().isoformat(),
              observations=int(pg.get("observations", 0)) + len(body.hosts))
    conn.execute(text("UPDATE novrsoc.vms_scan_jobs SET progress = CAST(:pg AS jsonb) WHERE id = :i"), {"pg": json.dumps(pg), "i": job_id})
    return DiscoveredAck(received=counts["received"], registered=counts["registered"], pending_authorization=counts["pending_authorization"],
                         protected_network=counts["protected_network"], shared_address=counts["shared_address"], refused_out_of_scope=0)


# ---------------------------------------------------------------- engines
@router.get("/engines", response_model=EngineMatrix, summary="Policies and engines: installed, reachable, authenticated, functional, end to end")
def engine_matrix(p: Principal = Depends(require("vms:read")), conn: Connection = Depends(request_connection),
                  settings: Settings = Depends(get_settings)) -> EngineMatrix:
    rows = vengines.build(conn, settings)
    return EngineMatrix(items=rows, generated_at=_now(),
                        note="A layer shows unknown until a worker reports it or a scan proves it. End to end is derived from completed scans, never reported.")


@router.post("/worker/engine-report", status_code=204, summary="Scan worker: report the engine layers it verified itself")
def worker_engine_report(body: EngineReportBatch, request: Request, s: ServicePrincipal = Depends(current_service),
                         conn: Connection = Depends(request_connection)):
    vms._worker(s, request, conn)
    for r in body.reports:
        conn.execute(text("""INSERT INTO novrsoc.vlm_engine_reports (org_id, engine, layer, state, detail, version, reported_by)
                             VALUES (novrsoc.app_org(), :e, :l, :s, :d, :v, :i)
                             ON CONFLICT (org_id, engine, layer) DO UPDATE SET state = EXCLUDED.state, detail = EXCLUDED.detail,
                               version = EXCLUDED.version, reported_by = EXCLUDED.reported_by, reported_at = now()"""),
                     {"e": r.engine, "l": r.layer, "s": r.state, "d": r.detail, "v": r.version, "i": s.identity_id})
    return Response(status_code=204)
