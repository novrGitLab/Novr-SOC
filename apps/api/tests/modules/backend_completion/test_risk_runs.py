"""Risk formula 2.0 controlled migration: dry run first, batched and resumable, idempotent, history kept, restorable, and the background
refresh never rewrites a stored score."""
import uuid

import pytest
from sqlalchemy import text

from app.db.session import set_context
from app.vlm import risk, scoring

N = 130


@pytest.fixture(scope="module")
def findings(owner, bc):
    ids = []
    with owner.begin() as c:
        for i in range(N):
            sev = ["critical", "high", "medium", "low"][i % 4]
            ids.append(c.execute(text("""
                INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, title, severity, cvss, cves, status, priority, risk_score, source)
                VALUES (:o, :k, :h, :t, :s, :cv, :cves, 'open', 'P4', 1, 'wazuh_agent') RETURNING id"""),
                {"o": bc.one, "k": f"bc-risk-{bc.tag}-{i}", "h": f"10.9.{i % 250}.1", "t": f"finding {i}", "s": sev,
                 "cv": [9.8, 7.5, 5.0, 2.0][i % 4], "cves": [f"CVE-2030-{1000 + i}"]}).scalar_one())
        c.execute(text("""INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, title, severity, cvss, status, priority, risk_score, source)
                          VALUES (:o, :k, '10.9.250.1', 'closed one', 'critical', 9.8, 'verified', 'P4', 1, 'wazuh_agent')"""), {"o": bc.one, "k": f"bc-risk-closed-{bc.tag}"})
    return ids


def _stored(owner, org):
    with owner.connect() as c:
        return {r.id: (r.risk_score, r.priority) for r in c.execute(text("SELECT id, risk_score, priority FROM novrsoc.vms_findings WHERE org_id = :o"), {"o": org})}


def _drive(g, org, rid, max_steps=20):
    last = None
    for _ in range(max_steps):
        last = g.post(f"/api/v1/vlm/risk/runs/{rid}/step", org=org).json()
        if last["state"] != "running":
            return last
    raise AssertionError("run did not finish")


def test_apply_without_a_reviewed_dry_run_is_refused_and_needs_confirmation(who, bc, findings):
    g = who("mgr2")
    r = g.post("/api/v1/vlm/risk/runs", {"mode": "apply", "confirm": True}, org=bc.two)
    assert r.status_code == 409 and r.json()["error"]["code"] == "dry_run_required" if "error" in r.json() else r.status_code == 409
    assert who("mgr1").post("/api/v1/vlm/risk/runs", {"mode": "apply", "confirm": False}, org=bc.one).status_code in (409, 422)
    assert who("ana1").post("/api/v1/vlm/risk/runs", {"mode": "dry_run"}, org=bc.one).status_code == 403
    assert who("exe1").get("/api/v1/vlm/risk/runs", org=bc.one).status_code in (200, 403)


def test_dry_run_changes_nothing_and_reports_the_comparison(who, bc, owner, findings):
    before = _stored(owner, bc.one)
    g = who("mgr1")
    s = g.post("/api/v1/vlm/risk/runs", {"mode": "dry_run", "batch_size": 50, "note": "validation"}, org=bc.one)
    assert s.status_code == 201, s.text
    rid = s.json()["id"]
    assert g.post("/api/v1/vlm/risk/runs", {"mode": "dry_run"}, org=bc.one).status_code == 409          # one running run per organization
    first = g.post(f"/api/v1/vlm/risk/runs/{rid}/step", org=bc.one).json()
    assert first["scanned"] == 50 and first["state"] == "running"                                        # batched
    done = _drive(g, bc.one, rid)
    assert done["state"] == "completed" and done["scanned"] == N                                         # closed findings are not walked
    assert _stored(owner, bc.one) == before, "a dry run must not write a stored score"
    summ = g.get(f"/api/v1/vlm/risk/runs/{rid}", org=bc.one).json()
    assert sum(summ["before"].values()) == N and sum(summ["after"].values()) == N
    assert summ["priority_changed"] == sum(t["count"] for t in summ["transitions"] if t["from"] != t["to"])
    assert summ["priority_changed"] > 0 and summ["largest_movers"]
    assert who("mgr2").get(f"/api/v1/vlm/risk/runs/{rid}", org=bc.two).status_code == 404               # other organization
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.vlm_risk_history WHERE run_id = :r AND applied"), {"r": rid}).scalar() == 0
    # Stepping a finished run is a no-op.
    assert g.post(f"/api/v1/vlm/risk/runs/{rid}/step", org=bc.one).json()["scanned"] == N


def test_background_refresh_never_rewrites_a_stored_score(app_engine, owner, bc, findings):
    before = _stored(owner, bc.one)
    with app_engine.begin() as c:
        set_context(c, org_id=bc.one)
        scoring.refresh_stale_batch(c, limit=500)
    assert _stored(owner, bc.one) == before
    with owner.connect() as c:   # ...but the explanation is now stored beside the old value
        assert c.execute(text("SELECT count(*) FROM novrsoc.vms_findings WHERE org_id = :o AND risk_factors->>'formula_version' = :f"), {"o": bc.one, "f": risk.FORMULA}).scalar() > 0


def test_apply_is_resumable_idempotent_preserves_history_and_restores(who, bc, owner, app_engine, findings):
    g = who("mgr1")
    before = _stored(owner, bc.one)
    ap = g.post("/api/v1/vlm/risk/runs", {"mode": "apply", "batch_size": 50, "confirm": True}, org=bc.one)
    assert ap.status_code == 201, ap.text
    rid = ap.json()["id"]
    assert ap.json()["based_on"]
    part = g.post(f"/api/v1/vlm/risk/runs/{rid}/step", org=bc.one).json()     # stop after one batch: the run stays resumable
    assert part["state"] == "running" and part["scanned"] == 50
    mid = _stored(owner, bc.one)
    assert sum(1 for k in mid if mid[k] != before[k]) > 0
    # Replay the first batch by hand: the history row exists, so nothing is applied twice.
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.vlm_risk_runs SET cursor_id = NULL, scanned = 0, changed = 0 WHERE id = :i"), {"i": rid})
    done = _drive(g, bc.one, rid)
    assert done["state"] == "completed"
    after = _stored(owner, bc.one)
    moved = {k for k in after if after[k] != before[k]}
    assert moved
    with owner.connect() as c:
        h = c.execute(text("SELECT count(*), count(DISTINCT finding_id), count(*) FILTER (WHERE applied) FROM novrsoc.vlm_risk_history WHERE run_id = :r"), {"r": rid}).one()
        assert h[0] == h[1] == N and h[2] == len(moved)                            # one row per finding; applied only where it moved
        olds = {r.finding_id: (r.old_score, r.old_priority) for r in c.execute(text("SELECT * FROM novrsoc.vlm_risk_history WHERE run_id = :r AND applied"), {"r": rid})}
    assert all(olds[k] == before[k] for k in moved), "history keeps the score and priority from before the run"
    # A finding that changes after the run is not overwritten by the restore.
    keep = next(iter(moved))
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.vms_findings SET risk_score = 77, priority = 'P2' WHERE id = :i"), {"i": keep})
    rs = g.post(f"/api/v1/vlm/risk/runs/{rid}/restore", org=bc.one)
    assert rs.status_code == 200, rs.text
    assert rs.json()["state"] == "restored" and rs.json()["restored"] == len(moved) - 1
    final = _stored(owner, bc.one)
    assert all(final[k] == before[k] for k in moved if k != keep) and final[keep] == (77, "P2")
    assert g.post(f"/api/v1/vlm/risk/runs/{rid}/restore", org=bc.one).status_code == 409           # not twice
    with owner.connect() as c:
        assert c.execute(text("SELECT count(*) FROM novrsoc.vlm_risk_history WHERE run_id = :r"), {"r": rid}).scalar() == N   # history survives
        acts = {a for (a,) in c.execute(text("SELECT action FROM novrsoc.audit_events WHERE org_id = :o AND action LIKE 'VLM_RISK_RUN_%'"), {"o": bc.one})}
    assert acts, "risk run actions are audited"
    assert who("ana1").post(f"/api/v1/vlm/risk/runs/{rid}/restore", org=bc.one).status_code == 403


def test_cancel_a_running_run(who, bc, findings):
    g = who("mgr1")
    rid = g.post("/api/v1/vlm/risk/runs", {"mode": "dry_run", "batch_size": 50}, org=bc.one).json()["id"]
    c = g.post(f"/api/v1/vlm/risk/runs/{rid}/cancel", org=bc.one)
    assert c.status_code == 200 and c.json()["state"] == "cancelled"
    assert g.post(f"/api/v1/vlm/risk/runs/{rid}/cancel", org=bc.one).status_code == 409
