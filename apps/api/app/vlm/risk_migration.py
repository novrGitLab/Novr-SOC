"""Controlled migration of stored finding risk to formula 2.0: dry run, before/after comparison, batched, resumable, restorable.

Why a run and not a background rewrite: moving ~22,000 stored priorities at once changes what every analyst and client sees.
So the move is explicit and reviewable:

  1. `start(mode="dry_run")` walks the open findings in id order, a batch per call, and records for each finding the stored score and
     priority and the score and priority formula 2.0 would give. Nothing stored on a finding changes.
  2. `summary()` is the before/after comparison: how many findings change priority, which transitions, the score movement.
  3. `start(mode="apply")` is allowed only after a completed dry run of the same formula (`based_on`). It walks the same way and updates
     the finding, copying the previous score and priority into `vlm_risk_history` first.
  4. `restore()` puts the previous score and priority back for every finding the run changed and that has not been changed again since.

Each step is one transaction that moves the cursor and writes its rows together, and history rows are unique per (run, finding): a
repeated or crashed step cannot double-apply. One run per organization may be `running` at a time.
"""
from __future__ import annotations

import json
import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.errors import ApiError
from app.vlm import risk, scoring

_OPEN = "('verified', 'risk_accepted', 'false_positive')"


def _run(conn: Connection, run_id: uuid.UUID):
    r = conn.execute(text("SELECT * FROM novrsoc.vlm_risk_runs WHERE id = :i"), {"i": run_id}).first()
    if not r:
        raise ApiError(404, "not_found", "Risk run not found")
    return r


def start(conn: Connection, org_id: uuid.UUID, user_id: uuid.UUID | None, label: str, *, mode: str, batch_size: int = 500, note: str = "") -> uuid.UUID:
    if mode not in ("dry_run", "apply"):
        raise ApiError(422, "invalid", "mode must be dry_run or apply")
    based_on = None
    if mode == "apply":
        d = conn.execute(text("""SELECT id FROM novrsoc.vlm_risk_runs WHERE mode = 'dry_run' AND state = 'completed' AND formula = :f
                                 ORDER BY finished_at DESC LIMIT 1"""), {"f": risk.FORMULA}).first()
        if not d:
            raise ApiError(409, "dry_run_required", f"Run and review a completed dry run of formula {risk.FORMULA} before applying it")
        based_on = d.id
    if conn.execute(text("SELECT 1 FROM novrsoc.vlm_risk_runs WHERE state = 'running'")).first():
        raise ApiError(409, "run_in_progress", "A risk run is already in progress for this organization")
    return conn.execute(text("""INSERT INTO novrsoc.vlm_risk_runs (org_id, mode, formula, batch_size, based_on, created_by, created_label, note)
                                VALUES (:o, :m, :f, :b, :d, :u, :l, :n) RETURNING id"""),
                        {"o": org_id, "m": mode, "f": risk.FORMULA, "b": batch_size, "d": based_on, "u": user_id, "l": label, "n": note[:500]}).scalar_one()


def step(conn: Connection, run_id: uuid.UUID) -> dict:
    """Process the next batch of the run. Returns the run's counters; `state` becomes completed when the walk is over."""
    run = _run(conn, run_id)
    if run.state != "running":
        return _view(run)
    rows = conn.execute(text("SELECT * FROM novrsoc.vms_findings WHERE status NOT IN " + _OPEN + " AND (CAST(:c AS uuid) IS NULL OR id > CAST(:c AS uuid)) ORDER BY id LIMIT :n"),  # nosec B608  # _OPEN is a module constant; values bound
                        {"c": str(run.cursor_id) if run.cursor_id else None, "n": run.batch_size}).all()
    apply = run.mode == "apply"
    changed = 0
    for f in rows:
        e = risk.explain(**scoring._context(conn, f))
        moved = (f.risk_score, f.priority) != (e["score"], e["priority"])
        ins = conn.execute(text("""INSERT INTO novrsoc.vlm_risk_history (org_id, run_id, finding_id, old_score, old_priority, new_score, new_priority, applied)
                                   VALUES (:o, :r, :f, :os, :op, :ns, :np, :a) ON CONFLICT (run_id, finding_id) WHERE run_id IS NOT NULL DO NOTHING"""),
                           {"o": run.org_id, "r": run_id, "f": f.id, "os": f.risk_score, "op": f.priority, "ns": e["score"], "np": e["priority"], "a": apply and moved})
        if moved:
            changed += 1
        if apply and ins.rowcount:
            factors = {"formula_version": risk.FORMULA, "base": e["base"], "factors": e["factors"], "missing": e["missing"], "epss": e["epss"]}
            conn.execute(text("""UPDATE novrsoc.vms_findings SET exploitability = :x, risk_factors = CAST(:rf AS jsonb), risk_score = :s, priority = :p WHERE id = :i"""),
                         {"x": e["exploitability"], "rf": json.dumps(factors), "s": e["score"], "p": e["priority"], "i": f.id})
            if moved:
                conn.execute(text("UPDATE novrsoc.vms_remediation_tasks SET priority = :p WHERE finding_id = :i AND status IN ('open', 'in_progress')"),
                             {"p": e["priority"], "i": f.id})
    done = len(rows) < run.batch_size
    conn.execute(text("""UPDATE novrsoc.vlm_risk_runs SET cursor_id = coalesce(CAST(:c AS uuid), cursor_id), scanned = scanned + :n, changed = changed + :ch,
                         state = CASE WHEN :d THEN 'completed' ELSE state END, finished_at = CASE WHEN :d THEN now() ELSE finished_at END WHERE id = :i"""),
                 {"c": str(rows[-1].id) if rows else None, "n": len(rows), "ch": changed, "d": done, "i": run_id})
    return _view(_run(conn, run_id))


def cancel(conn: Connection, run_id: uuid.UUID) -> dict:
    run = _run(conn, run_id)
    if run.state != "running":
        raise ApiError(409, "conflict", "Only a running risk run can be cancelled")
    conn.execute(text("UPDATE novrsoc.vlm_risk_runs SET state = 'cancelled', finished_at = now() WHERE id = :i"), {"i": run_id})
    return _view(_run(conn, run_id))


def restore(conn: Connection, run_id: uuid.UUID) -> dict:
    """Put back the previous score and priority of every finding this apply run changed, unless it has moved again since."""
    run = _run(conn, run_id)
    if run.mode != "apply" or run.state not in ("completed", "cancelled"):
        raise ApiError(409, "conflict", "Only a finished apply run can be restored")
    res = conn.execute(text("""
        UPDATE novrsoc.vms_findings f SET risk_score = h.old_score, priority = h.old_priority,
               risk_factors = f.risk_factors || '{"formula_version": "restored"}'::jsonb
        FROM novrsoc.vlm_risk_history h
        WHERE h.run_id = :r AND h.applied AND h.restored_at IS NULL AND f.id = h.finding_id AND f.risk_score = h.new_score AND f.priority = h.new_priority"""), {"r": run_id})
    conn.execute(text("""UPDATE novrsoc.vms_remediation_tasks t SET priority = h.old_priority FROM novrsoc.vlm_risk_history h
                         WHERE h.run_id = :r AND h.applied AND h.restored_at IS NULL AND t.finding_id = h.finding_id AND t.status IN ('open', 'in_progress')
                           AND t.priority = h.new_priority"""), {"r": run_id})
    conn.execute(text("UPDATE novrsoc.vlm_risk_history SET restored_at = now() WHERE run_id = :r AND applied AND restored_at IS NULL"), {"r": run_id})
    conn.execute(text("UPDATE novrsoc.vlm_risk_runs SET state = 'restored', note = left(note || ' restored ' || :n || ' findings', 500) WHERE id = :i"), {"i": run_id, "n": str(res.rowcount)})
    return {**_view(_run(conn, run_id)), "restored": res.rowcount}


def summary(conn: Connection, run_id: uuid.UUID) -> dict:
    run = _run(conn, run_id)
    trans = conn.execute(text("""SELECT old_priority, new_priority, count(*) AS n, round(avg(new_score - old_score), 1) AS avg_delta
                                 FROM novrsoc.vlm_risk_history WHERE run_id = :r GROUP BY 1, 2 ORDER BY 1, 2"""), {"r": run_id}).all()
    before = {r.old_priority: 0 for r in trans}
    after = {r.new_priority: 0 for r in trans}
    for r in trans:
        before[r.old_priority] += r.n
        after[r.new_priority] += r.n
    movers = conn.execute(text("""SELECT finding_id, old_score, new_score, old_priority, new_priority FROM novrsoc.vlm_risk_history WHERE run_id = :r AND old_priority <> new_priority
                                  ORDER BY abs(new_score - old_score) DESC LIMIT 25"""), {"r": run_id}).all()
    return {**_view(run), "before": before, "after": after,
            "transitions": [{"from": r.old_priority, "to": r.new_priority, "count": r.n, "avg_score_change": float(r.avg_delta or 0)} for r in trans],
            "priority_changed": sum(r.n for r in trans if r.old_priority != r.new_priority),
            "largest_movers": [{"finding_id": str(m.finding_id), "old_score": m.old_score, "new_score": m.new_score, "from": m.old_priority, "to": m.new_priority} for m in movers]}


def _view(r) -> dict:
    return {"id": r.id, "mode": r.mode, "formula": r.formula, "state": r.state, "scanned": r.scanned, "changed": r.changed, "batch_size": r.batch_size,
            "based_on": r.based_on, "created_label": r.created_label, "created_at": r.created_at, "finished_at": r.finished_at, "note": r.note}
