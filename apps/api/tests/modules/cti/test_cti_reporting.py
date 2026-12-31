"""CTI milestone 4: briefs, reports and exports: frozen snapshots, expiry, permission re-check, formula escaping, credits and tenant isolation."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.cti import reporting
from tests.modules.conftest import Client
from tests.modules.cti.test_cti_exposure import imp, other, csv_for  # noqa: F401
from tests.modules.cti.test_cti_vulnerabilities import cve_id, live, nvd_item, run_nvd, tenant  # noqa: F401


def seeded(owner, kev=True):
    cid = cve_id()
    run_nvd(owner, [nvd_item(cid, 9.8, kev=kev, modified=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000"))])
    return cid


def test_a_report_is_frozen_regenerates_identical_counts_and_shows_credits(app, owner, tenant, live):
    cid = seeded(owner)
    a = Client(app, tenant["a"])
    imp(a, cid, "r1")
    job = a.post("/api/v1/cti/reports", json={"kind": "report", "days": 7})
    assert job.status_code == 202 and job.json()["status"] == "complete"
    rep = a.get(f"/api/v1/cti/reports/{job.json()['job_id']}").json()
    assert rep["counts"]["p1"] == 1 and rep["counts"]["kev"] >= 1 and rep["period_end"] > rep["period_start"]
    assert any("not endorsed or certified by the NVD" in c for c in rep["credits"])
    assert {s["key"] for s in rep["body"]["sections"]} >= {"kev", "cves", "exposure", "advisories", "all_exposure"}
    # the public data and the case move on; regenerating from the frozen payload gives identical counts
    run_nvd(owner, [nvd_item(seeded(owner, kev=False), 5.0)])
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_findings SET status = 'false_positive', reason = 'x' WHERE org_id = :o"), {"o": tenant["org"]})
    with owner.connect() as c:
        frozen = c.execute(text("SELECT kind, frozen FROM novrsoc.cti_reports WHERE id = :i"), {"i": job.json()["job_id"]}).one()
    assert reporting.render_report(frozen.kind, frozen.frozen)[1] == rep["counts"]
    # a brief is shorter than a report and has no full lists
    brief = a.get(f"/api/v1/cti/reports/{a.post('/api/v1/cti/reports', json={'kind': 'brief'}).json()['job_id']}").json()
    assert {s["key"] for s in brief["body"]["sections"]} == {"kev", "exposure", "advisories"}
    assert a.post("/api/v1/cti/reports", json={"kind": "report", "start": "2026-12-30T00:00:00Z"}).status_code == 422
    assert a.post("/api/v1/cti/reports", json={"kind": "report", "start": "2026-12-30T00:00:00Z", "end": "2026-12-29T00:00:00Z"}).status_code == 422


def test_reports_and_exports_are_private_to_the_organisation_and_need_permission(app, owner, tenant, other, live):
    cid = seeded(owner)
    a, o, viewer = Client(app, tenant["a"]), Client(app, other["a"]), Client(app, tenant["c"])
    imp(a, cid, "r1")
    rid = a.post("/api/v1/cti/reports", json={"kind": "brief"}).json()["job_id"]
    eid = a.post("/api/v1/cti/exports", json={"dataset": "findings"}).json()["job_id"]
    assert o.get(f"/api/v1/cti/reports/{rid}").status_code == 404 and o.get(f"/api/v1/cti/exports/{eid}/download").status_code == 404
    assert o.get("/api/v1/cti/reports").json()["total"] == 0 and o.get("/api/v1/cti/exports").json()["total"] == 0
    assert viewer.post("/api/v1/cti/reports", json={"kind": "brief"}).status_code == 403            # a viewer reads; an analyst requests
    assert viewer.get(f"/api/v1/cti/reports/{rid}").status_code == 200 and viewer.get(f"/api/v1/cti/exports/{eid}/download").status_code == 200


def test_export_escapes_formulas_includes_a_snapshot_and_omits_public_fields_until_export_is_cleared(app, owner, tenant, live):
    cid = seeded(owner)
    a = Client(app, tenant["a"])
    evil = "=HYPERLINK(\"http://x.invalid\",\"c\")"
    import csv as _csv
    import io as _io
    buf = _io.StringIO()
    _csv.writer(buf, lineterminator="\n").writerows([["asset_ref", "finding_ref", "cve_id", "observed_at", "status"], [evil, "e1", cid, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "open"]])
    assert a.post("/api/v1/cti/imports", json={"external_batch_id": "evil", "content": buf.getvalue()}).status_code == 202
    a.post("/api/v1/cti/imports", json={"external_batch_id": "evil2", "content": csv_for(cid, ref="r2", asset="+cmd|' /C calc'!A0")})
    eid = a.post("/api/v1/cti/exports", json={"dataset": "findings"}).json()["job_id"]
    d = a.get(f"/api/v1/cti/exports/{eid}/download")
    assert d.status_code == 200 and d.headers["content-type"].startswith("text/csv") and "attachment" in d.headers["content-disposition"] and d.headers["cache-control"] == "no-store"
    body = d.text
    assert "'=HYPERLINK" in body and "'+cmd" in body and "\r\n=HYPERLINK" not in body and ",=HYPERLINK" not in body
    assert "# Snapshot taken" in body and "no intelligence source is cleared for export" in body and "severity" not in body.splitlines()[0]
    # once a source's terms allow export, severity and KEV columns and the credit line appear
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET export_allowed = true WHERE key = 'nvd'"))
    try:
        e2 = a.post("/api/v1/cti/exports", json={"dataset": "findings"}).json()["job_id"]
        b2 = a.get(f"/api/v1/cti/exports/{e2}/download").text
        assert "severity" in b2.splitlines()[0] and "# Credit:" in b2 and "not endorsed or certified by the NVD" in b2
    finally:
        with owner.begin() as c:
            c.execute(text("UPDATE novrsoc.cti_sources SET export_allowed = false WHERE key = 'nvd'"))
    assert reporting.safe_cell("@SUM(1)") == "'@SUM(1)" and reporting.safe_cell("-1") == "'-1" and reporting.safe_cell("ok") == "ok" and reporting.safe_cell(None) == ""


def test_expired_output_is_gone_failed_jobs_state_a_safe_error_and_downloads_audit(app, owner, tenant, live, monkeypatch):
    cid = seeded(owner)
    a = Client(app, tenant["a"])
    imp(a, cid, "r1")
    rid = a.post("/api/v1/cti/reports", json={"kind": "brief"}).json()["job_id"]
    eid = a.post("/api/v1/cti/exports", json={"dataset": "findings"}).json()["job_id"]
    assert a.get(f"/api/v1/cti/reports/{rid}/download").status_code == 200
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_reports SET expires_at = now() - interval '1 minute' WHERE id = :i"), {"i": rid})
        c.execute(text("UPDATE novrsoc.cti_exports SET expires_at = now() - interval '1 minute' WHERE id = :i"), {"i": eid})
    assert a.get(f"/api/v1/cti/reports/{rid}/download").status_code == 410 and a.get(f"/api/v1/cti/exports/{eid}/download").status_code == 410
    assert a.get(f"/api/v1/cti/reports/{rid}").json()["status"] == "expired" and a.get(f"/api/v1/cti/reports/{rid}").json()["body"] is None
    with owner.connect() as c:
        assert c.execute(text("SELECT content IS NULL AND frozen = '{}'::jsonb FROM novrsoc.cti_exports WHERE id = :i"), {"i": eid}).scalar() is True        # stored content is dropped
        assert c.execute(text("SELECT count(*) FROM novrsoc.audit_events WHERE action = 'CTI_REPORT_DOWNLOADED' AND resource_id = :i"), {"i": rid}).scalar() == 1

    def boom(kind, frozen):
        raise ValueError("secret detail 12345")
    monkeypatch.setattr(reporting, "render_report", boom)
    bad = a.post("/api/v1/cti/reports", json={"kind": "report"}).json()
    assert bad["status"] == "failed"
    err = a.get(f"/api/v1/cti/reports/{bad['job_id']}").json()
    assert err["status"] == "failed" and err["error"] == "render failed (ValueError)" and "12345" not in str(err)
    assert a.get(f"/api/v1/cti/reports/{bad['job_id']}/download").status_code == 409


def test_a_schedule_creates_reports_for_an_in_app_link_and_a_paused_schedule_creates_none(app, owner, tenant, live):
    seeded(owner)
    a = Client(app, tenant["a"])
    s = a.post("/api/v1/cti/reports/schedules", json={"kind": "brief", "cadence": "daily"})
    assert s.status_code == 201 and s.json()["delivery"] == "in_app_link"
    sid = s.json()["id"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_report_schedules SET next_run_at = now() - interval '1 minute' WHERE id = :i"), {"i": sid})
    assert a.patch(f"/api/v1/cti/reports/schedules/{sid}", json={"paused": True}).json()["paused"] is True
    assert a.get("/api/v1/cti/reports?kind=brief").json()["total"] == 0
    a.patch(f"/api/v1/cti/reports/schedules/{sid}", json={"paused": False})
    items = a.get("/api/v1/cti/reports?kind=brief").json()["items"]
    assert len(items) == 1 and items[0]["scheduled"] is True and items[0]["status"] == "complete"
    assert a.get("/api/v1/cti/reports?kind=brief").json()["total"] == 1                                 # not created twice
    assert a.delete(f"/api/v1/cti/reports/schedules/{sid}").status_code == 204
