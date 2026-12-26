"""The engine matrix: for every engine, five layers of evidence. A layer nobody has reported is `unknown`, never `ok`.

  installed       the worker found the tool and can start it                     (worker report)
  reachable       the worker can reach the service or target network it needs    (worker report)
  authenticated   the worker authenticated to the engine, where it has a login   (worker report)
  functional      the engine answered a real request (version, feed, a probe)    (worker report)
  end_to_end      a scan or sync that used the engine COMPLETED and produced a result (derived here from stored jobs; never reported)

The worker reports through POST /api/v1/vlm/worker/engine-report into vlm_engine_reports. This module only reads and derives.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.config import Settings

# engine -> (role, scan activity that proves it end to end, report layers it takes)
ENGINES: dict[str, tuple[str, str | None]] = {
    "greenbone": ("Vulnerability assessment authority (authenticated and unauthenticated)", "vuln_openvas"),
    "nmap": ("Network discovery and service identification", "ports"),
    "subfinder": ("External attack surface: subdomain discovery", "discovery"),
    "dnsx": ("External attack surface: DNS resolution", "discovery"),
    "httpx": ("External attack surface: live web service probing", "discovery"),
    "wazuh": ("Endpoint intelligence: agent vulnerability inventory", None),
    "nuclei": ("Web template checks: audited and not retained (see the Nuclei audit decision)", "vuln_nuclei"),
}
LAYERS = ("installed", "reachable", "authenticated", "functional")
UNKNOWN = {"state": "unknown", "detail": "Not reported by any worker yet", "at": None}


def _layer(state: str, detail: str = "", at=None) -> dict:
    return {"state": state, "detail": detail[:200], "at": at}


def build(conn: Connection, settings: Settings) -> list[dict]:
    reports = {(r.engine, r.layer): r for r in conn.execute(text("SELECT engine, layer, state, detail, version, reported_at FROM novrsoc.vlm_engine_reports"))}
    e2e: dict[str, dict] = {}
    for r in conn.execute(text("""
            SELECT activity,
                   max(finished_at) FILTER (WHERE state = 'completed' AND coalesce((outcome->>'targets_scanned')::int, 0) > 0) AS good_at,
                   max(finished_at) FILTER (WHERE state = 'failed') AS bad_at
            FROM novrsoc.vms_scan_jobs WHERE finished_at > now() - interval '180 days' GROUP BY activity""")):
        e2e[r.activity] = {"good": r.good_at, "bad": r.bad_at}
    wazuh = conn.execute(text("""SELECT outcome, observed, finished_at, detail FROM novrsoc.asset_sync_runs WHERE source = 'wazuh'
                                 ORDER BY finished_at DESC NULLS LAST LIMIT 1""")).first()
    wazuh_ok = conn.execute(text("SELECT max(finished_at) FROM novrsoc.asset_sync_runs WHERE source = 'wazuh' AND outcome = 'completed' AND observed > 0")).scalar()
    out = []
    for name, (role, activity) in ENGINES.items():
        enabled = {"greenbone": True, "wazuh": settings.wazuh_mode == "live", "nuclei": False}.get(name, settings.vlm_discovery)
        row = {"engine": name, "role": role, "enabled": enabled, "version": ""}
        if name == "wazuh":
            live = settings.wazuh_mode == "live"
            row["installed"] = _layer("ok" if live else "fail", "Live Wazuh connector configured" if live else f"Wazuh mode is {settings.wazuh_mode}")
            row["reachable"] = _layer("unknown" if wazuh is None else ("fail" if wazuh.outcome == "source_unavailable" else "ok"),
                                      (wazuh.detail if wazuh and wazuh.outcome == "source_unavailable" else "Last sync reached the manager") if wazuh else "No sync has run",
                                      wazuh.finished_at if wazuh else None)
            row["authenticated"] = _layer("unknown" if wazuh is None else ("ok" if wazuh.outcome == "completed" else "fail"),
                                          "A completed sync authenticated to the Wazuh API" if wazuh and wazuh.outcome == "completed" else (wazuh.detail if wazuh else ""),
                                          wazuh.finished_at if wazuh else None)
            row["functional"] = _layer("ok" if wazuh and wazuh.outcome == "completed" and wazuh.observed > 0 else ("unknown" if wazuh is None else "fail"),
                                       f"Last sync observed {wazuh.observed} asset(s)" if wazuh else "", wazuh.finished_at if wazuh else None)
            row["end_to_end"] = _layer("ok" if wazuh_ok else "unknown", "A sync completed and observed assets" if wazuh_ok else "No completed sync with assets", wazuh_ok)
            out.append(row)
            continue
        for layer in LAYERS:
            rep = reports.get((name, layer))
            if rep is None:
                row[layer] = dict(UNKNOWN)
            else:
                row[layer] = _layer(rep.state, rep.detail, rep.reported_at)
                if rep.version and not row["version"]:
                    row["version"] = rep.version
        if name != "greenbone":
            row["authenticated"] = _layer("not_applicable", "This engine has no login")
        ev = e2e.get(activity or "", {})
        good, bad = ev.get("good"), ev.get("bad")
        if good and (not bad or good >= bad):
            row["end_to_end"] = _layer("ok", "A scan using this engine completed and scanned targets", good)
        elif bad:
            row["end_to_end"] = _layer("fail", "The latest scan using this engine failed", bad)
        else:
            row["end_to_end"] = _layer("unknown", "No scan has used this engine yet")
        if name in ("dnsx", "httpx", "subfinder") and not good and not bad:
            row["end_to_end"]["detail"] = "No external discovery run has completed yet"
        out.append(row)
    return out


def ready_count(rows: list[dict]) -> tuple[int, int]:
    """(engines with every applicable layer ok, enabled engines)."""
    enabled = [r for r in rows if r["enabled"]]
    ok = [r for r in enabled if all(r[l]["state"] in ("ok", "not_applicable") for l in (*LAYERS, "end_to_end"))]
    return len(ok), len(enabled)


def now() -> datetime:
    return datetime.now(timezone.utc)
