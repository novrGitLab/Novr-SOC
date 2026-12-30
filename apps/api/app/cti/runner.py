"""Runs one public source end to end: gate, lock, fetch, store in batches, checkpoint, record the outcome.

`run_source` is source-agnostic. A source supplies `produce(cursor)` returning (items, final_cursor): `items` yields `CveRecord` or `Bad`, and
`final_cursor()` is read only after every item was stored. Batches commit separately (a replay of the same content changes nothing), the cursor moves only
on success, and one malformed record never stops the run.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.cti import ingest, intel, sources as src

log = logging.getLogger("novrsoc.cti")
BATCH = 200
USER_AGENT = "NovrSOC-CTI/1.0"


@dataclass
class Bad:
    external_id: str
    reason: str
    payload: dict


class RetryLater(Exception):
    """The upstream asked us to wait (HTTP 429/503 with Retry-After)."""
    def __init__(self, seconds: int, message: str = "upstream asked to retry later"):
        super().__init__(message)
        self.seconds = seconds


Produce = Callable[[dict], tuple[Iterable, Callable[[], dict]]]


def run_source(engine: Engine, source_key: str, produce: Produce, *, upstream_changed_at: Callable[[], datetime | None] | None = None) -> dict:
    with engine.begin() as conn:
        run_id = ingest.start_run(conn, source_key)             # SourceGated propagates: nothing was touched
        if run_id is None:
            return {"status": "already_running"}
        cursor = conn.execute(text("SELECT cursor FROM novrsoc.cti_sources WHERE key = :k"), {"k": source_key}).scalar_one()
    counts = {"accepted": 0, "updated": 0, "rejected": 0}
    try:
        items, final_cursor = produce(cursor)
        batch: list = []

        def flush() -> None:
            if not batch:
                return
            with engine.begin() as conn:
                for it in batch:
                    if isinstance(it, Bad):
                        ingest.quarantine(conn, run_id, source_key, it.external_id, it.reason, it.payload)
                        counts["rejected"] += 1
                        continue
                    if hasattr(it, "apply"):                              # milestone 3 records: indicators, entities, relationships, releases, snapshots
                        try:
                            with conn.begin_nested():
                                outcome = it.apply(conn, run_id)
                        except (intel.Invalid, intel.Hold) as e:
                            ingest.quarantine(conn, run_id, source_key, getattr(it, "ext_id", "") or getattr(it, "value", "") or source_key, str(e)[:300], {})
                            counts["rejected"] += 1
                            continue
                    else:
                        outcome = ingest.ingest_cve(conn, run_id, it)
                    if outcome == "new":
                        counts["accepted"] += 1
                    elif outcome == "modified":
                        counts["updated"] += 1
            batch.clear()

        for it in items:
            batch.append(it)
            if len(batch) >= BATCH:
                flush()
        flush()
        cursor_after = final_cursor()                           # read only after every item was stored
    except RetryLater as e:
        with engine.begin() as conn:
            ingest.fail_run(conn, run_id, source_key, "rate_limited", str(e), retry_after=e.seconds)
        return {"status": "failed", "error": "rate_limited", **counts}
    except Exception as e:  # noqa: BLE001  a failed run keeps its cursor and is retried with backoff
        log.warning("CTI source %s failed: %s", source_key, type(e).__name__)
        with engine.begin() as conn:
            ingest.fail_run(conn, run_id, source_key, getattr(e, "code", "source_error"), f"{type(e).__name__}: {str(e)[:200]}")
        return {"status": "failed", "error": type(e).__name__, **counts}
    with engine.begin() as conn:
        status = ingest.finish_run(conn, run_id, source_key, cursor_after=cursor_after, upstream_changed_at=upstream_changed_at() if upstream_changed_at else None, **counts)
    return {"status": status, **counts}


# ---------------------------------------------------------------- NVD
def live_get(url: str, params: dict) -> dict:
    headers = {"User-Agent": USER_AGENT}
    key = os.environ.get("NOVRSOC_NVD_API_KEY", "")
    if key and "nvd.nist.gov" in url:
        headers["apiKey"] = key                                  # never logged
    with httpx.Client(headers=headers, timeout=60, follow_redirects=False) as c:
        r = c.get(url, params=params)
        if r.status_code in (429, 503):
            raise RetryLater(int(r.headers.get("Retry-After") or 300))
        r.raise_for_status()
        return r.json()


def nvd_produce(get: src.GetJson, now: Callable[[], datetime] = lambda: datetime.now(timezone.utc), first_lookback: timedelta = timedelta(days=1)) -> Produce:
    """Bounded last-modified windows with overlap. The watermark is the time the run STARTED, committed only after the final page."""
    def produce(cursor: dict):
        started = now()
        mark = datetime.fromisoformat(cursor["watermark"]) if cursor.get("watermark") else started - first_lookback

        def items():
            for start, end in src.nvd_windows(mark, started):
                for raw in src.nvd_fetch(get, start, end):
                    try:
                        yield src.parse_nvd(raw)
                    except (ValueError, KeyError, TypeError) as e:
                        yield Bad((raw.get("cve") or {}).get("id", "") if isinstance(raw, dict) else "", f"unparseable NVD item: {e}", raw if isinstance(raw, dict) else {})
        return items(), lambda: {"watermark": started.isoformat()}
    return produce


# ---------------------------------------------------------------- CVE Program
GITHUB_API = "https://api.github.com/repos/CVEProject/cvelistV5"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5"


Download = Callable[[str], str]      # url -> path of a local file (the caller removes it)


def live_download(url: str) -> str:
    """Streams a release asset to a temporary file (the baseline is hundreds of MB; never held in memory). Only the GitHub asset hosts are followed."""
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".zip")
    with os.fdopen(fd, "wb") as out, httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=600, follow_redirects=True) as c, c.stream("GET", url) as r:
        if r.status_code in (429, 503):
            raise RetryLater(int(r.headers.get("Retry-After") or 600))
        r.raise_for_status()
        for chunk in r.iter_bytes(1 << 20):
            out.write(chunk)
    return path


def cve_baseline_records(path: str):
    """Yield parsed CVE records (or Bad) from the baseline archive: `cves/**/CVE-*.json`, inside the asset or inside a nested zip."""
    import io
    import json
    import zipfile

    def walk(z: zipfile.ZipFile):
        for name in z.namelist():
            if name.lower().endswith(".zip"):
                with z.open(name) as inner:
                    yield from walk(zipfile.ZipFile(io.BytesIO(inner.read())))
            elif name.endswith(".json") and "/CVE-" in "/" + name and "delta" not in name.rsplit("/", 1)[-1].lower():
                try:
                    doc = json.loads(z.read(name))
                    yield src.parse_cve_program(doc)
                except (ValueError, KeyError, TypeError) as e:
                    yield Bad(name.rsplit("/", 1)[-1][:-5], f"unparseable CVE record: {e}", {})
    with zipfile.ZipFile(path) as z:
        yield from walk(z)


def cve_program_baseline_produce(get: src.GetJson, download: Download) -> Produce:
    """The one-time baseline: the repository's published `all_CVEs_at_midnight` release asset, pinned to the release tag's commit.
    The cursor is set to that commit only after EVERY record was stored, so an interrupted load restarts from the same baseline and a replay changes nothing."""
    def produce(cursor: dict):
        rel = get(f"{GITHUB_API}/releases/latest", {})
        asset = next((a for a in rel.get("assets", []) if str(a.get("name", "")).endswith("all_CVEs_at_midnight.zip.zip") or str(a.get("name", "")).endswith("_all_CVEs_at_midnight.zip")), None)
        if asset is None:
            err = RuntimeError("the latest release has no baseline asset")
            err.code = "baseline_asset_missing"                  # type: ignore[attr-defined]
            raise err
        sha = get(f"{GITHUB_API}/commits/{rel['tag_name']}", {})["sha"]
        path = download(asset["browser_download_url"])

        def items():
            try:
                yield from cve_baseline_records(path)
            finally:
                try:
                    os.remove(path)
                except OSError:
                    pass
        return items(), lambda: {"commit": sha, "baseline": rel["tag_name"]}
    return produce


def cve_program_produce(get: src.GetJson, download: Download | None = None) -> Produce:
    """Changed JSON records by commit (the repository's compare API). With an empty cursor the pinned baseline loads first (when a downloader is given;
    otherwise the run fails with `baseline_required`)."""
    def produce(cursor: dict):
        base = cursor.get("commit", "")
        if not base:
            if download is not None:
                return cve_program_baseline_produce(get, download)(cursor)
            err = RuntimeError("load the pinned baseline first (no commit cursor)")
            err.code = "baseline_required"                       # type: ignore[attr-defined]
            raise err
        head = get(f"{GITHUB_API}/commits/main", {})["sha"]

        def items():
            if head == base:
                return
            page = 1
            while True:
                cmp_ = get(f"{GITHUB_API}/compare/{base}...{head}", {"per_page": 100, "page": page})
                files = cmp_.get("files") or []
                for f in files:
                    name = f.get("filename", "")
                    if not (name.startswith("cves/") and name.endswith(".json")) or f.get("status") == "removed":
                        continue
                    doc = get(f"{RAW}/{head}/{name}", {})
                    try:
                        yield src.parse_cve_program(doc)
                    except (ValueError, KeyError, TypeError) as e:
                        yield Bad(name.rsplit("/", 1)[-1][:-5], f"unparseable CVE record: {e}", doc if isinstance(doc, dict) else {})
                if len(files) < 100:
                    return
                page += 1
        return items(), lambda: {"commit": head}
    return produce
