"""CTI platform services: the intelligence source catalogue, run outcomes, revision history and STIX-derived
advisories / actor profiles. Runs under the caller's organization context (RLS applies to every table used here).

Source catalogue (ti_sources)
  * The catalogue is the organization's record of each source: provider, runner, enabled state, the AUTHENTICATION
    REFERENCE (never a value), licence note, polling interval, non-secret configuration, cursor and health.
  * A source that the edge feeder or the jobs worker delivers for, and that is not catalogued yet, is registered on its
    first delivery (registered_by says so) as enabled: it was configured by an operator on the runner's host.
  * A catalogued source that is disabled is REFUSED at delivery (recorded as a `refused` run) and skipped by the jobs
    worker. Nothing is enabled by default when an operator registers a source.
  * Errors are stored as a fixed code plus a sanitized message: URLs lose their user info and query, bearer tokens,
    key=value secrets and long token-like strings are replaced; at most 300 characters.

Revisions (ti_revisions): every actor and advisory change writes the content with its SHA-256 (append-only).

STIX derivation: advisories come from stored STIX `report` objects; actor profiles from `intrusion-set` and
`threat-actor` objects. Both are previewable, idempotent (by STIX id, then by publisher+reference / name or alias) and
never invent attribution: an imported actor is `suspected` when the object carries a confidence, otherwise `unknown`,
and cites the delivering source.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.errors import ApiError

REQUIRES_AUTH = {"abusech_threatfox", "abusech_urlhaus", "misp"}
_SECRET_KEY = re.compile(r"(key|token|secret|passw|authori[sz]ation|credential|cookie|bearer)", re.I)
_AUTH_REF = re.compile(r"^(/[A-Za-z0-9_./-]{1,199}|[A-Z][A-Z0-9_]{2,63}|vault:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CATALOGUE_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,59}$")


# ---------------------------------------------------------------- sanitization and validation
def sanitize_error(message: str) -> str:
    """A provider error safe to store and show: no credentials, tokens, query strings or control characters."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(message or ""))
    s = re.sub(r"(?i)(https?://)[^/\s@]*@", r"\1", s)                                   # user info in URLs
    s = re.sub(r"(?i)(https?://[^\s?#]+)[?#]\S*", r"\1", s)                               # query strings and fragments
    s = re.sub(r"(?i)\b(bearer|basic|token|apikey|api-key|auth-key)\s+[^\s,;]+", r"\1 [redacted]", s)
    s = re.sub(r"(?i)\b([a-z0-9_-]*(?:key|token|secret|passw(?:or)?d|auth)[a-z0-9_-]*)\s*[=:]\s*[^\s,;&]+", r"\1=[redacted]", s)
    s = re.sub(r"[A-Za-z0-9+/_=-]{32,}", "[redacted]", s)                                 # long token-like strings
    return re.sub(r"\s+", " ", s).strip()[:300]


def check_auth_ref(ref: str) -> None:
    """auth_ref names WHERE a credential is (an absolute file path, an environment variable name or vault:<id>)."""
    if ref and not _AUTH_REF.match(ref):
        raise ApiError(422, "validation_error", "auth_ref must be an absolute credential file path, an environment variable name "
                                                "or vault:<entry id>; credential values are never stored")


def check_config(config: dict, depth: int = 0) -> None:
    if depth > 3:
        raise ApiError(422, "validation_error", "configuration is nested too deeply")
    if len(json.dumps(config, default=str)) > 8000:
        raise ApiError(422, "validation_error", "configuration is too large")
    for k, v in config.items():
        if _SECRET_KEY.search(str(k)):
            raise ApiError(422, "validation_error", f"configuration key '{str(k)[:40]}' looks like a secret: use auth_ref instead")
        if isinstance(v, dict):
            check_config(v, depth + 1)
        elif isinstance(v, str) and (len(v) > 500 or re.search(r"(?i)https?://[^/\s]*@", v)):
            raise ApiError(422, "validation_error", f"configuration value of '{str(k)[:40]}' is not allowed (too long, or carries credentials)")


# ---------------------------------------------------------------- source state
def source_state(r, now: datetime | None = None) -> tuple[str, str]:
    now = now or datetime.now(timezone.utc)
    if not r.enabled:
        return "disabled", "Disabled in the catalogue: nothing is collected or accepted for it."
    if r.provider in REQUIRES_AUTH and r.auth_mode == "none":
        return "configuration_required", "This provider needs a credential reference (auth_ref) before it can run."
    if r.last_attempt_at is None and r.last_success_at is None:
        return "never_run", "Enabled, but no attempt has been recorded yet."
    if r.consecutive_failures > 0:
        return "failing", f"{r.consecutive_failures} consecutive failed attempt(s); last error {r.last_error_code or 'unknown'}."
    window = max(timedelta(hours=24), timedelta(minutes=2 * (r.poll_interval_minutes or 0)))
    if r.last_success_at is None or now - r.last_success_at > window:
        return "stale", f"No successful delivery within {int(window.total_seconds() // 3600)} hours."
    return "healthy", "Delivering."


def ensure_source(conn: Connection, org_id, name: str, *, provider: str, kind: str, runner: str, registered_by: str):
    """The catalogue row of a source, registering it (enabled: an operator configured the runner) on first delivery."""
    row = conn.execute(text("SELECT * FROM novrsoc.ti_sources WHERE name = :n"), {"n": name}).first()
    if row is not None:
        return row
    return conn.execute(text("""INSERT INTO novrsoc.ti_sources (org_id, name, provider, kind, runner, enabled, registered_by)
                                VALUES (:o, :n, :p, :k, :r, true, :b)
                                ON CONFLICT (org_id, name) DO UPDATE SET updated_at = novrsoc.ti_sources.updated_at RETURNING *"""),
                        {"o": org_id, "n": name, "p": provider, "k": kind, "r": runner, "b": registered_by[:200]}).one()


def guess_provider(name: str, collection: str = "") -> str:
    probe = f"{name} {collection}".lower()
    for needle, provider in (("feodo", "abusech_feodo"), ("threatfox", "abusech_threatfox"), ("urlhaus", "abusech_urlhaus"),
                             ("misp", "misp"), ("nvd", "nvd")):
        if needle in probe:
            return provider
    return "taxii"


def record_success(conn: Connection, name: str) -> None:
    conn.execute(text("""UPDATE novrsoc.ti_sources SET last_attempt_at = now(), last_success_at = now(), last_error_code = NULL,
                         last_error = '', consecutive_failures = 0, retry_requested_at = NULL, updated_at = now() WHERE name = :n"""),
                 {"n": name})


def record_failure(conn: Connection, org_id, name: str, *, collection: str = "", error_code: str, error: str = "",
                   outcome: str = "failed") -> None:
    """A failed or refused attempt: history row plus the source's health (sanitized message only)."""
    conn.execute(text("""INSERT INTO novrsoc.ti_feed_runs (org_id, source, collection, objects_received, objects_stored, indicators_imported,
                                                           rejected, outcome, error_code)
                         VALUES (:o, :s, :c, 0, 0, 0, 0, :x, :e)"""),
                 {"o": org_id, "s": name, "c": collection[:200], "x": outcome, "e": error_code})
    if outcome == "failed":
        conn.execute(text("""UPDATE novrsoc.ti_sources SET last_attempt_at = now(), last_error_code = :e, last_error = :m,
                             consecutive_failures = consecutive_failures + 1, updated_at = now() WHERE name = :n"""),
                     {"e": error_code, "m": sanitize_error(error), "n": name})


# ---------------------------------------------------------------- revisions
def revision(conn: Connection, org_id, object_type: str, object_id, action: str, content: dict, *, user_id=None, label: str = "") -> None:
    canonical = json.dumps(content, sort_keys=True, default=str)
    conn.execute(text("""INSERT INTO novrsoc.ti_revisions (org_id, object_type, object_id, action, content, sha256, changed_by, changed_label)
                         VALUES (:o, :t, :i, :a, CAST(:c AS jsonb), :h, :u, :l)"""),
                 {"o": org_id, "t": object_type, "i": object_id, "a": action, "c": canonical,
                  "h": hashlib.sha256(canonical.encode()).hexdigest(), "u": user_id, "l": label[:200]})


def revisions(conn: Connection, object_type: str, object_id) -> list:
    return conn.execute(text("""SELECT * FROM novrsoc.ti_revisions WHERE object_type = :t AND object_id = :i
                                ORDER BY changed_at DESC LIMIT 100"""), {"t": object_type, "i": object_id}).all()


# ---------------------------------------------------------------- STIX derivation
def _latest(conn: Connection, types: tuple[str, ...], source: str | None) -> list:
    return conn.execute(text("""SELECT DISTINCT ON (stix_id) stix_id, type, object, source FROM novrsoc.ti_stix_objects
                                WHERE type = ANY(:t) AND (CAST(:s AS text) IS NULL OR source = :s)
                                ORDER BY stix_id, modified DESC LIMIT 5000"""), {"t": list(types), "s": source}).all()


def _ts(v) -> datetime | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else None
    except ValueError:
        return None


def advisory_from_report(conn: Connection, r) -> tuple[dict | None, str]:
    o = r.object or {}
    title = str(o.get("name") or "").strip()[:300]
    if len(title) < 3:
        return None, "the report has no usable name"
    refs = [x for x in o.get("external_references") or [] if isinstance(x, dict)]
    ext = next((x for x in refs if x.get("external_id")), None)
    publisher = None
    if o.get("created_by_ref"):
        publisher = conn.execute(text("""SELECT object ->> 'name' FROM novrsoc.ti_stix_objects WHERE stix_id = :i
                                         ORDER BY modified DESC LIMIT 1"""), {"i": o["created_by_ref"]}).scalar()
    publisher = (publisher or (ext or {}).get("source_name") or r.source or "unknown")[:200]
    object_refs = [str(x) for x in o.get("object_refs") or []]
    cves = set()
    vulns = [x for x in object_refs if x.startswith("vulnerability--")]
    if vulns:
        for v in conn.execute(text("""SELECT DISTINCT ON (stix_id) object FROM novrsoc.ti_stix_objects WHERE stix_id = ANY(:v)
                                      ORDER BY stix_id, modified DESC"""), {"v": vulns}):
            vo = v.object or {}
            cve = next((str(x.get("external_id", "")).upper() for x in vo.get("external_references", []) if x.get("source_name") == "cve"), "") \
                or str(vo.get("name", "")).upper()
            if _CVE.match(cve):
                cves.add(cve)
    conf = o.get("confidence")
    return {"reference": str((ext or {}).get("external_id") or r.stix_id)[:200], "title": title, "publisher": publisher,
            "source": str(r.source)[:80], "source_ref": r.stix_id, "stix_id": r.stix_id,
            "published_at": _ts(o.get("published")), "modified_at": _ts(o.get("modified")),
            "confidence": int(conf) if isinstance(conf, int) and 0 <= conf <= 100 else None, "cves": sorted(cves),
            "description": str(o.get("description") or "")[:20000],
            "external_references": [{"source_name": str(x.get("source_name") or "")[:200] or "reference", "url": str(x.get("url") or "")[:1000],
                                     "external_id": str(x.get("external_id") or "")[:200]} for x in refs[:50]],
            "indicator_refs": [x for x in object_refs if x.startswith("indicator--")],
            "actor_refs": [x for x in object_refs if x.startswith(("intrusion-set--", "threat-actor--"))]}, ""


def actor_from_stix(r) -> tuple[dict | None, str]:
    o = r.object or {}
    name = str(o.get("name") or "").strip()
    if not 2 <= len(name) <= 120:
        return None, "the object has no usable name"
    conf = o.get("confidence")
    confident = isinstance(conf, int) and 1 <= conf <= 100
    refs = [x for x in o.get("external_references") or [] if isinstance(x, dict)]
    url = next((str(x.get("url")) for x in refs if x.get("url")), "")
    techniques = sorted({str(x.get("external_id")).upper() for x in refs
                         if x.get("source_name") == "mitre-attack" and re.match(r"^T\d{4}(\.\d{3})?$", str(x.get("external_id", "")).upper())})
    return {"name": name, "aliases": [str(a)[:120] for a in (o.get("aliases") or []) if str(a).strip() and str(a) != name][:30],
            "attribution": "suspected" if confident else "unknown", "confidence": int(conf) if confident else 0,
            "description": str(o.get("description") or "")[:8000],
            "motivations": [str(m)[:80] for m in ([o.get("primary_motivation")] if o.get("primary_motivation") else [])
                            + list(o.get("secondary_motivations") or [])][:10],
            "techniques": techniques[:100], "first_seen": (_ts(o.get("first_seen")) or None),
            "last_seen": (_ts(o.get("last_seen")) or None), "stix_id": r.stix_id,
            "sources": [{"name": f"STIX feed {r.source}"[:200], "url": url[:500], "published": None}]}, ""


def derive_actors(conn: Connection, org_id, *, preview: bool, source: str | None, user_id=None, label: str = "") -> dict:
    items, created, updated, skipped = [], 0, 0, 0
    for r in _latest(conn, ("intrusion-set", "threat-actor"), source):
        a, why = actor_from_stix(r)
        if a is None:
            items.append({"stix_id": r.stix_id, "name": "", "action": "skip", "reason": why})
            skipped += 1
            continue
        names = [a["name"].lower(), *[x.lower() for x in a["aliases"]]]
        cur = conn.execute(text("""SELECT * FROM novrsoc.ti_threat_actors WHERE org_id = :o AND (stix_id = :s OR lower(name) = ANY(:n)
                                   OR EXISTS (SELECT 1 FROM unnest(aliases) x WHERE lower(x) = ANY(:n))) ORDER BY (stix_id = :s) DESC LIMIT 1"""),
                           {"o": org_id, "s": a["stix_id"], "n": names}).first()
        if cur is not None and cur.stix_id == a["stix_id"]:
            items.append({"stix_id": r.stix_id, "name": a["name"], "action": "unchanged", "reason": "already imported"})
            continue
        if cur is not None:
            # An analyst-maintained profile with the same name or alias: never overwritten, only reported.
            items.append({"stix_id": r.stix_id, "name": a["name"], "action": "skip",
                          "reason": f"a profile named '{cur.name}' exists; link or merge it by hand"})
            skipped += 1
            continue
        items.append({"stix_id": r.stix_id, "name": a["name"], "action": "create", "reason": a["attribution"]})
        if preview:
            continue
        row = conn.execute(text("""INSERT INTO novrsoc.ti_threat_actors (org_id, name, aliases, attribution, confidence, description, motivations,
                                     techniques, first_seen, last_seen, sources, stix_id, created_by, created_label)
                                   VALUES (:o, :n, :al, :at, :c, :d, :m, :te, :fs, :ls, CAST(:src AS jsonb), :sid, :u, :l) RETURNING id"""),
                           {"o": org_id, "n": a["name"], "al": a["aliases"], "at": a["attribution"], "c": a["confidence"], "d": a["description"],
                            "m": a["motivations"], "te": a["techniques"], "fs": a["first_seen"].date() if a["first_seen"] else None,
                            "ls": a["last_seen"].date() if a["last_seen"] else None, "src": json.dumps(a["sources"]), "sid": a["stix_id"],
                            "u": user_id, "l": label}).one()
        revision(conn, org_id, "actor", row.id, "imported", {k: v for k, v in a.items()}, user_id=user_id, label=label)
        created += 1
    return {"preview": preview, "items": items[:1000], "created": created, "updated": updated, "skipped": skipped}


def derive_advisories(conn: Connection, org_id, *, preview: bool, source: str | None, user_id=None, label: str = "") -> dict:
    items, created, updated, skipped = [], 0, 0, 0
    for r in _latest(conn, ("report",), source):
        a, why = advisory_from_report(conn, r)
        if a is None:
            items.append({"stix_id": r.stix_id, "name": "", "action": "skip", "reason": why})
            skipped += 1
            continue
        cur = conn.execute(text("""SELECT * FROM novrsoc.ti_advisories WHERE org_id = :o AND (stix_id = :s OR (publisher = :p AND reference = :r))
                                   LIMIT 1"""), {"o": org_id, "s": a["stix_id"], "p": a["publisher"], "r": a["reference"]}).first()
        same = cur is not None and cur.title == a["title"] and cur.description == a["description"] and sorted(cur.cves) == a["cves"] \
            and cur.modified_at == a["modified_at"]
        action = "create" if cur is None else ("unchanged" if same else "update")
        items.append({"stix_id": r.stix_id, "name": a["title"], "action": action, "reason": a["publisher"]})
        if preview or action == "unchanged":
            continue
        params = {"o": org_id, "ref": a["reference"], "t": a["title"], "p": a["publisher"], "s": a["source"], "sr": a["source_ref"],
                  "pa": a["published_at"], "ma": a["modified_at"], "c": a["confidence"], "cv": a["cves"], "d": a["description"],
                  "er": json.dumps(a["external_references"]), "sid": a["stix_id"], "u": user_id, "l": label}
        if cur is None:
            adv = conn.execute(text("""INSERT INTO novrsoc.ti_advisories (org_id, reference, title, publisher, source, source_ref, published_at,
                                         modified_at, confidence, cves, description, external_references, stix_id, created_by, created_label)
                                       VALUES (:o, :ref, :t, :p, :s, :sr, :pa, :ma, :c, :cv, :d, CAST(:er AS jsonb), :sid, :u, :l) RETURNING id"""),
                               params).one().id
            created += 1
        else:
            adv = conn.execute(text("""UPDATE novrsoc.ti_advisories SET title = :t, source_ref = :sr, published_at = :pa, modified_at = :ma,
                                         confidence = :c, cves = :cv, description = :d, external_references = CAST(:er AS jsonb), stix_id = :sid,
                                         revision = revision + 1, updated_at = now() WHERE id = :id RETURNING id"""),
                               {**params, "id": cur.id}).one().id
            updated += 1
        # An indicator keeps the feed's STIX id in source_ref (its own stix_id is derived from type and value).
        for kind, refs, query in (("indicator", a["indicator_refs"],
                                   "SELECT id FROM novrsoc.ti_indicators WHERE org_id = :o AND (source_ref = ANY(:r) OR stix_id = ANY(:r))"),
                                  ("actor", a["actor_refs"], "SELECT id FROM novrsoc.ti_threat_actors WHERE org_id = :o AND stix_id = ANY(:r)")):
            if not refs:
                continue
            for x in conn.execute(text(query), {"o": org_id, "r": refs}):
                conn.execute(text("""INSERT INTO novrsoc.ti_advisory_links (org_id, advisory_id, link_type, ref_id, rationale, created_label)
                                     VALUES (:o, :a, :t, :r, 'Referenced by the STIX report (object_refs)', :l)
                                     ON CONFLICT (advisory_id, link_type, ref_id) DO NOTHING"""),
                             {"o": org_id, "a": adv, "t": kind, "r": x.id, "l": label})
        revision(conn, org_id, "advisory", adv, "imported", {k: v for k, v in a.items()}, user_id=user_id, label=label)
    return {"preview": preview, "items": items[:1000], "created": created, "updated": updated, "skipped": skipped}
