"""Milestone 3 source adapters: MITRE ATT&CK, Infoblox, Invictus IR and Carpathian.

Each adapter is a pure parser plus a `produce` factory for `runner.run_source`. Fetching is injected (`get_json`, `get_text`) so every adapter is testable
offline, and NONE of them can run unless the source is enabled AND its rights are `permitted` (`ingest.start_run` refuses otherwise). The Infoblox, Invictus IR
and Carpathian endpoints are NOT hard-coded: they come from the environment once their terms have been verified (`endpoint_not_configured` until then).
Downloaded content is only ever parsed as data; nothing is executed, and path patterns are kept as context only.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone
from typing import Callable

import httpx

from app.cti import intel
from app.cti.runner import Bad, Produce, RetryLater, USER_AGENT

ATTACK_RAW = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{d}/{d}-attack.json"
ATTACK_DOMAINS = {"enterprise": "enterprise-attack", "mobile": "mobile-attack", "ics": "ics-attack"}


def not_configured(env: str) -> Exception:
    e = RuntimeError(f"the endpoint is not configured ({env}); it is set only after the source's terms are verified")
    e.code = "endpoint_not_configured"                          # type: ignore[attr-defined]
    return e


def _dt(v) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------- fetch
def live_text(url: str, params: dict | None = None) -> str:
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=120, follow_redirects=False) as c:
        r = c.get(url, params=params or {})
        if r.status_code in (429, 503):
            raise RetryLater(int(r.headers.get("Retry-After") or 300))
        r.raise_for_status()
        return r.text


# ---------------------------------------------------------------- MITRE ATT&CK
def parse_attack(bundle: dict, domain: str, source_key: str = "mitre_attack") -> intel.AttackRelease:
    """STIX 2.x bundle -> one release. Keyed by STIX id, so a changed object updates in place and historical ids are preserved; revoked/deprecated are flags."""
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("not a STIX bundle")
    entities, edges, version = [], [], ""
    for o in bundle["objects"]:
        t = o.get("type")
        if t == "x-mitre-collection":
            version = str(o.get("x_mitre_version", ""))
        if t == "relationship":
            if o.get("relationship_type") != "revoked-by" and o.get("source_ref") and o.get("target_ref"):
                edges.append(intel.EdgeRec(source_key, o["id"], o["source_ref"], o["target_ref"], o["relationship_type"]))
            continue
        kind = intel.KIND_OF.get(t)
        if kind is None or not o.get("name"):
            continue
        refs = [r for r in o.get("external_references", []) if r.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack")]
        attrs: dict = {}
        if kind == "technique":
            attrs = {"tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("phase_name")], "platforms": o.get("x_mitre_platforms", []),
                     "subtechnique": bool(o.get("x_mitre_is_subtechnique"))}
        elif kind == "tactic":
            attrs = {"shortname": o.get("x_mitre_shortname", "")}
        elif kind == "actor":
            attrs = {}
        entities.append(intel.EntityRec(source_key, kind, o["id"], o["name"], domain=domain, code=(refs[0].get("external_id", "") if refs else ""),
                                        aliases=[a for a in (o.get("aliases") or o.get("x_mitre_aliases") or []) if a and a != o["name"]], description=o.get("description", ""),
                                        attrs=attrs, first_seen=(o.get("first_seen") or "")[:10] or None, last_seen=(o.get("last_seen") or "")[:10] or None,
                                        revoked=bool(o.get("revoked")), deprecated=bool(o.get("x_mitre_deprecated")), modified_at=_dt(o.get("modified"))))
    if not version:
        version = max((e.modified_at for e in entities if e.modified_at), default=datetime.now(timezone.utc)).strftime("%Y%m%d")
    return intel.AttackRelease(source_key, domain, version, entities, edges)


def attack_produce(get_json: Callable[[str, dict], dict], domains: tuple = ("enterprise", "mobile", "ics")) -> Produce:
    def produce(cursor: dict):
        def items():
            for d in domains:
                try:
                    yield parse_attack(get_json(ATTACK_RAW.format(d=ATTACK_DOMAINS[d]), {}), d)
                except (ValueError, KeyError, TypeError) as e:
                    yield Bad(d, f"unparseable ATT&CK bundle: {e}", {})
        return items(), lambda: {"checked": datetime.now(timezone.utc).isoformat()}
    return produce


# ---------------------------------------------------------------- Infoblox (CSV or MISP JSON)
_VALUE_COLS = ("indicator", "value", "ioc", "domain", "ip", "url", "hash")
_TYPE_COLS = ("type", "indicator_type", "ioc_type")
_DATE_COLS = ("first_seen", "date", "observed", "observed_at", "timestamp", "last_seen")
MISP_TYPES = {"ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash"}
CATEGORY_HINTS = (("phish", "phishing"), ("c2", "c2"), ("botnet", "c2"), ("malware", "malware"), ("ransom", "malware"))


def _category(*hints: str, default: str = "ioc") -> str:
    h = " ".join(hints).lower()
    return next((c for k, c in CATEGORY_HINTS if k in h), default)


def parse_infoblox(content: str, path: str, source_key: str = "infoblox") -> list:
    """A CSV (header-mapped) or MISP JSON file. An unfamiliar layout is quarantined as one Bad record; one bad row never rejects the file."""
    out: list = []
    text_ = content.lstrip()
    if text_.startswith("{"):
        try:
            ev = json.loads(text_).get("Event", {})
            attrs = ev.get("Attribute", []) + [a for o in ev.get("Object", []) for a in o.get("Attribute", [])]
        except (ValueError, AttributeError) as e:
            return [Bad(path, f"unparseable MISP JSON: {e}", {})]
        for a in attrs:
            t = MISP_TYPES.get(a.get("type", ""))
            if not t:
                continue
            ts = a.get("timestamp")
            out.append(intel.IndicatorRec(source_key, t, a.get("value", ""), _category(a.get("category", ""), a.get("comment", ""), path),
                                          datetime.fromtimestamp(int(ts), timezone.utc) if str(ts or "").isdigit() else None, {"path": path[:200]}))
        return out
    rdr = csv.DictReader(io.StringIO(content))
    rows = list(rdr)
    heads = {h.strip().lower(): h for h in (rdr.fieldnames or []) if h}
    vcol = next((heads[c] for c in _VALUE_COLS if c in heads), None)
    if vcol is None:
        return [Bad(path, "unfamiliar CSV layout: no indicator column", {"columns": list(heads)[:20]})]
    tcol = next((heads[c] for c in _TYPE_COLS if c in heads), None)
    dcol = next((heads[c] for c in _DATE_COLS if c in heads), None)
    for r in rows:
        out.append(intel.IndicatorRec(source_key, (r.get(tcol) or "auto").strip().lower() if tcol else "auto", r.get(vcol) or "", _category(path, (r.get("category") or "")),
                                      _dt(r.get(dcol)) if dcol else None, {"path": path[:200]}))
    return out


def infoblox_produce(get_json: Callable[[str, dict], dict], get_text: Callable[[str, dict | None], str], base: str | None = None) -> Produce:
    """Files by commit and path: the commits endpoint lists what changed since the stored commit; each changed CSV/JSON file is fetched at that commit."""
    def produce(cursor: dict):
        repo = base or os.environ.get("NOVRSOC_CTI_INFOBLOX_REPO", "")
        if not repo:
            raise not_configured("NOVRSOC_CTI_INFOBLOX_REPO")
        return _repo_files(get_json, get_text, "infoblox", repo, cursor, lambda c, p: parse_infoblox(c, p))
    return produce


def _repo_files(get_json, get_text, source_key: str, repo: str, cursor: dict, parse):
    """`repo` is 'owner/name' on GitHub. The cursor holds the last fully processed commit."""
    api = f"https://api.github.com/repos/{repo}"
    head = get_json(f"{api}/commits/HEAD", {})["sha"]
    base = cursor.get("commit", "")

    def items():
        if head == base:
            return
        paths: list[str] = []
        if base:
            page = 1
            while True:
                files = get_json(f"{api}/compare/{base}...{head}", {"per_page": 100, "page": page}).get("files") or []
                paths += [f["filename"] for f in files if f.get("status") != "removed"]
                if len(files) < 100:
                    break
                page += 1
        else:
            paths = [t["path"] for t in get_json(f"{api}/git/trees/{head}", {"recursive": "1"}).get("tree", []) if t.get("type") == "blob"]
        for p in paths:
            if p.lower().endswith((".csv", ".json")):
                yield from parse(get_text(f"https://raw.githubusercontent.com/{repo}/{head}/{p}", None), p)
    return items(), lambda: {"commit": head}


# ---------------------------------------------------------------- Invictus IR (IOC and technique CSV, headers mapped separately)
IOC_HEADERS = {"indicator", "value", "ioc"}
TECH_HEADERS = {"technique_id", "technique", "mitre_id"}


def parse_invictus(content: str, path: str, source_key: str = "invictus_ir") -> list:
    rdr = csv.DictReader(io.StringIO(content))
    rows = list(rdr)
    if not rows:
        return [Bad(path, "empty file", {})]
    heads = {h.strip().lower(): h for h in (rdr.fieldnames or []) if h}
    out: list = []
    if IOC_HEADERS & heads.keys():
        v = heads[sorted(IOC_HEADERS & heads.keys())[0]]
        t, d, a = heads.get("type"), heads.get("date") or heads.get("first_seen"), heads.get("actor") or heads.get("group")
        for r in rows:
            out.append(intel.IndicatorRec(source_key, (r.get(t) or "auto").strip().lower() if t else "auto", r.get(v) or "", _category(path, r.get("description") or ""),
                                          _dt(r.get(d)) if d else None, {"path": path[:200]}, actor_ext_id=f"actor:{(r.get(a) or '').strip().lower()}" if a and (r.get(a) or "").strip() else ""))
    elif TECH_HEADERS & heads.keys():
        tc, ac = heads[sorted(TECH_HEADERS & heads.keys())[0]], heads.get("actor") or heads.get("group")
        if ac is None:
            return [Bad(path, "technique file without an actor column", {"columns": list(heads)[:20]})]
        seen = set()
        for r in rows:
            actor, tech = (r.get(ac) or "").strip(), (r.get(tc) or "").strip().upper()
            if not actor or not re.fullmatch(r"T\d{4}(\.\d{3})?", tech):
                out.append(Bad(f"{path}:{actor}:{tech}", "unrecognised actor or technique id", {}))
                continue
            if actor.lower() not in seen:
                seen.add(actor.lower())
                out.append(intel.EntityRec(source_key, "actor", f"actor:{actor.lower()}", actor))
            out.append(TechniqueUse(source_key, f"actor:{actor.lower()}", tech))
    else:
        return [Bad(path, "unfamiliar CSV layout", {"columns": list(heads)[:20]})]
    return out


class TechniqueUse:
    """An actor's use of a technique, linked to the ATT&CK technique entity by its public id (quarantined when ATT&CK does not know it)."""
    def __init__(self, source_key: str, actor_ext: str, code: str):
        self.source_key, self.actor_ext, self.code, self.ext_id = source_key, actor_ext, code, f"{actor_ext}->{code}"

    def apply(self, conn, run_id) -> str:
        from sqlalchemy import text
        a = conn.execute(text("SELECT id FROM novrsoc.cti_entities WHERE source_key = :s AND ext_id = :e"), {"s": self.source_key, "e": self.actor_ext}).scalar()
        t = conn.execute(text("SELECT id FROM novrsoc.cti_entities WHERE kind = 'technique' AND code = :c AND NOT revoked ORDER BY domain LIMIT 1"), {"c": self.code}).scalar()
        if a is None or t is None:
            raise intel.Invalid("the technique is not in an active ATT&CK release")
        return "new" if conn.execute(text("INSERT INTO novrsoc.cti_edges (source_key, ext_id, src, dst, rel) VALUES (:s, :x, :a, :t, 'uses') ON CONFLICT (source_key, ext_id) DO NOTHING"),
                                     {"s": self.source_key, "x": self.ext_id, "a": a, "t": t}).rowcount else "same"


def invictus_produce(get_json, get_text, base: str | None = None) -> Produce:
    def produce(cursor: dict):
        repo = base or os.environ.get("NOVRSOC_CTI_INVICTUS_REPO", "")
        if not repo:
            raise not_configured("NOVRSOC_CTI_INVICTUS_REPO")
        return _repo_files(get_json, get_text, "invictus_ir", repo, cursor, lambda c, p: parse_invictus(c, p))
    return produce


# ---------------------------------------------------------------- Carpathian (hourly manifest + full IP blocklist)
def parse_carpathian(manifest: dict, blocklist: str, source_key: str = "carpathian") -> intel.SnapshotRec:
    """Validates the manifest against the blocklist before anything is replaced. Non-IP lines (path patterns, config) are context only and never executed."""
    if not isinstance(manifest, dict) or not manifest.get("generated_at"):
        raise ValueError("the manifest has no generated_at")
    ips, other = [], 0
    for line in blocklist.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            ips.append(intel.normalize("ip", line)[1])
        except intel.Invalid:
            other += 1                                           # path patterns and anything else: context only
    want = manifest.get("sha256")
    if want and hashlib.sha256(blocklist.encode()).hexdigest() != str(want).lower():
        raise ValueError("the blocklist does not match the manifest digest")
    if manifest.get("count") is not None and int(manifest["count"]) != len(ips) + other:
        raise ValueError("the blocklist entry count does not match the manifest")
    at = _dt(manifest["generated_at"])
    if at is None:
        raise ValueError("generated_at is not a date")
    return intel.SnapshotRec(source_key, "malicious_ip", sorted(set(ips)), at)


def carpathian_produce(get_json, get_text, manifest_url: str | None = None) -> Produce:
    def produce(cursor: dict):
        url = manifest_url or os.environ.get("NOVRSOC_CTI_CARPATHIAN_MANIFEST", "")
        if not url:
            raise not_configured("NOVRSOC_CTI_CARPATHIAN_MANIFEST")
        m = get_json(url, {})
        stamp = str(m.get("generated_at", ""))

        def items():
            if stamp and stamp == cursor.get("generated_at"):
                return                                           # nothing new this hour
            try:
                yield parse_carpathian(m, get_text(str(m.get("blocklist_url") or url.rsplit("/", 1)[0] + "/blocklist.txt"), None))
            except (ValueError, TypeError) as e:
                yield Bad("snapshot", f"snapshot rejected: {e}", {})
        return items(), lambda: {"generated_at": stamp}
    return produce
