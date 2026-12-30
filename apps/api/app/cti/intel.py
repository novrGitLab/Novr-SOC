"""Milestone 3 records: indicators, entities and relationships, with the rules that keep them honest.

* One canonical typed value per indicator, many source observations. Re-importing never refreshes a dated observation (no renewed freshness).
* Historical IOC files are context only 30 days after the dated observation (immediately when undated); only a source snapshot member stays current.
* A shared alias never merges two groups: it is queued in `cti_alias_review`.
* A failed run never removes membership; only a validated, complete snapshot expires members that are no longer listed.
Every record exposes `apply(conn, run_id) -> 'new' | 'modified' | 'same'` so `runner.run_source` stays source-agnostic.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection

FRESH_FOR = timedelta(days=30)
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_HASH = {32: "md5", 40: "sha1", 64: "sha256"}
KIND_OF = {"intrusion-set": "actor", "malware": "malware", "tool": "tool", "campaign": "campaign", "attack-pattern": "technique", "x-mitre-tactic": "tactic", "course-of-action": "mitigation"}


class Invalid(ValueError):
    """The record is malformed or unfamiliar: it goes to quarantine, the run continues."""


class Hold(Exception):
    """A snapshot failed validation (empty, mismatched or anomalous). The previous membership stays untouched."""
    code = "snapshot_held"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def refang(v: str) -> str:
    v = v.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[dot]", ".")
    return re.sub(r"^hxxp", "http", v, flags=re.I)


def normalize(itype: str, value: str) -> tuple[str, str]:
    """Returns (type, canonical value). Raises Invalid. `itype` may be 'auto'."""
    v = refang(value or "")
    if not v or len(v) > 2000:
        raise Invalid("empty or oversized value")
    if itype in ("ip", "auto"):
        try:
            a = ipaddress.ip_address(v)
            if not a.is_global:
                raise Invalid("not a public IP address")
            return "ip", a.compressed
        except ValueError:
            if itype == "ip":
                raise Invalid("not an IP address") from None
    if itype in ("hash", "auto") and re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in _HASH:
        return "hash", v.lower()
    if itype in ("url", "auto") and re.match(r"^https?://", v, re.I):
        scheme, rest = v.split("://", 1)
        rest = rest.split("#", 1)[0]
        host, _, tail = rest.partition("/")
        host = host.rsplit("@", 1)[-1].lower()                      # drop user information
        return "url", f"{scheme.lower()}://{host}{'/' + tail if tail else ''}"
    if itype in ("domain", "auto"):
        d = v.lower().rstrip(".")
        try:
            d = d.encode("idna").decode()
        except UnicodeError:
            raise Invalid("not a domain name") from None
        if _DOMAIN.match(d):
            return "domain", d
    raise Invalid(f"not a valid {itype if itype != 'auto' else 'indicator'}")


def redact_url(url: str) -> tuple[str, str]:
    """For customer-submitted URLs: never visited; query VALUES (tokens, addresses) are removed and credentials dropped. Returns (url, host)."""
    t, v = normalize("url", url)
    base, _, query = v.partition("?")
    if query:
        base += "?" + "&".join((p.split("=", 1)[0] + "=REDACTED") if "=" in p else p for p in query.split("&"))
    host = base.split("://", 1)[1].split("/", 1)[0].split(":")[0]
    return base, host


def _digest(*parts) -> str:
    return json.dumps(parts, sort_keys=True, default=str)


# ---------------------------------------------------------------- records
@dataclass
class IndicatorRec:
    source_key: str
    itype: str
    value: str
    category: str
    observed_at: datetime | None = None
    context: dict = field(default_factory=dict)
    actor_ext_id: str = ""

    def apply(self, conn: Connection, run_id) -> str:
        t, v = normalize(self.itype, self.value)
        ind = conn.execute(text("INSERT INTO novrsoc.cti_indicators (itype, value) VALUES (:t, :v) ON CONFLICT (itype, value) DO UPDATE SET value = EXCLUDED.value RETURNING id"),
                           {"t": t, "v": v}).scalar_one()
        ent = conn.execute(text("SELECT id FROM novrsoc.cti_entities WHERE source_key = :s AND ext_id = :e"), {"s": self.source_key, "e": self.actor_ext_id}).scalar() if self.actor_ext_id else None
        old = conn.execute(text("SELECT id, context FROM novrsoc.cti_indicator_obs WHERE indicator_id = :i AND source_key = :s AND category = :c"),
                           {"i": ind, "s": self.source_key, "c": self.category}).first()
        ctx = json.dumps(self.context)[:4000]
        if old is None:
            conn.execute(text("""INSERT INTO novrsoc.cti_indicator_obs (indicator_id, source_key, category, observed_at, entity_id, context)
                                 VALUES (:i, :s, :c, :o, :e, CAST(:x AS jsonb))"""), {"i": ind, "s": self.source_key, "c": self.category, "o": self.observed_at, "e": ent, "x": ctx})
            return "new"
        # observed_at is never moved forward by a re-import: freshness is earned by a newly dated observation in a NEWER file, not by importing the file again
        conn.execute(text("""UPDATE novrsoc.cti_indicator_obs SET last_seen_at = now(), active = true, entity_id = COALESCE(entity_id, :e),
                                    observed_at = CASE WHEN observed_at IS NULL THEN :o ELSE observed_at END WHERE id = :id"""), {"id": old.id, "e": ent, "o": self.observed_at})
        return "same"


@dataclass
class EntityRec:
    source_key: str
    kind: str
    ext_id: str
    name: str
    domain: str = ""
    code: str = ""
    aliases: list = field(default_factory=list)
    description: str = ""
    attrs: dict = field(default_factory=dict)
    first_seen: str | None = None
    last_seen: str | None = None
    revoked: bool = False
    deprecated: bool = False
    modified_at: datetime | None = None

    def apply(self, conn: Connection, run_id) -> str:
        mod = self.modified_at or _now()
        cur = conn.execute(text("SELECT id, modified_at FROM novrsoc.cti_entities WHERE source_key = :s AND ext_id = :e"), {"s": self.source_key, "e": self.ext_id}).first()
        args = {"s": self.source_key, "k": self.kind, "e": self.ext_id, "d": self.domain, "c": self.code, "n": self.name[:300], "a": [a[:300] for a in self.aliases if a][:40],
                "ds": self.description[:20000], "at": json.dumps(self.attrs)[:20000], "fs": self.first_seen, "ls": self.last_seen, "r": self.revoked, "dp": self.deprecated, "m": mod}
        if cur is None:
            eid = conn.execute(text("""INSERT INTO novrsoc.cti_entities (source_key, kind, ext_id, domain, code, name, aliases, description, attrs, first_seen, last_seen, revoked, deprecated, modified_at)
                                       VALUES (:s, :k, :e, :d, :c, :n, :a, :ds, CAST(:at AS jsonb), CAST(:fs AS date), CAST(:ls AS date), :r, :dp, :m) RETURNING id"""), args).scalar_one()
            outcome = "new"
        elif cur.modified_at >= mod and not (self.revoked or self.deprecated):
            return "same"                                              # older or equal revision: keep what we have
        else:
            eid = cur.id
            conn.execute(text("""UPDATE novrsoc.cti_entities SET name = :n, code = :c, aliases = :a, description = :ds, attrs = CAST(:at AS jsonb), first_seen = CAST(:fs AS date),
                                        last_seen = CAST(:ls AS date), revoked = :r, deprecated = :dp, modified_at = :m WHERE id = :id"""),
                         {**args, "id": eid})
            outcome = "modified"
        if self.kind == "actor":
            self._queue_alias_conflicts(conn, eid)
        return outcome

    def _queue_alias_conflicts(self, conn: Connection, eid) -> None:
        """Two DIFFERENT actors sharing a name or alias are never merged: the pair is queued for a person to decide."""
        names = {self.name.lower(), *(a.lower() for a in self.aliases if a)}
        for other in conn.execute(text("SELECT id, name, aliases FROM novrsoc.cti_entities WHERE kind = 'actor' AND id <> :i AND NOT revoked"), {"i": eid}).all():
            shared = names & {other.name.lower(), *(a.lower() for a in other.aliases)}
            for alias in shared:
                conn.execute(text("""INSERT INTO novrsoc.cti_alias_review (alias, entity_ids) VALUES (:a, :e)
                                     ON CONFLICT (alias) DO UPDATE SET entity_ids = (SELECT array_agg(DISTINCT x) FROM unnest(novrsoc.cti_alias_review.entity_ids || EXCLUDED.entity_ids) x)
                                     WHERE novrsoc.cti_alias_review.status = 'pending'"""), {"a": alias[:300], "e": [eid, other.id]})


@dataclass
class EdgeRec:
    source_key: str
    ext_id: str
    src_ext: str
    dst_ext: str
    rel: str

    def apply(self, conn: Connection, run_id) -> str:
        ids = {r.ext_id: r.id for r in conn.execute(text("SELECT id, ext_id FROM novrsoc.cti_entities WHERE source_key = :s AND ext_id = ANY(:e)"),
                                                   {"s": self.source_key, "e": [self.src_ext, self.dst_ext]})}
        if self.src_ext not in ids or self.dst_ext not in ids:
            raise Invalid("relationship endpoint is not in the release")
        n = conn.execute(text("""INSERT INTO novrsoc.cti_edges (source_key, ext_id, src, dst, rel) VALUES (:s, :x, :a, :b, :r)
                                 ON CONFLICT (source_key, ext_id) DO NOTHING"""), {"s": self.source_key, "x": self.ext_id, "a": ids[self.src_ext], "b": ids[self.dst_ext], "r": self.rel[:60]}).rowcount
        return "new" if n else "same"


@dataclass
class AttackRelease:
    """One whole ATT&CK domain release applied in ONE transaction, so a reader sees the old release or the new one, never a mixture."""
    source_key: str
    domain: str
    version: str
    entities: list
    edges: list

    def apply(self, conn: Connection, run_id) -> str:
        if conn.execute(text("SELECT 1 FROM novrsoc.cti_attack_releases WHERE domain = :d AND version = :v AND active"), {"d": self.domain, "v": self.version}).first():
            return "same"
        for e in self.entities:
            e.apply(conn, run_id)
        skipped = 0
        for ed in self.edges:
            try:
                ed.apply(conn, run_id)
            except Invalid:
                skipped += 1
        conn.execute(text("UPDATE novrsoc.cti_attack_releases SET active = false WHERE domain = :d AND active"), {"d": self.domain})
        conn.execute(text("""INSERT INTO novrsoc.cti_attack_releases (domain, version, objects, active, activated_at) VALUES (:d, :v, :n, true, now())
                             ON CONFLICT (domain, version) DO UPDATE SET active = true, activated_at = now(), objects = EXCLUDED.objects"""),
                     {"d": self.domain, "v": self.version, "n": len(self.entities)})
        return "new"


@dataclass
class SnapshotRec:
    """A FULL membership list (the Carpathian IP blocklist). Validated before it replaces anything; members no longer listed expire."""
    source_key: str
    category: str
    values: list
    snapshot_at: datetime
    max_shrink: float = 0.5

    def apply(self, conn: Connection, run_id) -> str:
        if not self.values:
            raise Hold("the snapshot is empty; the previous membership is kept")
        prev = conn.execute(text("SELECT count(*) FROM novrsoc.cti_indicator_obs WHERE source_key = :s AND category = :c AND snapshot_member AND active"), {"s": self.source_key, "c": self.category}).scalar_one()
        if prev >= 20 and len(self.values) < prev * (1 - self.max_shrink):
            raise Hold(f"the snapshot shrank from {prev} to {len(self.values)} entries; held for review, the previous membership is kept")
        t0 = _now()
        for v in self.values:
            _, val = normalize("ip", v)
            ind = conn.execute(text("INSERT INTO novrsoc.cti_indicators (itype, value) VALUES ('ip', :v) ON CONFLICT (itype, value) DO UPDATE SET value = EXCLUDED.value RETURNING id"), {"v": val}).scalar_one()
            conn.execute(text("""INSERT INTO novrsoc.cti_indicator_obs (indicator_id, source_key, category, observed_at, snapshot_member, last_seen_at)
                                 VALUES (:i, :s, :c, :o, true, :t) ON CONFLICT (indicator_id, source_key, category)
                                 DO UPDATE SET snapshot_member = true, active = true, observed_at = :o, last_seen_at = :t"""),
                         {"i": ind, "s": self.source_key, "c": self.category, "o": self.snapshot_at, "t": t0})
        conn.execute(text("UPDATE novrsoc.cti_indicator_obs SET active = false WHERE source_key = :s AND category = :c AND snapshot_member AND last_seen_at < :t"),
                     {"s": self.source_key, "c": self.category, "t": t0})
        return "new"


# ---------------------------------------------------------------- freshness
# SQL fragment: the observation is current (usable for matching) when it is an active snapshot member, or dated within the last 30 days.
CURRENT_SQL = "(o.active AND (o.snapshot_member OR (o.observed_at IS NOT NULL AND o.observed_at >= now() - interval '30 days')))"
