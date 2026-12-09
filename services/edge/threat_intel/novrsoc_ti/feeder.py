"""Organization-scoped TAXII feeder (Server 1). Disabled until a source is configured and enabled.

For each enabled source: page through the collection from its cursor (added_after), normalize the objects with the
shared STIX 2.1 validator (novrsoc_contracts.stix21), deliver them to the NovrSOC API with the organization-bound
`ti_feeder` identity of that source, and move the cursor (X-TAXII-Date-Added-Last) only after the API acknowledged.
The organization is never in the request: it is the identity's organization. Invalid objects are counted, not sent.

config.json:
  {"api_url": "https://<api>", "api_ca": "<pem path or null>", "state_file": "/var/lib/novrsoc-ti/state.json",
   "sources": [{"name": "isac-feed", "api_root": "https://taxii.example/api1/", "collection_id": "<id>",
                "user": "...", "password_file": "...", "ca_file": null, "token_file": "/etc/novrsoc-ti/<org>.token",
                "enabled": false, "page_size": 100, "max_pages": 20}]}
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import ssl
import urllib.error
import urllib.request
import urllib.parse
import uuid
from typing import Callable, Optional

from novrsoc_contracts import stix21

from .taxii import TaxiiClient, TaxiiError


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


class ApiSink:
    def __init__(self, api_url: str, ca: Optional[str] = None, opener=None):
        if not (api_url.startswith("https://") or api_url.startswith("http://127.0.0.1")):
            raise SystemExit("api_url must use https (plain http only for a loopback API)")
        self.url = api_url.rstrip("/")
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        self.opener = opener or urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    def deliver(self, token: str, source: str, collection: str, objects: list) -> dict:
        body = json.dumps({"source": source, "collection": collection,
                           "bundle": {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}}).encode()
        req = urllib.request.Request(f"{self.url}/api/v1/insights/ingest/stix", data=body, method="POST",
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=60) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise TaxiiError(f"NovrSOC API refused the bundle ({e.code})", e.code) from None

    def _call(self, token: str, path: str, body: Optional[dict] = None) -> dict:
        req = urllib.request.Request(f"{self.url}{path}", data=json.dumps(body).encode() if body is not None else None,
                                     method="POST" if body is not None else "GET",
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with self.opener.open(req, timeout=30) as r:
            return json.loads(r.read())

    def catalogue(self, token: str) -> Optional[dict]:
        """The organization's catalogue state of edge-feeder sources ({name: {...}}), or None when the API cannot say
        (an older API without the catalogue, or an error): the local configuration then decides alone."""
        try:
            return {x["name"]: x for x in self._call(token, "/api/v1/insights/ingest/sources").get("items", [])}
        except Exception:
            return None

    def report(self, token: str, source: str, collection: str, error_code: str, error: str) -> None:
        """Best effort: a failed attempt becomes history and health in the catalogue. Never raises."""
        try:
            self._call(token, "/api/v1/insights/ingest/run-report",
                       {"source": source, "collection": collection[:200], "error_code": error_code, "error": error[:500]})
        except Exception as e:  # the next cycle reports again; the type only, never the message
            logging.getLogger(__name__).warning("run report for %s not delivered (%s)", source, type(e).__name__)


def error_code(e: Exception) -> str:
    status = getattr(e, "status", 0) or 0
    return f"http_{status}" if 100 <= int(status) <= 599 else "provider_error"


class State:
    def __init__(self, path: str):
        self.path = path
        try:
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)
        except FileNotFoundError:
            self.data = {}

    def cursor(self, source: str) -> Optional[str]:
        return self.data.get(source, {}).get("added_after")

    def advance(self, source: str, added_after: str) -> None:
        self.data.setdefault(source, {})["added_after"] = added_after
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


_NAME = re.compile(r"^[a-z0-9_.-]{2,60}$")           # the API's provenance source pattern: anything else is refused there
_COLLECTION = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_KINDS = ("taxii", "threatfox", "urlhaus", "feodo")
_KEYLESS = ("feodo",)          # fixed provider address, no Auth-Key


def _int_in(src: dict, key: str, default: int, lo: int, hi: int, problems: list) -> None:
    v = src.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        problems.append(f"{key} must be a whole number from {lo} to {hi}")


def validate_source(src: dict, config: dict) -> list[str]:
    """The configuration boundary. Returns the problems with one source (empty = acceptable); never raises and never
    contains a secret or a file's contents. A source with problems is skipped and reported, never polled.

    No arbitrary URL is fetched: abuse.ch sources use fixed provider URLs and take no URL from configuration. A TAXII
    source must use https, carry no credentials, query or fragment in its URL, must not point at a loopback, private or
    link-local address, and, when the top-level "allowed_hosts" list is present, must be on it. Credentials are file
    paths (absolute), never inline values. The organization is the identity inside token_file, never a request field."""
    problems: list[str] = []
    name = src.get("name")
    if not isinstance(name, str) or not _NAME.match(name):
        problems.append("name must be 2-60 characters of a-z, 0-9, '.', '_' or '-'")
    kind = src.get("kind", "taxii")
    if kind not in _KINDS:
        problems.append(f"kind must be one of {', '.join(_KINDS)}")
        return problems
    for key in ("token_file", "password_file", "auth_key_file", "ca_file"):
        v = src.get(key)
        if v is not None and (not isinstance(v, str) or not os.path.isabs(v)):
            problems.append(f"{key} must be an absolute file path")
    if not isinstance(src.get("token_file"), str):
        problems.append("token_file is required (the organization's feeder identity)")
    if kind == "taxii":
        for key in ("auth_key_file",):
            if src.get(key):
                problems.append(f"{key} is for abuse.ch sources only")
        root = src.get("api_root")
        parts = urllib.parse.urlsplit(root) if isinstance(root, str) else None
        loopback_ok = bool(config.get("allow_loopback_http"))
        if parts is None or not parts.hostname:
            problems.append("api_root must be an https URL")
        else:
            if parts.scheme != "https" and not (loopback_ok and parts.scheme == "http"):
                problems.append("api_root must use https")
            if parts.username or parts.password or parts.query or parts.fragment:
                problems.append("api_root must not contain credentials, a query or a fragment")
            host = parts.hostname.lower()
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                ip = None
            if (ip is not None and (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved)) or host == "localhost":
                if not loopback_ok:
                    problems.append("api_root must not point at a loopback, private or link-local address")
            allowed = config.get("allowed_hosts")
            if allowed is not None and (not isinstance(allowed, list) or host not in [str(h).lower() for h in allowed]):
                problems.append("api_root host is not in allowed_hosts")
        if not isinstance(src.get("collection_id"), str) or not _COLLECTION.match(src["collection_id"]):
            problems.append("collection_id must be 8-64 characters of letters, digits or '-'")
        _int_in(src, "page_size", 100, 1, 1000, problems)
        _int_in(src, "max_pages", 20, 1, 100, problems)
    else:
        if kind in _KEYLESS:
            if src.get("auth_key_file"):
                problems.append(f"{kind} is keyless: remove auth_key_file")
        elif not isinstance(src.get("auth_key_file"), str):
            problems.append("auth_key_file is required (the provider key, a file readable only by the feeder)")
        if src.get("api_root") or src.get("collection_id"):
            problems.append("abuse.ch sources use the provider's fixed address: remove api_root and collection_id")
        _int_in(src, "ttl_days", 30 if kind == "threatfox" else 14, 1, 90, problems)
        if kind == "threatfox":
            _int_in(src, "days", 1, 1, 7, problems)
        elif kind == "urlhaus":
            _int_in(src, "limit", 1000, 1, 1000, problems)
    return problems



def poll_source(src: dict, client: TaxiiClient, sink: ApiSink, state: State, log: Callable[[str, dict], None]) -> dict:
    token = _read(src["token_file"])
    totals = {"pages": 0, "received": 0, "sent": 0, "invalid": 0, "indicators": 0}
    client.api_root(src["api_root"])
    after, nxt = state.cursor(src["name"]), None
    for _ in range(int(src.get("max_pages", 20))):
        objects, more, nxt, last = client.get_objects(src["api_root"], src["collection_id"], added_after=after,
                                                       limit=int(src.get("page_size", 100)), next_token=nxt)
        totals["pages"] += 1
        totals["received"] += len(objects)
        valid, rejected = stix21.normalize_bundle({"type": "bundle", "objects": objects})
        totals["invalid"] += len(rejected)
        if valid:
            ack = sink.deliver(token, src["name"], src["collection_id"], valid)
            totals["sent"] += len(valid)
            totals["indicators"] += int(ack.get("indicators_imported", 0))
        if last:
            state.advance(src["name"], last)        # only after the API acknowledged this page
        if not more:
            break
    log("source_polled", {"source": src["name"], **totals})
    return totals


def poll_abusech(src: dict, sink: ApiSink, log: Callable[[str, dict], None], opener=None) -> dict:
    """ThreatFox / URLhaus / Feodo Tracker: the provider's recent list, as validated STIX indicators, delivered in pages of 500."""
    from . import abusech
    if src["kind"] == "feodo":
        objs = abusech.feodo(src.get("ca_file"), opener, int(src.get("ttl_days", 14)))
    else:
        key = _read(src["auth_key_file"])
        objs = (abusech.threatfox(key, int(src.get("days", 1)), src.get("ca_file"), opener, int(src.get("ttl_days", 30)))
                if src["kind"] == "threatfox"
                else abusech.urlhaus(key, int(src.get("limit", 1000)), src.get("ca_file"), opener, int(src.get("ttl_days", 14))))
    token = _read(src["token_file"])
    totals = {"received": len(objs), "sent": 0, "invalid": 0, "indicators": 0}
    for i in range(0, len(objs), 500):
        valid, rejected = stix21.normalize_bundle({"type": "bundle", "objects": objs[i:i + 500]})
        totals["invalid"] += len(rejected)
        if valid:
            ack = sink.deliver(token, src["name"], src["kind"], valid)
            totals["sent"] += len(valid)
            totals["indicators"] += int(ack.get("indicators_imported", 0))
    log("source_polled", {"source": src["name"], "kind": src["kind"], **totals})
    return totals


def run_once(config: dict, log: Callable[[str, dict], None], client_factory=None, sink: Optional[ApiSink] = None,
             abusech_opener=None) -> dict:
    """Sources: TAXII 2.1 collections (default kind) and the abuse.ch community feeds (kind threatfox / urlhaus)."""
    enabled = [s for s in config.get("sources", []) if s.get("enabled")]
    if not enabled:
        log("idle", {"reason": "no source is configured and enabled"})
        return {}
    results: dict = {}
    seen: set = set()
    valid_sources = []
    for src in enabled:
        problems = validate_source(src, config)
        if src.get("name") in seen:
            problems.append("name is used by more than one source")
        seen.add(src.get("name"))
        if problems:
            # Logged without values: only the source name and what is wrong with the configuration.
            log("source_invalid", {"source": str(src.get("name"))[:60], "problems": problems})
            results[str(src.get("name"))[:60]] = {"error": "invalid_configuration", "problems": problems}
        else:
            valid_sources.append(src)
    enabled = valid_sources
    if not enabled:
        return results
    sink = sink or ApiSink(config["api_url"], config.get("api_ca"))
    state = State(config["state_file"])
    for src in enabled:
        # The NovrSOC source catalogue can disable a source centrally; the local `enabled` flag alone never re-enables it.
        catalogue = getattr(sink, "catalogue", None)
        listed = catalogue(_read(src["token_file"])) if catalogue else None
        if listed is not None and src["name"] in listed and not listed[src["name"]].get("enabled", True):
            log("source_disabled_in_catalogue", {"source": src["name"]})
            results[src["name"]] = {"skipped": "disabled_in_catalogue"}
            continue
        try:
            if src.get("kind") in ("threatfox", "urlhaus", "feodo"):
                results[src["name"]] = poll_abusech(src, sink, log, abusech_opener)
            else:
                client = (client_factory or (lambda s: TaxiiClient(s.get("user", ""), _read(s["password_file"]) if s.get("password_file")
                                                                   else "", s.get("ca_file"))))(src)
                results[src["name"]] = poll_source(src, client, sink, state, log)
        except TaxiiError as e:
            log("source_failed", {"source": src["name"], "reason": str(e)})
            results[src["name"]] = {"error": str(e)}
            if getattr(e, "status", 0) == 409:          # the API refused: disabled in the catalogue, nothing to report
                continue
            report = getattr(sink, "report", None)
            if report:
                report(_read(src["token_file"]), src["name"], src.get("collection_id") or src.get("kind", ""), error_code(e), str(e))
    return results
