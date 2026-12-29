"""Private network discovery: user-started runs performed by a customer's own connector inside an approved range.

Why the connector and not the scanner: only a machine on the LAN can see MAC addresses and local names, and it needs no scanner egress
change. What it may do is fixed and bounded: probe addresses inside ranges NovrSOC approved (checked here when the run is created, when the
task is handed out and again for every address in every report), test a fixed list of TCP ports with a plain connection and a short banner
read, and report. It runs nothing it is sent. Discovery authorizes no vulnerability scan; scans stay a separate, explicit VLM decision.
What was not observed is never invented: a host that a completed run no longer sees becomes `not_seen`, and an OS is only ever a labelled guess.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Mapping

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.assets import reconcile
from app.core.errors import ApiError

MAX_ADDRESSES = 1024                    # one run covers at most a /22
STALE_RUN_SECONDS = 600
QUEUE_SECONDS = 900
BATCH_HOSTS = 256

_COMMON = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8000, 8080, 8443, 9200, 27017]
_WEB = [80, 81, 443, 591, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090]
PROFILES: dict[str, list[int]] = {
    "hosts": [],
    "common": _COMMON,
    "web": _WEB,
    "extended": sorted(set(_COMMON) | {88, 179, 515, 631, 873, 902, 1723, 2375, 3000, 5000, 5601, 5672, 6000, 7001, 8009, 9100, 10000, 11211}),
}

_BY_PORT = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
            139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 515: "printer", 587: "submission",
            631: "ipp", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker", 3000: "http",
            3306: "mysql", 3389: "rdp", 5000: "http", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "winrm", 6379: "redis",
            8000: "http", 8008: "http", 8080: "http", 8081: "http", 8443: "https", 8888: "http", 9000: "http", 9090: "http", 9100: "jetdirect",
            9200: "elasticsearch", 10000: "http", 11211: "memcached", 27017: "mongodb"}
_SSH = re.compile(r"^SSH-\d\.\d+-([A-Za-z0-9_.-]+?)[_-]?(\d[\w.]*)?(?:\s|$)")
_SERVER = re.compile(r"(?im)\bserver:\s*([A-Za-z0-9_.\-]+)(?:/([\w.\-]+))?")
_HTTP = re.compile(r"^HTTP/\d\.\d\s+\d{3}")
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def classify(port: int, banner: str) -> dict:
    """Service identification with its evidence: a banner that matches a known protocol beats the port number, which is only a hint."""
    b = (banner or "").strip()
    hint = _BY_PORT.get(port, "")
    m = _SSH.match(b)
    if m:
        return {"service": "ssh", "product": m.group(1), "version": m.group(2) or "", "confidence": "high", "evidence": "SSH identification string"}
    if _HTTP.match(b) or b.upper().startswith("HTTP/"):
        s = _SERVER.search(b)
        return {"service": "https" if hint == "https" else "http", "product": s.group(1) if s else "", "version": (s.group(2) or "") if s else "",
                "confidence": "high" if s else "medium", "evidence": "HTTP response" + (" with a Server header" if s else "")}
    if b.startswith("220") and re.search(r"(?i)smtp", b):
        return {"service": "smtp", "product": "", "version": "", "confidence": "medium", "evidence": "SMTP greeting"}
    if b.startswith("220") and re.search(r"(?i)ftp", b):
        return {"service": "ftp", "product": "", "version": "", "confidence": "medium", "evidence": "FTP greeting"}
    if b.startswith("RFB "):
        return {"service": "vnc", "product": "", "version": b[4:11].strip(), "confidence": "high", "evidence": "RFB protocol banner"}
    if b.startswith("TLS "):
        return {"service": hint or "tls", "product": "", "version": "", "confidence": "medium", "evidence": "TLS handshake completed (" + b[4:80] + ")"}
    return {"service": hint, "product": "", "version": "", "confidence": "low", "evidence": "port number only" if hint else "port open; service not identified"}


def guess_os(ttl: int | None, ports: set[int], banners: str) -> tuple[str, str]:
    """(label, confidence). Always a guess: banners are the strongest evidence, then the port mix, then the TTL."""
    b = banners.lower()
    for key, label in (("ubuntu", "Linux (Ubuntu)"), ("debian", "Linux (Debian)"), ("centos", "Linux (CentOS)"), ("red hat", "Linux (Red Hat)"),
                       ("raspbian", "Linux (Raspberry Pi OS)"), ("microsoft-iis", "Windows (Microsoft IIS)"), ("windows", "Windows"), ("freebsd", "FreeBSD")):
        if key in b:
            return label, "medium"
    if {445, 3389, 5985} & ports and (135 in ports or 3389 in ports or 5985 in ports):
        return "Windows (likely)", "medium" if 3389 in ports or 5985 in ports else "low"
    if 22 in ports and not ({135, 139, 445, 3389} & ports):
        return "Linux/Unix-like (likely)", "low"
    if ttl:
        if ttl <= 64:
            return "Linux/Unix-like (TTL)", "low"
        if ttl <= 128:
            return "Windows (TTL)", "low"
        return "Network device (TTL)", "low"
    return "", "none"


def _mac(v: str) -> str | None:
    s = (v or "").strip().lower().replace("-", ":")
    return s if _MAC.match(s) and s not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") else None


def _hosts_in(net: ipaddress.IPv4Network) -> int:
    return net.num_addresses - 2 if net.prefixlen <= 30 else net.num_addresses


# ---------------------------------------------------------------- runs
def view(r: Mapping) -> dict:
    return {k: r[k] for k in ("id", "network_id", "status", "profile", "cidrs", "requested_label", "created_at", "started_at", "finished_at",
                              "last_progress_at", "addresses_total", "addresses_probed", "hosts_up", "services_open", "detail")}


def start_run(conn: Connection, network_id: uuid.UUID, requested: list[str], profile: str, actor_id, actor_label: str, stale: int) -> Mapping:
    n = conn.execute(text("SELECT id, status, name FROM novrsoc.private_networks WHERE id = :i"), {"i": network_id}).mappings().one()
    if n["status"] != "active":
        raise ApiError(409, "network_disabled", "Enable the network before running discovery.")
    approved = [ipaddress.ip_network(r[0]) for r in conn.execute(text("SELECT cidr::text FROM novrsoc.network_cidrs WHERE network_id = :i AND status = 'approved'"), {"i": network_id})]
    if not approved:
        raise ApiError(409, "no_approved_range", "Discovery needs at least one approved range.")
    chosen = approved
    if requested:
        chosen = []
        for raw in requested:
            try:
                net = ipaddress.ip_network(raw.strip(), strict=False)
            except ValueError:
                raise ApiError(422, "invalid_range", f"{raw} is not a valid range.") from None
            if not any(net.version == a.version and net.subnet_of(a) for a in approved):
                raise ApiError(422, "range_not_approved", f"{net} is not inside an approved range of this network.")
            chosen.append(net)
    total = sum(_hosts_in(c) for c in chosen)
    if total > MAX_ADDRESSES:
        raise ApiError(422, "range_too_large_for_discovery", f"One discovery run covers at most {MAX_ADDRESSES} addresses (a /22). Choose a smaller range.")
    online = conn.execute(text("""SELECT 1 FROM novrsoc.network_connectors WHERE network_id = :i AND status = 'enrolled'
                                   AND last_seen_at > now() - make_interval(secs => :s) LIMIT 1"""), {"i": network_id, "s": stale}).first()
    if online is None:
        raise ApiError(409, "network_connector_offline", "No connector of this network is online, so discovery cannot run now.")
    try:
        with conn.begin_nested():
            return conn.execute(text("""INSERT INTO novrsoc.network_discovery_runs (org_id, network_id, profile, cidrs, requested_by, requested_label, addresses_total)
                                        VALUES (novrsoc.app_org(), :n, :p, :c, :u, :l, :t) RETURNING *"""),
                                {"n": network_id, "p": profile, "c": [str(c) for c in chosen], "u": actor_id, "l": actor_label[:200], "t": total}).mappings().one()
    except Exception as e:  # noqa: BLE001 - only the unique index (one active run) is expected here
        if getattr(getattr(e, "orig", None), "sqlstate", "") == "23505":
            raise ApiError(409, "discovery_running", "A discovery run is already queued or running for this network.") from None
        raise


def claim_task(conn: Connection, k: Mapping, approved: list[str]) -> dict | None:
    """The queued run of this connector's network, handed out once. Re-validated against the ranges approved right now."""
    r = conn.execute(text("""SELECT * FROM novrsoc.network_discovery_runs WHERE network_id = :n AND status = 'queued'
                              ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED"""), {"n": k["network_id"]}).mappings().first()
    if r is None:
        return None
    nets = [ipaddress.ip_network(a) for a in approved]
    if not all(any(ipaddress.ip_network(c).subnet_of(a) for a in nets) for c in r["cidrs"]):
        conn.execute(text("UPDATE novrsoc.network_discovery_runs SET status = 'failed', finished_at = now(), detail = :d WHERE id = :i"),
                     {"d": "A range of this run is no longer approved.", "i": r["id"]})
        event(conn, r["network_id"], None, r["id"], "discovery_failed", "a range of the run is no longer approved")
        return None
    conn.execute(text("""UPDATE novrsoc.network_discovery_runs SET status = 'running', connector_id = :c, started_at = now(), last_progress_at = now() WHERE id = :i"""),
                 {"c": k["id"], "i": r["id"]})
    event(conn, r["network_id"], None, r["id"], "discovery_started", f"{r['profile']} on {', '.join(r['cidrs'])[:200]}")
    return {"run_id": r["id"], "cidrs": list(r["cidrs"]), "ports": PROFILES[r["profile"]], "max_addresses": MAX_ADDRESSES}


def cancelled_for(conn: Connection, k: Mapping) -> list[uuid.UUID]:
    return [r[0] for r in conn.execute(text("""SELECT id FROM novrsoc.network_discovery_runs WHERE connector_id = :c AND status = 'cancelled'
                                                AND finished_at > now() - interval '5 minutes'"""), {"c": k["id"]})]


def cancel_run(conn: Connection, run_id: uuid.UUID, network_id: uuid.UUID, actor: str) -> Mapping:
    r = conn.execute(text("SELECT * FROM novrsoc.network_discovery_runs WHERE id = :i AND network_id = :n FOR UPDATE"), {"i": run_id, "n": network_id}).mappings().first()
    if r is None:
        raise ApiError(404, "not_found", "Discovery run not found")
    if r["status"] in ("queued", "running"):
        conn.execute(text("UPDATE novrsoc.network_discovery_runs SET status = 'cancelled', finished_at = now(), detail = :d WHERE id = :i"), {"d": f"Cancelled by {actor}"[:300], "i": run_id})
        event(conn, network_id, None, run_id, "discovery_cancelled", actor)
        r = conn.execute(text("SELECT * FROM novrsoc.network_discovery_runs WHERE id = :i"), {"i": run_id}).mappings().one()
    return r


def sweep_runs(conn: Connection) -> int:
    """Runs whose connector went silent, or that no connector picked up, end as failed: nothing is left 'running' forever."""
    rows = conn.execute(text("""UPDATE novrsoc.network_discovery_runs SET status = 'failed', finished_at = now(),
                                  detail = CASE WHEN status = 'running' THEN 'The connector stopped reporting before the run finished.'
                                                ELSE 'No connector picked this run up.' END
                                WHERE (status = 'running' AND last_progress_at < now() - make_interval(secs => :r))
                                   OR (status = 'queued' AND created_at < now() - make_interval(secs => :q))
                                RETURNING id, network_id, status"""), {"r": STALE_RUN_SECONDS, "q": QUEUE_SECONDS}).all()
    for x in rows:
        event(conn, x.network_id, None, x.id, "discovery_failed", "the connector did not complete the run")
    return len(rows)


def event(conn: Connection, network_id, host_id, run_id, kind: str, detail: str = "") -> None:
    conn.execute(text("""INSERT INTO novrsoc.network_host_events (org_id, network_id, host_id, run_id, kind, detail)
                         VALUES (novrsoc.app_org(), :n, :h, :r, :k, :d)"""), {"n": network_id, "h": host_id, "r": run_id, "k": kind, "d": detail[:300]})


# ---------------------------------------------------------------- ingestion (from the connector)
def ingest(conn: Connection, k: Mapping, run_id: uuid.UUID, report) -> dict:
    """Store one batch. Returns {accepted, cancelled}. Every address must be inside the run's ranges AND a range that is still approved."""
    r = conn.execute(text("SELECT * FROM novrsoc.network_discovery_runs WHERE id = :i AND connector_id = :c FOR UPDATE"), {"i": run_id, "c": k["id"]}).mappings().first()
    if r is None:
        raise ApiError(404, "not_found", "Discovery run not found")
    if r["status"] == "cancelled":
        return {"accepted": 0, "cancelled": True}
    if r["status"] != "running":
        raise ApiError(409, "run_closed", "This discovery run is already finished.")
    if report.batch <= r["last_batch"]:
        return {"accepted": 0, "cancelled": False}                                 # a replayed batch changes nothing
    run_nets = [ipaddress.ip_network(c) for c in r["cidrs"]]
    approved = [ipaddress.ip_network(x[0]) for x in conn.execute(text("SELECT cidr::text FROM novrsoc.network_cidrs WHERE network_id = :n AND status = 'approved'"), {"n": r["network_id"]})]
    ports = set(PROFILES[r["profile"]])
    accepted = refused = 0
    for h in report.hosts:
        try:
            addr = ipaddress.ip_address(h.address)
        except ValueError:
            refused += 1
            continue
        if addr.version != 4 or not any(addr in n for n in run_nets) or not any(addr in a for a in approved):
            refused += 1
            continue
        _store_host(conn, r, str(addr), h, ports)
        accepted += 1
    if refused:
        event(conn, r["network_id"], None, run_id, "discovery_report_refused", f"{refused} reported address(es) outside the approved ranges were ignored")
    probed = max(r["addresses_probed"], min(report.addresses_probed, r["addresses_total"]))
    counts = conn.execute(text("""SELECT count(*) FILTER (WHERE h.status = 'up') AS up,
                                         (SELECT count(*) FROM novrsoc.network_services s JOIN novrsoc.network_hosts hh ON hh.id = s.host_id
                                           WHERE hh.last_run_id = :i AND s.state = 'open') AS svc
                                    FROM novrsoc.network_hosts h WHERE h.last_run_id = :i"""), {"i": run_id}).one()
    status, detail, finished = "running", r["detail"], False
    if report.final:
        finished = True
        if report.error:
            status, detail = ("partial" if counts.up else "failed"), "The connector stopped early: " + report.error[:200]
        elif probed < r["addresses_total"]:
            status, detail = "partial", f"Only {probed} of {r['addresses_total']} addresses were probed."
        else:
            status, detail = "completed", ""
        if status == "completed":
            _mark_not_seen(conn, r)
    conn.execute(text("""UPDATE novrsoc.network_discovery_runs SET last_batch = :b, addresses_probed = :p, hosts_up = :u, services_open = :s,
                           last_progress_at = now(), status = :st, detail = :d, finished_at = CASE WHEN :f THEN now() ELSE finished_at END WHERE id = :i"""),
                 {"b": report.batch, "p": probed, "u": counts.up, "s": counts.svc, "st": status, "d": detail, "f": finished, "i": run_id})
    if finished:
        event(conn, r["network_id"], None, run_id, "discovery_" + ("completed" if status == "completed" else status), f"{counts.up} host(s) up, {counts.svc} open service(s)")
    return {"accepted": accepted, "cancelled": False}


def _store_host(conn: Connection, run: Mapping, address: str, h, run_ports: set[int]) -> None:
    network_id, run_id = run["network_id"], run["id"]
    mac, name = _mac(h.mac), (h.hostname or "").strip().lower().rstrip(".")[:253]
    old = conn.execute(text("SELECT * FROM novrsoc.network_hosts WHERE network_id = :n AND address = CAST(:a AS inet) FOR UPDATE"), {"n": network_id, "a": address}).mappings().first()
    if old is None:
        host_id = conn.execute(text("""INSERT INTO novrsoc.network_hosts (org_id, network_id, address, hostname, mac_address, ttl, rtt_ms, last_run_id)
                                       VALUES (novrsoc.app_org(), :n, CAST(:a AS inet), :h, CAST(:m AS macaddr), :t, :r, :run) RETURNING id"""),
                               {"n": network_id, "a": address, "h": name, "m": mac, "t": h.ttl, "r": h.rtt_ms, "run": run_id}).scalar_one()
        event(conn, network_id, host_id, run_id, "host_appeared", address)
    else:
        host_id = old["id"]
        if old["status"] == "not_seen":
            event(conn, network_id, host_id, run_id, "host_returned", address)
        if mac and old["mac_address"] and str(old["mac_address"]) != mac:
            event(conn, network_id, host_id, run_id, "mac_changed", f"{old['mac_address']} to {mac}")
        if name and old["hostname"] and old["hostname"] != name:
            event(conn, network_id, host_id, run_id, "hostname_changed", f"{old['hostname']} to {name}")
        conn.execute(text("""UPDATE novrsoc.network_hosts SET status = 'up', last_seen_at = now(), last_run_id = :run, ttl = coalesce(:t, ttl), rtt_ms = coalesce(:r, rtt_ms),
                               hostname = CASE WHEN :h <> '' THEN :h ELSE hostname END, mac_address = coalesce(CAST(:m AS macaddr), mac_address) WHERE id = :i"""),
                     {"run": run_id, "t": h.ttl, "r": h.rtt_ms, "h": name, "m": mac, "i": host_id})
    seen: set[int] = set()
    banners = []
    for s in h.services:
        if s.port in seen or s.port not in run_ports:
            continue                                                             # only ports this run was asked to test
        seen.add(s.port)
        c = classify(s.port, s.banner)
        banner = re.sub(r"[^\x20-\x7e]", " ", s.banner or "")[:240]
        banners.append(banner)
        prior = conn.execute(text("SELECT id, state FROM novrsoc.network_services WHERE host_id = :h AND port = :p AND protocol = 'tcp' FOR UPDATE"), {"h": host_id, "p": s.port}).first()
        if prior is None:
            conn.execute(text("""INSERT INTO novrsoc.network_services (org_id, host_id, port, protocol, state, service, product, version, banner, confidence, evidence)
                                 VALUES (novrsoc.app_org(), :h, :p, 'tcp', 'open', :s, :pr, :v, :b, :c, :e)"""),
                         {"h": host_id, "p": s.port, "s": c["service"], "pr": c["product"][:120], "v": c["version"][:60], "b": banner, "c": c["confidence"], "e": c["evidence"]})
            event(conn, network_id, host_id, run_id, "service_opened", f"{s.port}/tcp {c['service']}".strip())
        else:
            if prior.state == "closed":
                event(conn, network_id, host_id, run_id, "service_opened", f"{s.port}/tcp {c['service']} (open again)".strip())
            conn.execute(text("""UPDATE novrsoc.network_services SET state = 'open', last_seen_at = now(), service = :s, product = :pr, version = :v, banner = :b,
                                   confidence = :c, evidence = :e WHERE id = :i"""),
                         {"s": c["service"], "pr": c["product"][:120], "v": c["version"][:60], "b": banner, "c": c["confidence"], "e": c["evidence"], "i": prior.id})
    if run_ports:                                                                # tested and not open now: closed (never deleted)
        for p in conn.execute(text("SELECT id, port FROM novrsoc.network_services WHERE host_id = :h AND state = 'open' AND port = ANY(:ports)"), {"h": host_id, "ports": sorted(run_ports)}).all():
            if p.port not in seen:
                conn.execute(text("UPDATE novrsoc.network_services SET state = 'closed' WHERE id = :i"), {"i": p.id})
                event(conn, network_id, host_id, run_id, "service_closed", f"{p.port}/tcp")
    open_ports = {r[0] for r in conn.execute(text("SELECT port FROM novrsoc.network_services WHERE host_id = :h AND state = 'open'"), {"h": host_id})}
    label, conf = guess_os(h.ttl, open_ports, " ".join(banners))
    if label:
        conn.execute(text("UPDATE novrsoc.network_hosts SET os_guess = :l, os_confidence = :c WHERE id = :i"), {"l": label, "c": conf, "i": host_id})


def _mark_not_seen(conn: Connection, run: Mapping) -> None:
    for row in conn.execute(text("""SELECT id, address::text AS address FROM novrsoc.network_hosts WHERE network_id = :n AND status = 'up' AND last_run_id IS DISTINCT FROM :r"""),
                            {"n": run["network_id"], "r": run["id"]}).all():
        addr = ipaddress.ip_address(row.address.split("/")[0])
        if any(addr in ipaddress.ip_network(c) for c in run["cidrs"]):
            conn.execute(text("UPDATE novrsoc.network_hosts SET status = 'not_seen' WHERE id = :i"), {"i": row.id})
            event(conn, run["network_id"], row.id, run["id"], "host_not_seen", "not seen in a completed run")


# ---------------------------------------------------------------- inventory
def adopt(conn: Connection, network_id: uuid.UUID, host_ids: list[uuid.UUID], actor: str) -> dict:
    """Add discovered hosts to the organization's asset inventory through the one reconciliation path: an address, MAC or name that
    already belongs to an asset updates THAT asset, so repeating this (or discovering again) never creates a duplicate."""
    created = linked = 0
    out: dict[str, uuid.UUID] = {}
    for h in conn.execute(text("""SELECT id, host(address) AS ip, hostname, mac_address::text AS mac, os_guess, os_confidence, asset_id
                                    FROM novrsoc.network_hosts WHERE network_id = :n AND id = ANY(:ids) ORDER BY address"""), {"n": network_id, "ids": host_ids}).mappings().all():
        services = [{"port": s.port, "protocol": s.protocol, "name": s.service, "product": s.product, "version": s.version}
                    for s in conn.execute(text("SELECT port, protocol, service, product, version FROM novrsoc.network_services WHERE host_id = :h AND state = 'open'"), {"h": h["id"]})]
        ids = [("ip", h["ip"])] + ([("mac", h["mac"])] if h["mac"] else []) + ([("hostname", h["hostname"])] if h["hostname"] else [])
        attrs = {"primary_ip": h["ip"], "mac_address": h["mac"], "hostname": h["hostname"] or None, "exposure": "internal"}
        if h["os_guess"] and h["os_confidence"] in ("medium", "high"):
            attrs["os_name"] = h["os_guess"]
        outcome = reconcile.upsert(conn, reconcile.Observation(source="network_discovery", kind="host", display_name=h["hostname"] or h["ip"],
                                                               identifiers=ids, attributes=attrs, services=services), actor=actor)
        conn.execute(text("UPDATE novrsoc.network_hosts SET asset_id = :a WHERE id = :i"), {"a": outcome.asset_id, "i": h["id"]})
        out[str(h["id"])] = outcome.asset_id
        if outcome.created:
            created += 1
        else:
            linked += 1
    return {"created": created, "linked": linked, "assets": out}


# ---------------------------------------------------------------- automatic cycle
REDISCOVER_HOURS = 24          # a registered, reachable network is rediscovered about daily
RETRY_AFTER_FAILURE_HOURS = 1


def auto_cycle(conn: Connection, stale: int) -> dict:
    """Run for one organization (RLS context set): once the organization has accepted the scanning agreement, discover each registered network
    that has a connector online and no run in the last REDISCOVER_HOURS, and add every discovered host to the asset inventory (through the one
    reconciliation path, so a repeat never duplicates). Asset enrollment and the scans that follow are the existing policy loop
    (app.vms.policy.queue_enrollment_scans): this function never creates a scan itself."""
    from app.vms import policy as vpolicy
    out = {"started": 0, "adopted": 0}
    if not vpolicy.agreement_ok(conn):
        return out
    nets = conn.execute(text("""
        SELECT n.id FROM novrsoc.private_networks n
         WHERE n.status = 'active'
           AND EXISTS (SELECT 1 FROM novrsoc.network_cidrs c WHERE c.network_id = n.id AND c.status = 'approved')
           AND EXISTS (SELECT 1 FROM novrsoc.network_connectors k WHERE k.network_id = n.id AND k.status = 'enrolled'
                       AND k.last_seen_at > now() - make_interval(secs => :s))
           AND NOT EXISTS (SELECT 1 FROM novrsoc.network_discovery_runs r WHERE r.network_id = n.id
                           AND (r.status IN ('queued', 'running')
                                OR (r.status IN ('completed', 'partial') AND r.created_at > now() - make_interval(hours => :h))
                                OR (r.status = 'failed' AND r.created_at > now() - make_interval(hours => :f))))"""),
        {"s": stale, "h": REDISCOVER_HOURS, "f": RETRY_AFTER_FAILURE_HOURS}).all()
    for n in nets:
        try:
            with conn.begin_nested():
                start_run(conn, n.id, [], "common", None, "automatic discovery", stale)
            out["started"] += 1
        except ApiError:
            continue
    # Every up host of a finished run that is not yet an asset becomes one (hosts already linked are refreshed by the same path).
    by_net: dict = {}
    for r in conn.execute(text("""SELECT h.id, h.network_id FROM novrsoc.network_hosts h
                                   WHERE h.status = 'up' AND (h.asset_id IS NULL OR h.last_seen_at > now() - interval '30 minutes')""")):
        by_net.setdefault(r.network_id, []).append(r.id)
    for network_id, ids in by_net.items():
        res = adopt(conn, network_id, ids, "automatic discovery")
        out["adopted"] += res["created"] + res["linked"]
    if out["adopted"]:
        vpolicy.refresh_after_sync(conn)        # enroll the new assets now; the scheduler queues their scans
    return out
