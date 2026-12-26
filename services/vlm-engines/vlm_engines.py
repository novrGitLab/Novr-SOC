"""NovrSOC VLM discovery engines worker: Nmap network discovery and Subfinder/dnsx/httpx external attack-surface discovery.

Separate from the Greenbone worker (services/vms-worker) on purpose: this image carries scanning tools, that one never does.
It speaks the same worker protocol (heartbeat, claim, progress, results, finish) with the same organization-bound
`vms_worker` identity and adds two VLM calls: `/vlm/worker/jobs/{id}/discovered` (the hosts it saw) and `/vlm/worker/engine-report`
(the layers it verified for each engine).

What it will and will not do:
  * It claims only `ports` (Nmap) and `discovery` (Subfinder, dnsx, httpx) jobs, and only when the API has the VLM discovery engines on.
  * Targets are checked here again, before any packet: inside VMS_ALLOWED_NETWORKS (the networks this host has a route to),
    outside the job's protected networks. A range that overlaps a protected network is refused whole.
  * Nmap runs as an unprivileged user with TCP connect scans only (no raw sockets, no OS detection, no scripts).
  * Subfinder is passive (public sources, no brute force). dnsx and httpx only touch names Subfinder returned or the scope lists,
    and every name is checked against the job's targets before it is resolved or probed.
  * It decides nothing about authorization. It reports what it saw; the API registers a host only inside the approved scope.
  * It exits the job `failed`, with the tool's own reason, when a tool fails: never "found nothing".

  python vlm_engines.py --once       one cycle for every organization credential
  python vlm_engines.py              loop (every 60 s)
  python vlm_engines.py --check      verify the tools and print the engine layers (reports them when a credential is present)
Environment: NOVRSOC_API_URL, NOVRSOC_VMS_TOKEN_DIR or NOVRSOC_VMS_TOKEN_FILE, NOVRSOC_API_CA_CERT, NOVRSOC_API_TRANSPORT (as the
Greenbone worker); VMS_ALLOWED_NETWORKS (required for Nmap), VLM_NMAP_MAX_RATE (default 100), VLM_MAX_TARGETS_PER_JOB (default 256).
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess  # nosec B404  # fixed argv lists only, never a shell
import sys
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET  # nosec B405  # nmap's own XML, produced by the tool on this host
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v2_adapter as v2  # noqa: E402
import worker as w  # noqa: E402  (the tested tool-output parsers)

VERSION = "1.0.0"
ACTIVITIES = ("ports", "discovery")
TOOLS = {"nmap": "nmap", "subfinder": "subfinder", "dnsx": "dnsx", "httpx": "httpx"}
VERSION_ARGS = {"nmap": ["--version"], "subfinder": ["-version"], "dnsx": ["-version"], "httpx": ["-version"]}
TOOL_TIMEOUT = int(os.environ.get("VLM_TOOL_TIMEOUT", "3000"))
BATCH = 200


class VlmApi(v2.Api):
    """The V2 worker API plus the two VLM calls (same credential, same transport rules)."""

    def vlm(self, path: str, body: dict | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(f"{self.url}/api/v1/vlm/worker{path}", method="POST", data=json.dumps(body or {}).encode(),
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=60) as r:  # nosec B310  # https (or the compose-internal http) enforced by v2.Api
                raw = r.read()
                return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            return e.code, {}


class Config:
    def __init__(self, env=os.environ):
        allowed = env.get("VMS_ALLOWED_NETWORKS", "")
        self.net = v2.NetworkDeclaration(allowed) if allowed.strip() else None   # Nmap needs it; external discovery does not
        self.rate = int(env.get("VLM_NMAP_MAX_RATE", "100"))
        self.max_targets = int(env.get("VLM_MAX_TARGETS_PER_JOB", "256"))
        if not 1 <= self.rate <= 1000:
            raise SystemExit("VLM_NMAP_MAX_RATE must be 1..1000")


# ---------------------------------------------------------------- engine layers (what THIS worker can verify)
def tool_versions() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for name, exe in TOOLS.items():
        path = shutil.which(exe)
        if not path:
            out[name] = None
            continue
        try:
            r = subprocess.run([path, *VERSION_ARGS[name]], capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)  # nosec B603
            out[name] = w.parse_tool_version((r.stdout or "") + "\n" + (r.stderr or "")) or "unknown"
        except (OSError, subprocess.TimeoutExpired):
            out[name] = "unknown"
    return out


def engine_reports(cfg: Config | None, versions: dict | None = None) -> list[dict]:
    versions = versions if versions is not None else tool_versions()
    rows: list[dict] = []
    for name in TOOLS:
        v = versions.get(name)
        rows.append({"engine": name, "layer": "installed", "state": "ok" if v else "fail",
                     "detail": f"found on PATH ({shutil.which(TOOLS[name])})" if v else "not installed in this image", "version": v or ""})
        rows.append({"engine": name, "layer": "functional", "state": "ok" if v and v != "unknown" else "fail",
                     "detail": f"answers its version request: {v}" if v and v != "unknown" else "did not report a version when run", "version": v or ""})
    rows.append({"engine": "nmap", "layer": "reachable", "state": "ok" if cfg and cfg.net else "fail",
                 "detail": (f"declared networks: {', '.join(str(n) for n in cfg.net.allowed)}" if cfg and cfg.net
                            else "VMS_ALLOWED_NETWORKS is not set: this worker has no declared route")[:300], "version": versions.get("nmap") or ""})
    return rows


def report_layers(api: VlmApi, cfg: Config | None) -> int:
    rows = engine_reports(cfg)
    status, _ = api.vlm("/engine-report", {"reports": [{k: r[k] for k in ("engine", "layer", "state", "detail", "version")} for r in rows]})
    return status


# ---------------------------------------------------------------- helpers
def _within(net: ipaddress._BaseNetwork, others: list) -> bool:
    return any(net.version == o.version and net.subnet_of(o) for o in others)


def _overlaps(net: ipaddress._BaseNetwork, others: list[str]) -> bool:
    for o in others:
        try:
            n = ipaddress.ip_network(o, strict=False)
        except ValueError:
            continue
        if net.version == n.version and net.overlaps(n):
            return True
    return False


class Stop(Exception):
    pass


def run_tool(args: list[str], stdin: str | None, poll, timeout: int = TOOL_TIMEOUT) -> str:
    """Run one tool. `poll()` is called about every 15 s and returns True when the job was cancelled: the tool is then stopped."""
    exe = shutil.which(args[0])
    if not exe:
        raise RuntimeError(f"{args[0]} is not installed in this worker image")
    p = subprocess.Popen([exe, *args[1:]], stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,  # nosec B603
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    started, data = time.monotonic(), stdin
    while True:
        try:
            out, err = p.communicate(data, timeout=15)
            break
        except subprocess.TimeoutExpired:
            data = None
            if poll():
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
                raise Stop()
            if time.monotonic() - started > timeout:
                p.kill()
                raise RuntimeError(f"{args[0]} exceeded {timeout}s")
    if p.returncode != 0:
        reason = (err or "").strip().splitlines()[-1:] or ["no error output"]
        raise RuntimeError(f"{os.path.basename(args[0])} exited {p.returncode}: {w.redact_text(reason[0], 200)}")
    return out or ""


def nmap_args(profile: str, rate: int, target: str) -> list[str]:
    base = ["nmap", "-oX", "-", "-n", "--max-retries", "2", "--host-timeout", "10m", "--max-rate", str(rate)]
    if profile == "discovery":
        return base + ["-sn", "-PS22,80,135,443,445,3389,8080", "--", target]   # host discovery only: TCP connect pings
    top = "1000" if profile == "full" else "100"
    return base + ["-sT", "-sV", "--version-light", "--top-ports", top, "--", target]


# ---------------------------------------------------------------- jobs
def _outcome_counts(outcome: dict[str, str]) -> str:
    return ", ".join(f"{n} {k}" for k, n in sorted({o: list(outcome.values()).count(o) for o in set(outcome.values())}.items()))


def run_nmap_job(api: VlmApi, job: dict, cfg: Config, poll) -> tuple[str, str]:
    jid = job["job_id"]
    protected = list(job.get("protected_networks") or [])
    outcome: dict[str, str] = {}
    why: dict[str, str] = {}
    if cfg.net is None:
        return "failed", "VMS_ALLOWED_NETWORKS is not set: this worker declares no route, so Nmap will not run"
    runnable = []
    for t in job["targets"][:cfg.max_targets]:
        value = t["value"]
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            outcome[value], why[value] = "failed", "Nmap scans addresses and ranges only"
            continue
        if _overlaps(net, protected):
            outcome[value], why[value] = "refused_out_of_scope", "inside or overlapping a protected network of the scan policy"
        elif not _within(net, cfg.net.allowed):
            outcome[value], why[value] = "no_route", "outside VMS_ALLOWED_NETWORKS: this worker declares no route to it; not attempted"
        else:
            runnable.append(value)
    hosts_seen = 0
    profile = job.get("profile") if job.get("profile") in ("discovery", "standard", "full") else "standard"
    for i, target in enumerate(runnable):
        api.call(f"/jobs/{jid}/progress", {"stage": "scanning", "percent": int(100 * i / max(1, len(runnable))), "detail": f"nmap {target}"})
        try:
            xml = run_tool(nmap_args(profile, min(cfg.rate, job.get("max_rate_pps") or cfg.rate), target), None, poll)
        except Stop:
            return "cancelled", "cancelled on request: Nmap was stopped"
        except RuntimeError as e:
            outcome[target], why[target] = "failed", str(e)[:200]
            continue
        try:
            hosts = w.parse_nmap_hosts(xml)
            services = w.parse_nmap_xml(xml)
        except ET.ParseError as e:
            outcome[target], why[target] = "failed", f"Nmap output could not be read: {e}"[:200]
            continue
        by_host: dict[str, list[dict]] = {}
        for s in services:
            if s["state"] == "open":
                by_host.setdefault(s["host"], []).append({"port": s["port"], "protocol": s["protocol"], "name": (s.get("service") or "")[:80],
                                                          "product": (s.get("product") or "")[:120], "version": (s.get("version") or "")[:80]})
        obs = [{"host": addr, "addresses": [addr], "source": "nmap", "services": by_host.get(addr, [])[:64]}
               for addr, h in hosts.items() if h["host_status"] == "up"]
        for k in range(0, max(1, len(obs)), BATCH):
            status, _ = api.vlm(f"/jobs/{jid}/discovered", {"batch_id": f"disc-{jid}-{i}-{k // BATCH}-{uuid.uuid4().hex[:6]}", "hosts": obs[k:k + BATCH]})
            if status != 200:
                outcome[target], why[target] = "failed", f"the API refused the discovered hosts (HTTP {status})"
                break
        else:
            outcome[target], why[target] = "completed", f"{len(obs)} host(s) up"
            hosts_seen += len(obs)
    api.call(f"/jobs/{jid}/results", {"batch_id": f"res-{jid}-{uuid.uuid4().hex[:8]}", "job_id": jid, "observations": [], "per_target_outcome": outcome})
    done = sum(1 for o in outcome.values() if o == "completed")
    detail = f"nmap: {hosts_seen} host(s) up; {_outcome_counts(outcome) or 'no target'}; " + "; ".join(f"{t}: {r}" for t, r in why.items())
    return ("completed" if done else "failed"), detail[:500]


def run_external_job(api: VlmApi, job: dict, cfg: Config, poll) -> tuple[str, str]:
    """Subfinder (passive) -> dnsx (A/AAAA/CNAME) -> httpx (live web, technologies) for the job's domains."""
    jid = job["job_id"]
    domains = [t["value"].lower() for t in job["targets"] if t["kind"] in ("domain", "url")][:cfg.max_targets]
    outcome: dict[str, str] = {}
    why: dict[str, str] = {}
    sent = 0
    for i, d in enumerate(domains):
        api.call(f"/jobs/{jid}/progress", {"stage": "scanning", "percent": int(100 * i / max(1, len(domains))), "detail": f"subfinder {d}"})
        try:
            names = {d} | set(w.parse_subfinder(run_tool(["subfinder", "-d", d, "-silent", "-oJ", "-timeout", "30"], None, poll).splitlines(), d))
            names = {n for n in names if n == d or n.endswith("." + d)}   # only what lies under the scope entry
            dns = w.parse_dnsx(run_tool(["dnsx", "-silent", "-json", "-a", "-aaaa", "-cname", "-resp", "-retry", "2"], "\n".join(sorted(names)), poll).splitlines())
            live = sorted(n for n in dns if dns[n]["a"] or dns[n]["aaaa"])
            web = {}
            if live:
                out = run_tool(["httpx", "-silent", "-json", "-status-code", "-title", "-tech-detect", "-web-server", "-ip", "-cdn",
                                "-timeout", "10", "-retries", "1"], "\n".join(live), poll)
                web = {h["host"]: h for h in w.parse_httpx(out.splitlines()) if h["host"] in live}
        except Stop:
            return "cancelled", "cancelled on request: discovery was stopped"
        except RuntimeError as e:
            outcome[d], why[d] = "failed", str(e)[:200]
            continue
        obs = []
        for n in sorted(names):
            rec = dns.get(n)
            if rec is None:
                continue
            addrs = sorted(set(rec["a"] + rec["aaaa"]))
            h = web.get(n)
            attrs: dict = {"cname": rec["cname"][:5]}
            src = "dnsx"
            if h:
                src = "httpx"
                attrs.update(http_status=(h["http"] or {}).get("status") or 0, title=((h["http"] or {}).get("title") or "")[:200],
                             webserver=((h["http"] or {}).get("webserver") or "")[:100],
                             technologies=[(t["name"] + (":" + t["version"] if t.get("version") else ""))[:80] for t in h["technologies"]][:20])
            obs.append({"host": n, "addresses": addrs[:16], "source": src, "attributes": {k: v for k, v in attrs.items() if v not in ("", [], 0)}})
        for k in range(0, max(1, len(obs)), BATCH):
            status, _ = api.vlm(f"/jobs/{jid}/discovered", {"batch_id": f"disc-{jid}-{i}-{k // BATCH}-{uuid.uuid4().hex[:6]}", "hosts": obs[k:k + BATCH]})
            if status != 200:
                outcome[d], why[d] = "failed", f"the API refused the discovered hosts (HTTP {status})"
                break
        else:
            outcome[d], why[d] = "completed", f"{len(obs)} name(s) resolved, {len(web)} answering HTTP"
            sent += len(obs)
    for t in job["targets"]:
        outcome.setdefault(t["value"].lower(), "failed")
        why.setdefault(t["value"].lower(), "not a domain, or beyond the per-job target limit")
    api.call(f"/jobs/{jid}/results", {"batch_id": f"res-{jid}-{uuid.uuid4().hex[:8]}", "job_id": jid, "observations": [], "per_target_outcome": outcome})
    done = sum(1 for o in outcome.values() if o == "completed")
    return ("completed" if done else "failed"), (f"external discovery: {sent} name(s); {_outcome_counts(outcome)}; " + "; ".join(f"{t}: {r}" for t, r in why.items()))[:500]


def run_once(api: VlmApi, cfg: Config) -> str:
    api.call("/heartbeat", {"sent_at": datetime.now(timezone.utc).isoformat(), "component_version": v2.VERSION, "state": "ok",
                            "dependencies": [{"name": "engine.vlm_discovery", "state": "ok", "detail": "nmap, subfinder, dnsx, httpx"}]})
    try:
        report_layers(api, cfg)
    except Exception:  # noqa: BLE001  (a missed report is retried next cycle; it never stops claiming)
        pass
    status, claim = api.call("/claim", {"activities": list(ACTIVITIES)})
    if status != 200 or not claim.get("job"):
        return claim.get("reason", f"claim_http_{status}")
    job = claim["job"]
    jid = job["job_id"]

    def poll() -> bool:
        s, body = api.call(f"/jobs/{jid}/progress", {"stage": "scanning", "detail": "running"})
        return s == 200 and bool(body.get("cancel"))

    try:
        if job["activity"] == "ports":
            outcome, detail = run_nmap_job(api, job, cfg, poll)
        elif job["activity"] == "discovery":
            outcome, detail = run_external_job(api, job, cfg, poll)
        else:
            outcome, detail = "failed", f"this worker does not run {job['activity']}"
    except Exception as e:  # noqa: BLE001  (the job is finished failed with the reason; never retried blindly)
        outcome, detail = "failed", f"{type(e).__name__}: {w.redact_text(str(e), 200)}"
    api.call(f"/jobs/{jid}/finish", {"outcome": outcome, "detail": detail[:500]})
    return outcome


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cfg = Config()
    if "--check" in argv:
        print(json.dumps(engine_reports(cfg), indent=2))
        return 0
    apis = []
    for path in v2.token_files():
        with open(path, encoding="utf-8") as f:
            apis.append(VlmApi(os.environ["NOVRSOC_API_URL"], f.read().strip(), os.environ.get("NOVRSOC_API_CA_CERT"),
                               transport=os.environ.get("NOVRSOC_API_TRANSPORT")))
    if "--once" in argv:
        for api in apis:
            print(json.dumps({"event": "run_once", "result": run_once(api, cfg)}), flush=True)
        return 0
    while True:
        for api in apis:
            print(json.dumps({"event": "cycle", "result": run_once(api, cfg)}), flush=True)
        time.sleep(60)


if __name__ == "__main__":
    raise SystemExit(main())
