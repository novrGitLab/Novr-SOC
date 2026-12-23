#!/usr/bin/env python3
"""NovrVMS Agent: endpoint package inventory and vulnerability assessment for NovrSOC (Linux and Windows).

Standard library only (Python 3.8+). It does NOT match vulnerabilities itself: it collects an authoritative package inventory and
submits it; NovrSOC matches it against the organization's vulnerability intelligence (distribution advisories, NVD) and returns findings.
That keeps one source of truth and means a stale agent never reports stale conclusions.

  novrvms_agent.py run          daemon: register, heartbeat, scheduled assessments, command polling, offline queue
  novrvms_agent.py once         collect and submit one assessment now, then exit
  novrvms_agent.py inventory    print what would be submitted (nothing is sent)
  novrvms_agent.py diagnostics  print health information (never any secret)
  novrvms_agent.py version

Identity: the endpoint is identified by the NovrAgent DEVICE CREDENTIAL (issued once at enrollment, bound by the server to one canonical
asset). This agent holds no other identity and never names its own asset; revoking the credential or the NovrVMS component in NovrSOC
stops it. Configuration (JSON), credential file (KEY=VALUE) and state live in root/Administrators-only directories.

Remediation: OFF unless the operator sets "remediation_enabled": true in the LOCAL config. Even then the only operation is `package_upgrade`
of ONE package validated against a strict name pattern, run as an argument vector (no shell), with a timeout, and only for the package
manager that matches the package's ecosystem. There is no remote shell.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

AGENT_VERSION = "1.1.0"
IS_WINDOWS = os.name == "nt"
CONF_DIR = Path(os.environ.get("NOVRVMS_HOME") or (r"C:\ProgramData\NovrVMS" if IS_WINDOWS else "/etc/novrvms"))
STATE_DIR = Path(os.environ.get("NOVRVMS_STATE") or (r"C:\ProgramData\NovrVMS\state" if IS_WINDOWS else "/var/lib/novrvms"))
LOG_FILE = STATE_DIR / "agent.log"
DEVICE_ENV = Path(os.environ.get("NOVRAGENT_CONF") or (r"C:\ProgramData\NovrAgent\device.env" if IS_WINDOWS else "/etc/novragent/device.env"))
CONFIG_FILE = CONF_DIR / "agent.json"
SPOOL = STATE_DIR / "spool"
LAST_INVENTORY = STATE_DIR / "last_inventory.json"
STATUS_FILE = STATE_DIR / "status.json"
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,299}$")
SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~^-]{0,199}$")
MAX_SPOOL = 20
DEFAULTS = {"remediation_enabled": False, "allow_insecure_http": False, "assessment_interval_minutes": 360, "heartbeat_seconds": 300,
            "full_every_days": 7, "request_timeout_seconds": 60}


# ------------------------------------------------------------------------------------------------ small helpers

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    line = f"{now_iso()} {msg}"
    print(line, flush=True)
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 2_000_000:
            LOG_FILE.replace(LOG_FILE.with_suffix(".log.1"))
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def run(argv: list[str], timeout: int = 120) -> tuple[int, str]:
    """Always an argument vector; never a shell."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except OSError as e:
        return 127, str(e)


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    return cfg


def load_device() -> tuple[str, str]:
    """(server base URL, device credential) from the NovrAgent device file. The credential is never logged or printed."""
    url = cred = ""
    try:
        for ln in DEVICE_ENV.read_text(encoding="utf-8").splitlines():
            k, _, v = ln.partition("=")
            if k.strip() == "NOVRAGENT_URL":
                url = v.strip().strip("'\"").rstrip("/")
            elif k.strip() == "NOVRAGENT_CREDENTIAL":
                cred = v.strip().strip("'\"")
    except OSError:
        pass
    return url, cred


def write_status(**kw) -> None:
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        cur = {}
        try:
            cur = json.loads(STATUS_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        cur.update(kw, updated_at=now_iso())
        tmp = STATUS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cur), encoding="utf-8")
        tmp.replace(STATUS_FILE)
    except OSError:
        pass


# ------------------------------------------------------------------------------------------------ collection

def os_info() -> dict:
    if IS_WINDOWS:
        return {"family": "windows", "name": platform.system() + " " + platform.release(), "version": platform.version(),
                "version_id": platform.release(), "kernel": platform.version(), "architecture": platform.machine()}
    d: dict[str, str] = {}
    try:
        for ln in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            k, _, v = ln.partition("=")
            d[k] = v.strip().strip('"')
    except OSError:
        pass
    return {"family": d.get("ID", platform.system().lower())[:40], "name": d.get("PRETTY_NAME", "")[:120], "version": d.get("VERSION", "")[:80],
            "version_id": d.get("VERSION_ID", "")[:40], "kernel": platform.release()[:80], "architecture": platform.machine()[:40]}


COLLECTION: list[dict] = []          # what each collection step did in THIS assessment (sent with it, so a gap is never reported as a clean scan)


def step(name: str, status: str, count: int = 0, detail: str = "") -> None:
    """status: ok | failed | skipped | unsupported. A failed or skipped step makes the assessment partial on the server."""
    COLLECTION.append({"name": name, "status": status, "count": int(count), "detail": detail[:200]})


def collect_dpkg() -> list[dict]:
    rc, out = run(["dpkg-query", "-W", "-f", "${Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\n"])
    pk = []
    for ln in out.splitlines():
        f = ln.split("\t")
        if len(f) >= 5 and f[0].endswith("installed") and f[0].startswith("install"):
            pk.append({"name": f[1], "version": f[2], "ecosystem": "dpkg", "arch": f[3], "source": f[4] if f[4] != f[1] else ""})
    step("dpkg", "ok" if rc == 0 else "failed", len(pk), "" if rc == 0 else out)
    return pk if rc == 0 else []


def collect_rpm() -> list[dict]:
    rc, out = run(["rpm", "-qa", "--qf", "%{NAME}\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"])
    pk = []
    for ln in out.splitlines():
        f = ln.split("\t")
        if len(f) >= 3 and f[0] != "gpg-pubkey":
            src = re.sub(r"-[^-]+-[^-]+\.src\.rpm$", "", f[3]) if len(f) > 3 and f[3] != "(none)" else ""
            pk.append({"name": f[0], "version": f[1], "ecosystem": "rpm", "arch": f[2], "source": src if src != f[0] else ""})
    step("rpm", "ok" if rc == 0 else "failed", len(pk), "" if rc == 0 else out)
    return pk if rc == 0 else []


def collect_apk() -> list[dict]:
    rc, out = run(["apk", "info", "-v"])
    pk = []
    for ln in out.splitlines():
        m = re.match(r"^(.+)-([0-9][^-]*-r[0-9]+)$", ln.strip())
        if m:
            pk.append({"name": m.group(1), "version": m.group(2), "ecosystem": "apk", "arch": ""})
    step("apk", "ok" if rc == 0 else "failed", len(pk), "" if rc == 0 else out)
    return pk if rc == 0 else []


def collect_windows() -> list[dict]:
    """Installed programs (registry Uninstall keys, 64 and 32-bit views) and installed hotfixes (KB numbers)."""
    import winreg  # type: ignore[import-not-found]
    pk: dict[tuple[str, str], dict] = {}
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        view_name = "programs_x86" if view == winreg.KEY_WOW64_32KEY else "programs_x64"
        before = len(pk)
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0, winreg.KEY_READ | view)
        except OSError as e:
            step(view_name, "failed", 0, str(e))
            continue
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                k = winreg.OpenKey(root, sub)
                vals = {}
                for n in ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName"):
                    try:
                        vals[n] = winreg.QueryValueEx(k, n)[0]
                    except OSError:
                        vals[n] = None
                if vals["DisplayName"] and vals["DisplayVersion"] and not vals["SystemComponent"] and not vals["ParentKeyName"]:
                    pk[(vals["DisplayName"], str(vals["DisplayVersion"]))] = {
                        "name": str(vals["DisplayName"])[:300], "version": str(vals["DisplayVersion"])[:200], "ecosystem": "windows",
                        "arch": "x86" if view == winreg.KEY_WOW64_32KEY else "x64", "publisher": str(vals["Publisher"] or "")[:300]}
            except OSError:
                continue
        step(view_name, "ok", len(pk) - before)
    rc, out = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                   "Get-HotFix | ForEach-Object { $_.HotFixID }"], timeout=120)
    hot = 0
    if rc == 0:
        for kb in out.split():
            if re.fullmatch(r"KB\d{6,8}", kb):
                pk[(kb, "installed")] = {"name": kb, "version": "installed", "ecosystem": "windows", "arch": "", "publisher": "Microsoft"}
                hot += 1
        step("hotfixes", "ok", hot)
    else:
        step("hotfixes", "failed", 0, out)
    return list(pk.values())


def package_managers() -> list[str]:
    return [m for m in ("apt", "dnf", "yum", "apk") if shutil.which(m + ("-get" if m == "apt" else ""))]


def collect() -> list[dict]:
    if IS_WINDOWS:
        return collect_windows()
    if shutil.which("dpkg-query"):
        return collect_dpkg()
    if shutil.which("rpm"):
        return collect_rpm()
    if shutil.which("apk"):
        return collect_apk()
    step("inventory", "unsupported", 0, "no supported package manager (dpkg, rpm, apk) was found")
    return []


def capabilities(cfg: dict) -> dict:
    return {"package_managers": [] if IS_WINDOWS else package_managers(),
            "remediation_enabled": bool(cfg.get("remediation_enabled")) and not IS_WINDOWS}      # Windows remediation is not supported


def build_assessment(cfg: dict, command_id: str | None = None) -> dict:
    """Full when there is no recent baseline; otherwise only the changes (incremental). The baseline file is local to this endpoint."""
    started = now_iso()
    COLLECTION.clear()
    pk = collect()
    steps = list(COLLECTION)
    if not pk:
        raise RuntimeError("no package inventory could be collected on this platform: " + "; ".join(f"{x['name']} {x['status']}" for x in steps))
    key = lambda p: (p["ecosystem"], p["name"], p.get("arch", ""))  # noqa: E731
    current = {key(p): p for p in pk}
    base = None
    try:
        base = json.loads(LAST_INVENTORY.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    full = True
    packages, removed = pk, []
    if base and (time.time() - base.get("full_at", 0)) < cfg["full_every_days"] * 86400:
        old = {tuple(k.split("\x1f")): v for k, v in base["packages"].items()}
        changed = [p for k, p in current.items() if old.get(k) != p["version"]]
        gone = [k[1] for k in old if k not in current]
        if len(changed) + len(gone) < len(current) // 2:
            full, packages, removed = False, changed, gone
    body = {"assessment_id": "a-" + uuid.uuid4().hex, "kind": "full" if full else "incremental", "collected_at": now_iso(), "agent_version": AGENT_VERSION,
            "os": os_info(), "packages": packages, "removed": removed,
            "started_at": started, "hostname": platform.node()[:120], "collection": {"steps": steps}}
    if command_id:
        body["command_id"] = command_id
    return body


def remember_baseline(body: dict, pk_all: list[dict] | None = None) -> None:
    """Called only after the server accepted the submission, so a lost submission never advances the baseline."""
    try:
        inv = {tuple([p["ecosystem"], p["name"], p.get("arch", "")]): p["version"] for p in (pk_all or collect())}
        prev = {}
        try:
            prev = json.loads(LAST_INVENTORY.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        full_at = time.time() if body["kind"] == "full" else prev.get("full_at", time.time())
        LAST_INVENTORY.write_text(json.dumps({"full_at": full_at, "packages": {"\x1f".join(k): v for k, v in inv.items()}}), encoding="utf-8")
    except OSError:
        pass


# ------------------------------------------------------------------------------------------------ transport

class Revoked(Exception):
    pass


class Api:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.base, self.cred = load_device()
        if not self.base or not self.cred:
            raise SystemExit(f"No NovrAgent device credential found in {DEVICE_ENV}. Enroll this endpoint with the NovrAgent installer first.")
        if urllib.parse.urlsplit(self.base).scheme not in ("http", "https"):
            raise SystemExit("The server URL must be http(s); file: and other schemes are refused.")
        if not self.base.startswith("https://") and not cfg.get("allow_insecure_http"):
            raise SystemExit("Refusing a non-TLS server URL. Set allow_insecure_http only for an isolated laboratory.")
        self.auth_failures = 0

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + "/api/v1/novrvms" + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + self.cred, "Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": f"novrvms-agent/{AGENT_VERSION}"})
        try:
            # Safe: __init__ restricts the URL to https (http only with allow_insecure_http for a lab); file: and other schemes are refused.
            with urllib.request.urlopen(req, timeout=self.cfg["request_timeout_seconds"]) as r:  # nosec B310
                self.auth_failures = 0
                raw = r.read()
                return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            try:
                payload = json.loads(e.read() or b"{}")
            except ValueError:
                payload = {}
            if e.code in (401, 403):
                self.auth_failures += 1
                if e.code == 403 or self.auth_failures >= 3:
                    raise Revoked(payload.get("message") or "the credential or this agent was revoked") from None
            return e.code, payload
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise ConnectionError(type(e).__name__) from None


def backoff(attempt: int) -> float:
    return min(1800, 15 * (2 ** min(attempt, 7))) * (0.75 + random.random() / 2)


# ------------------------------------------------------------------------------------------------ spool (offline queue)

def spool_put(body: dict) -> None:
    SPOOL.mkdir(parents=True, exist_ok=True)
    files = sorted(SPOOL.glob("*.json"))
    while len(files) >= MAX_SPOOL:                       # keep the newest; a full assessment supersedes older ones
        files.pop(0).unlink(missing_ok=True)
    tmp = SPOOL / (body["assessment_id"] + ".tmp")
    tmp.write_text(json.dumps(body), encoding="utf-8")
    tmp.replace(SPOOL / (f"{int(time.time())}-{body['assessment_id']}.json"))


def spool_flush(api: Api) -> int:
    sent = 0
    for f in sorted(SPOOL.glob("*.json")) if SPOOL.exists() else []:
        try:
            body = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            f.unlink(missing_ok=True)
            continue
        code, out = api.call("POST", "/agent/assessments", body)
        if code in (200, 202) and out.get("state") in ("queued", "processing", "processed"):
            f.unlink(missing_ok=True)
            sent += 1
        elif code in (409, 413, 422):                    # the server refused this payload permanently
            log(f"server refused queued assessment {body.get('assessment_id')}: {code} {out.get('code', '')}")
            f.unlink(missing_ok=True)
        else:
            break
    return sent


def submit(api: Api, body: dict, all_packages: list[dict] | None = None) -> dict:
    spool_put(body)                                      # durable first: a crash or outage after this point loses nothing
    try:
        spool_flush(api)
    except ConnectionError as e:
        log(f"server unreachable ({e}); the assessment is queued on this endpoint")
        return {"state": "spooled"}
    state = {"state": "submitted"}
    try:
        code, out = api.call("GET", f"/agent/assessments/{body['assessment_id']}")
    except ConnectionError:
        return {"state": "spooled"}
    if code == 200:
        state = out
        remember_baseline(body, all_packages)
    return state


# ------------------------------------------------------------------------------------------------ remediation

def remediate(cfg: dict, cmd: dict) -> dict:
    """The single supported operation. Everything is validated locally again: the server is trusted to ask, not to be right."""
    if not cfg.get("remediation_enabled") or IS_WINDOWS:
        return {"outcome": "refused", "error_code": "remediation_disabled", "output_tail": "Remediation is disabled by this endpoint's local policy."}
    if cmd.get("operation") != "package_upgrade":
        return {"outcome": "refused", "error_code": "unsupported_operation", "output_tail": ""}
    pkg, ver, eco = cmd.get("package") or "", cmd.get("target_version") or "", cmd.get("ecosystem")
    if not SAFE_NAME.match(pkg) or not SAFE_VERSION.match(ver) or pkg.startswith("-"):
        return {"outcome": "refused", "error_code": "unsafe_argument", "output_tail": ""}
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return {"outcome": "refused", "error_code": "not_root", "output_tail": ""}
    timeout = max(30, min(int(cmd.get("timeout_seconds", 900)), 3600))
    if eco == "dpkg" and shutil.which("apt-get"):
        argv = ["apt-get", "install", "--only-upgrade", "-y", "-o", "Dpkg::Options::=--force-confold", pkg]
        env_note = "DEBIAN_FRONTEND=noninteractive"
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    elif eco == "rpm" and (shutil.which("dnf") or shutil.which("yum")):
        argv = [shutil.which("dnf") or shutil.which("yum"), "upgrade", "-y", pkg]                    # type: ignore[list-item]
        env_note = ""
    else:
        return {"outcome": "refused", "error_code": "no_package_manager", "output_tail": ""}
    log(f"remediation: upgrading {pkg} ({eco}) {env_note}")
    rc, out = run(argv, timeout=timeout)
    tail = re.sub(r"(?i)(token|password|secret|authorization)[^\n]*", "[redacted]", out)[-3500:]
    return {"outcome": "succeeded" if rc == 0 else "failed", "exit_code": rc, "error_code": "" if rc == 0 else ("timeout" if rc == 124 else "package_manager_failed"),
            "output_tail": tail}


# ------------------------------------------------------------------------------------------------ main loop

def report_failed_collection(api: Api, started: str, error: str) -> None:
    """Tell NovrSOC the inventory could not be collected, so the failure is part of the history. Best effort: a lost report is only logged."""
    body = {"assessment_id": "a-" + uuid.uuid4().hex, "collected_at": now_iso(), "started_at": started, "agent_version": AGENT_VERSION, "os": os_info(),
            "hostname": platform.node()[:120], "error": error[:400], "collection": {"steps": list(COLLECTION)}}
    try:
        code, _ = api.call("POST", "/agent/assessments/failed", body)
        log(f"collection failure reported to NovrSOC (HTTP {code})")
    except Exception as e:  # noqa: BLE001 - never let reporting hide the original failure
        log(f"collection failure could not be reported: {type(e).__name__}")


def do_assessment(api: Api, cfg: dict, command_id: str | None = None) -> dict:
    write_status(state="assessing")
    started = now_iso()
    try:
        body = build_assessment(cfg, command_id)
    except RuntimeError as e:
        report_failed_collection(api, started, str(e))
        write_status(state="idle", last_assessment_state="failed", last_assessment_at=now_iso())
        raise
    res = submit(api, body)
    write_status(state="idle", last_assessment_id=body["assessment_id"], last_assessment_state=res.get("state", ""), last_assessment_at=now_iso())
    log(f"assessment {body['assessment_id']} ({body['kind']}, {len(body['packages'])} packages): {res.get('state')}")
    return res


def register(api: Api, cfg: dict) -> dict:
    code, out = api.call("POST", "/agent/register", {"version": AGENT_VERSION, "platform": "windows" if IS_WINDOWS else "linux",
                                                      "architecture": platform.machine()[:40], "capabilities": capabilities(cfg)})
    if code not in (200, 201):
        raise ConnectionError(f"register refused: {code} {out.get('code', '')}")
    return out


_LOCK = None


def acquire_instance_lock():
    """One daemon per endpoint: a second `run` (a repeat trigger, a manual start) exits instead of duplicating the agent. The OS drops the lock
    when the process dies, so a crashed daemon never blocks its replacement."""
    global _LOCK
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        f = open(STATE_DIR / "agent.lock", "a+")
        if IS_WINDOWS:
            import msvcrt  # type: ignore[import-not-found]
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    _LOCK = f
    return True


def recently_revoked() -> bool:
    """A revoked agent does not retry the server on every restart: it waits an hour before asking again (a reissued credential then works)."""
    try:
        st = json.loads(STATUS_FILE.read_text(encoding="utf-8"))
        if st.get("state") != "revoked":
            return False
        t = datetime.fromisoformat(str(st.get("updated_at", "")).replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - t).total_seconds() < 3600
    except (OSError, ValueError):
        return False


def nap(seconds: float) -> None:
    """Sleep in short slices and keep proving liveness, so a long back-off while offline is never mistaken for a hung agent."""
    end = time.time() + seconds
    while True:
        left = end - time.time()
        if left <= 0:
            return
        time.sleep(min(30, left))
        write_status(alive_at=now_iso())


def daemon() -> None:
    if not acquire_instance_lock():
        log("another novrvms-agent instance is already running; this one exits")
        return
    if recently_revoked():
        log("this endpoint was revoked less than an hour ago; not contacting the server again yet")
        return
    cfg = load_config()
    api = Api(cfg)
    attempt, next_assess, last_hb = 0, 0.0, 0.0
    interval = cfg["assessment_interval_minutes"] * 60
    registered = False
    log(f"novrvms-agent {AGENT_VERSION} starting (remediation {'ENABLED' if capabilities(cfg)['remediation_enabled'] else 'disabled'})")
    write_status(state="idle", version=AGENT_VERSION, pid=os.getpid(), started_at=now_iso(), alive_at=now_iso())
    while True:
        write_status(alive_at=now_iso())                  # liveness: the supervisor reads this to tell a running agent from a hung one
        try:
            if not registered:
                out = register(api, cfg)
                interval = out.get("assessment_interval_minutes", cfg["assessment_interval_minutes"]) * 60
                registered = True
                next_assess = 0.0
            now = time.time()
            if now - last_hb >= cfg["heartbeat_seconds"]:
                code, hb = api.call("POST", "/agent/heartbeat", {
                    "version": AGENT_VERSION, "state": "idle", "queued_results": len(list(SPOOL.glob("*.json"))) if SPOOL.exists() else 0,
                    "capabilities": capabilities(cfg), "diagnostics": {"python": platform.python_version(), "os": os_info()["family"]}})
                if code == 409:
                    registered = False
                    continue
                last_hb = now
                interval = hb.get("assessment_interval_minutes", interval // 60) * 60
                spool_flush(api)
                if hb.get("assess_now"):
                    next_assess = 0.0
            for c in api.call("GET", "/agent/commands")[1].get("commands", []):
                if c["kind"] == "assess":
                    do_assessment(api, cfg, c["id"])
                    next_assess = time.time() + interval
                elif c["kind"] == "remediate":
                    result = remediate(cfg, c)
                    api.call("POST", f"/agent/commands/{c['id']}/result", result)
                    log(f"command {c['id']} remediation: {result['outcome']}")
            if time.time() >= next_assess:
                do_assessment(api, cfg)
                next_assess = time.time() + interval
            attempt = 0
            nap(30)
        except Revoked as e:
            write_status(state="revoked", reason=str(e)[:200])
            log(f"STOPPING: {e}. Reinstall through a new NovrAgent enrollment if this endpoint should be monitored again.")
            return
        except ConnectionError as e:
            attempt += 1
            wait = backoff(attempt)
            write_status(state="degraded", last_error=str(e)[:120])
            log(f"server unreachable or refused ({e}); retrying in {int(wait)}s")
            nap(wait)
        except Exception as e:          # a collector or processing error must not kill the service
            attempt += 1
            log(f"error: {type(e).__name__}: {str(e)[:200]}")
            nap(backoff(attempt))


def diagnostics() -> dict:
    cfg = load_config()
    url, cred = load_device()
    st = {}
    try:
        st = json.loads(STATUS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return {"version": AGENT_VERSION, "platform": platform.platform(), "python": platform.python_version(), "server": url or "(not configured)",
            "device_credential_present": bool(cred), "remediation_enabled": capabilities(cfg)["remediation_enabled"],
            "package_managers": capabilities(cfg)["package_managers"], "queued_results": len(list(SPOOL.glob("*.json"))) if SPOOL.exists() else 0,
            "status": st, "config_file": str(CONFIG_FILE)}


def main(argv: list[str]) -> int:
    if hasattr(os, "umask"):
        os.umask(0o077)                                  # state, spool and logs are readable by root only, whatever the caller's umask
    cmd = argv[1] if len(argv) > 1 else "run"
    if cmd == "version":
        print(AGENT_VERSION)
    elif cmd == "diagnostics":
        print(json.dumps(diagnostics(), indent=2))
    elif cmd == "inventory":
        b = build_assessment(load_config())
        print(json.dumps({"kind": b["kind"], "os": b["os"], "packages": len(b["packages"]), "sample": b["packages"][:10]}, indent=2))
    elif cmd == "once":
        cfg = load_config()
        api = Api(cfg)
        try:
            register(api, cfg)
        except ConnectionError as e:                    # the assessment is still collected and queued on this endpoint
            log(f"could not register ({e}); the assessment will be queued")
        print(json.dumps(do_assessment(api, cfg)))
    elif cmd == "run":
        daemon()
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
