#!/usr/bin/env python3
"""NovrSOC network connector (Linux).

Runs inside a customer network. It holds ONE credential issued to it at enrollment, reports its health to NovrSOC on a fixed
interval, and keeps its private network (NetBird) connection up. It performs a FIXED set of local actions and never executes
anything it receives: the only things a server answer can change are the reporting interval (bounded) and a switch to
"revoked", which makes the connector disconnect and remove its credential.

  novrsoc-connector run                 the service (systemd)
  NOVRSOC_TICKET=... novrsoc-connector enroll <https://api-origin>   one-time enrollment (the installer runs this)

Standard library only. Logs are one JSON object per line on stdout (journald). The credential and the one-time overlay key are
never logged, printed or passed on a command line.
"""
import concurrent.futures
import ipaddress
import json
import os
import random
import signal
import socket
import ssl
import re
import subprocess  # nosec B404 - fixed argument lists only, never a shell
import sys
import threading
import time
import urllib.error
import urllib.request

VERSION = "1.1.0"
CONF_DIR = "/etc/novrsoc-connector"
CONF = os.path.join(CONF_DIR, "config.json")
CRED = os.path.join(CONF_DIR, "credential")
API = "/api/v1/private-networks/connector"
NETBIRD = "netbird"
stop = False


def log(level, msg, **kw):
    print(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": level, "msg": msg, **kw}), flush=True)


def post(url, body, headers=None, timeout=15):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": f"novrsoc-connector/{VERSION}", **(headers or {})})
    ctx = ssl.create_default_context()                       # certificate and host name are always verified
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # nosec B310 - https enforced by the caller
        return r.status, json.loads(r.read().decode() or "{}")


def write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def os_name():
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')[:80]
    except OSError:
        pass
    return "linux"


# ---------------------------------------------------------------- enrollment
def enroll(api):
    if not api.startswith("https://"):
        log("error", "the API address must use https"); return 2
    ticket = os.environ.get("NOVRSOC_TICKET", "")
    if not ticket:
        log("error", "NOVRSOC_TICKET is not set"); return 2
    try:
        status, out = post(api + API + "/enroll", {"ticket": ticket, "hostname": socket.gethostname()[:64], "os": os_name(), "version": VERSION})
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("error", {}).get("message", "")
        except Exception:  # noqa: BLE001
            msg = ""
        log("error", "enrollment was refused", status=e.code, reason=msg[:200]); return 1
    except (urllib.error.URLError, OSError) as e:
        log("error", "could not reach NovrSOC", reason=type(e).__name__); return 1
    if status != 201:
        log("error", "unexpected enrollment answer", status=status); return 1
    os.makedirs(CONF_DIR, mode=0o750, exist_ok=True)
    write_secret(CRED, out["credential"])
    write_secret(CONF, json.dumps({"api": api, "heartbeat_seconds": int(out["heartbeat_seconds"]), "connector_id": out["connector_id"]}))
    ov = out["overlay"]
    env = dict(os.environ, NB_SETUP_KEY=ov["setup_key"])    # the one-time key goes through the environment, never argv or disk
    env.pop("NOVRSOC_TICKET", None)
    r = subprocess.run([NETBIRD, "up", "--management-url", ov["management_url"], "--hostname", ov["peer_name"]],  # nosec B603
                       env=env, capture_output=True, timeout=120)
    if r.returncode != 0:
        log("error", "the private network connection could not be started", code=r.returncode); return 1
    log("info", "enrolled", connector_id=out["connector_id"])
    return 0


# ---------------------------------------------------------------- service
def overlay_connected():
    try:
        r = subprocess.run([NETBIRD, "status", "--json"], capture_output=True, timeout=15)  # nosec B603
        d = json.loads(r.stdout.decode() or "{}")
        return bool(d.get("management", {}).get("connected")) and bool(d.get("signal", {}).get("connected"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def teardown():
    """Remote revocation: leave the private network and delete the credential. The unit starts only while the credential exists."""
    try:
        subprocess.run([NETBIRD, "down"], capture_output=True, timeout=30)  # nosec B603
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        os.remove(CRED)
    except OSError:
        pass
    log("warning", "this connector was revoked; it has left the private network and removed its credential")


def lan_probe(verify, approved):
    """ONE TCP connection to the single verification host NovrSOC named, and only if that host is inside a range approved for this
    network (checked here as well as on the server). It sends no data. Returns the report for the next heartbeat, or None."""
    import ipaddress
    try:
        target, port = str(verify["target"]), int(verify["port"])
        addr = ipaddress.ip_address(target)
        if addr.version != 4 or not any(addr in ipaddress.ip_network(a, strict=False) for a in approved) or not 1 <= port <= 65535:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    try:
        with socket.create_connection((target, port), timeout=5):
            return {"target": target, "port": port, "ok": True, "detail": "connected"}
    except OSError as e:
        return {"target": target, "port": port, "ok": False, "detail": type(e).__name__[:60]}


# ---------------------------------------------------------------- discovery (a user-started, bounded task)
# NovrSOC can ask this connector to look at addresses inside ranges approved for THIS network. What it does is fixed: a ping, a plain TCP
# connection to a fixed list of ports with a short banner read, a reverse-DNS lookup and a read of the local ARP table. It never runs
# anything it is sent, never leaves the approved ranges (checked again here), and never sends exploit or credential traffic.
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 10000}
TLS_PORTS = {443, 465, 636, 993, 995, 8443}
SENTINELS = (80, 443, 22, 445, 3389, 135)
WORKERS = 24
MAX_SECONDS = 20 * 60
discovery_state = {"thread": None, "cancel": set()}


def arp_mac(addr):
    try:
        with open("/proc/net/arp") as f:
            for line in f.read().splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == addr and parts[2] != "0x0" and parts[3] != "00:00:00:00:00:00":
                    return parts[3].lower()
    except OSError:
        pass
    return ""


def ping(addr):
    """(alive, ttl, rtt_ms) from one echo request (fixed argument list)."""
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", addr], capture_output=True, timeout=4)  # nosec B603 B607
    except (OSError, subprocess.SubprocessError):
        return False, None, None
    out = r.stdout.decode(errors="replace")
    t = re.search(r"ttl=(\d+)", out, re.I)
    rtt = re.search(r"time[=<]([\d.]+)", out, re.I)
    return r.returncode == 0, int(t.group(1)) if t else None, float(rtt.group(1)) if rtt else None


def grab(addr, port, timeout=1.2):
    """None when the port is closed or filtered; otherwise the (possibly empty) banner. Refused counts as 'host alive' for the caller."""
    try:
        sock = socket.create_connection((addr, port), timeout=timeout)
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return None
    try:
        sock.settimeout(1.5)
        tls = None
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE                   # observation only: the certificate of a LAN host is never trusted for anything
            try:
                sock = ctx.wrap_socket(sock, server_hostname=None)
                tls = sock.version() or "TLS"
            except (ssl.SSLError, OSError):
                return ""
        data = b""
        try:
            if port in HTTP_PORTS or (port in TLS_PORTS and port in (443, 8443)):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + addr.encode() + b"\r\nUser-Agent: novrsoc-discovery\r\n\r\n")
            data = sock.recv(600)
        except OSError:
            pass
        text_ = re.sub(r"[^\x20-\x7e]+", " | ", data.decode("latin-1")).strip(" |")
        if tls:
            text_ = (text_ + " | " if text_ else "") + "TLS " + tls
        return text_[:280]
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe(addr, ports):
    alive, ttl, rtt = ping(addr)
    services = []
    if ports or not alive:
        for p in (SENTINELS if (not alive and ports) else ()):
            r = grab(addr, p, 0.6)
            if r is not None:
                alive = True
                break
        if alive and ports:
            for p in ports:
                r = grab(addr, p)
                if r is not None and r != "refused":
                    services.append({"port": p, "protocol": "tcp", "banner": r})
    if not alive:
        return None
    name = ""
    try:
        name = socket.gethostbyaddr(addr)[0]
    except (OSError, UnicodeError):
        pass
    return {"address": addr, "ttl": ttl, "rtt_ms": rtt, "hostname": name[:253], "mac": arp_mac(addr), "services": services}


def run_discovery(conf, cred, task, approved):
    url = conf["api"] + API + "/discovery/" + task["run_id"] + "/results"
    hdr = {"Authorization": "Bearer " + cred}
    try:
        nets = [ipaddress.ip_network(c, strict=False) for c in task["cidrs"]]
        allowed = [ipaddress.ip_network(a, strict=False) for a in approved]
        ports = [int(p) for p in task.get("ports", [])]
        if len(ports) > 64 or any(not 1 <= p <= 65535 for p in ports):
            raise ValueError("port list")
        if not nets or not all(n.version == 4 and any(n.subnet_of(a) for a in allowed) for n in nets):
            raise ValueError("range is not approved for this network")
        addresses = [str(a) for n in nets for a in (n.hosts() if n.prefixlen <= 30 else n)]
        if len(addresses) > int(task.get("max_addresses", 1024)):
            raise ValueError("too many addresses")
    except (ValueError, TypeError, KeyError) as e:
        log("warning", "discovery refused", reason=str(e)[:80])
        try:
            post(url, {"batch": 1, "addresses_probed": 0, "hosts": [], "final": True, "error": "refused by the connector: " + str(e)[:120]}, hdr)
        except (urllib.error.URLError, OSError, ValueError):
            pass
        return
    log("info", "discovery started", addresses=len(addresses), ports=len(ports))
    started, batch, probed, pending, last = time.time(), 0, 0, [], time.time()
    error = ""

    def flush(final=False):
        nonlocal batch, pending, last
        batch += 1
        _, ack = post(url, {"batch": batch, "addresses_probed": probed, "hosts": pending[:256], "final": final, "error": error}, hdr, timeout=30)
        pending, last = pending[256:], time.time()
        return ack

    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = iter(pool.submit(probe, a, ports) for a in addresses)
        window = []
        try:
            while True:
                while len(window) < WORKERS * 2:
                    f = next(futures, None)
                    if f is None:
                        break
                    window.append(f)
                if not window:
                    break
                done, _ = concurrent.futures.wait(window, return_when=concurrent.futures.FIRST_COMPLETED, timeout=5)
                for f in list(done):
                    window.remove(f)
                    probed += 1
                    try:
                        h = f.result()
                    except Exception:  # noqa: BLE001 - one bad host never stops the run
                        h = None
                    if h:
                        pending.append(h)
                if time.time() - started > MAX_SECONDS:
                    error = "time limit reached"
                if task["run_id"] in discovery_state["cancel"] or error:
                    break
                if len(pending) >= 100 or time.time() - last > 15:
                    ack = flush(final=False)
                    if ack.get("cancelled"):
                        discovery_state["cancel"].add(task["run_id"])
                        break
        except (urllib.error.URLError, OSError, ValueError) as e:
            error = "NovrSOC was unreachable (" + type(e).__name__ + ")"
        for f in window:
            f.cancel()
    try:
        if task["run_id"] in discovery_state["cancel"]:
            return
        while len(pending) > 256:
            flush(final=False)
        flush(final=True)
        log("info", "discovery finished", probed=probed)
    except (urllib.error.URLError, OSError, ValueError) as e:
        log("warning", "discovery result could not be delivered", reason=type(e).__name__)


def beat(conf, cred, seq, state, lan_check=None):
    body = {"sequence": seq, "version": VERSION, "state": state, "advertised_routes": []}
    if lan_check:
        body["lan_check"] = lan_check
    return post(conf["api"] + API + "/heartbeat", body, headers={"Authorization": "Bearer " + cred})


def on_signal(_n, _f):
    global stop
    stop = True


def run():
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        with open(CONF) as f:
            conf = json.load(f)
        with open(CRED) as f:
            cred = f.read().strip()
    except (OSError, ValueError):
        log("error", "this connector is not enrolled"); return 1
    interval = max(15, min(300, int(conf.get("heartbeat_seconds", 60))))
    seq, failures, refused = int(time.time() * 1000), 0, 0     # a restart always continues above any earlier value
    log("info", "started", version=VERSION)
    state = "starting"
    lan = None
    while not stop:
        seq = max(seq + 1, int(time.time() * 1000))
        wait = interval
        try:
            _, out = beat(conf, cred, seq, state, lan)
            lan = None
            failures = refused = 0
            interval = max(15, min(300, int(out.get("interval_seconds", interval))))
            wait = interval
            if out.get("desired_state") == "revoked":
                teardown(); return 0
            state = "connected" if overlay_connected() else "degraded"
            if out.get("verify") and state == "connected":
                lan = lan_probe(out["verify"], out.get("approved_routes") or [])
            discovery_state["cancel"] |= set(out.get("discovery_cancel") or [])
            t = out.get("discovery")
            if t and state == "connected" and not (discovery_state["thread"] and discovery_state["thread"].is_alive()):
                th = threading.Thread(target=run_discovery, args=(conf, cred, t, out.get("approved_routes") or []), daemon=True)
                discovery_state["thread"] = th
                th.start()
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                refused += 1
                log("warning", "the credential was refused", status=e.code, count=refused)
                if refused >= 3:                                 # three in a row: revoked, not a transient proxy fault
                    teardown(); return 0
            elif e.code == 409:
                seq = int(time.time() * 1000) + 1000             # replay guard: continue strictly above the server's value
            else:
                failures += 1
                log("warning", "heartbeat failed", status=e.code)
            wait = min(300, interval * (2 ** min(failures, 4))) if failures else interval
        except (urllib.error.URLError, OSError, ValueError) as e:
            failures += 1
            log("warning", "NovrSOC is unreachable", reason=type(e).__name__, attempt=failures)
            wait = min(300, interval * (2 ** min(failures, 4)))
        deadline = time.time() + wait + random.uniform(0, 3)
        while not stop and time.time() < deadline:
            time.sleep(0.5)
    try:
        seq = max(seq + 1, int(time.time() * 1000))
        beat(conf, cred, seq, "stopping")
    except Exception:  # noqa: BLE001 - best effort on the way out
        pass
    log("info", "stopped")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "run":
        sys.exit(run())
    if cmd == "enroll" and len(sys.argv) == 3:
        sys.exit(enroll(sys.argv[2].rstrip("/")))
    print(__doc__); sys.exit(2)
