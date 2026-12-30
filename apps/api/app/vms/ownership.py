"""Ownership / control verification of public scan targets.

Two proofs, both carrying a per-organization random token:
  * DNS TXT   `_novrsoc-challenge.<domain>` = `novrsoc-verification=<token>`   (domains)
  * HTTP file `http://<host>/.well-known/novrsoc-verification.txt` containing the token (domains and single IP addresses)

The checker never trusts the target: the name is resolved first and EVERY address must be a public one (never loopback, private, link-local, reserved), the
connection goes to that address (so a second DNS answer cannot redirect it), redirects are not followed, the response is capped, and the port is fixed.
A verified claim is bound to the organization and the exact value (a verified domain also covers its subdomains), is valid for VALID_DAYS, and can be
invalidated; invalidating it expires every scope derived from it. Lookups are injectable so tests never touch the network.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import struct
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.vms import policy as vpolicy

VALID_DAYS = 90
LABEL = "_novrsoc-challenge"
WELL_KNOWN = "/.well-known/novrsoc-verification.txt"
PREFIX = "novrsoc-verification="
MAX_BODY = 512
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class OwnershipError(Exception):
    def __init__(self, code: str, message: str, status: int = 422):
        super().__init__(message)
        self.code, self.status = code, status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalize(kind: str, value: str) -> str:
    v = value.strip().lower().rstrip(".")
    if kind == "ip":
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            raise OwnershipError("invalid_target", "Not a valid IP address.") from None
        if not a.is_global:
            raise OwnershipError("not_public", "Only public addresses are verified here. Private ranges are covered by the scanning agreement.")
        return a.compressed
    try:
        ipaddress.ip_address(v)
        raise OwnershipError("invalid_target", "Give a domain name, not an address, for a domain.")
    except ValueError:
        pass
    if not DOMAIN.match(v) or vpolicy.production_scope_problem("domain", v):
        raise OwnershipError("invalid_target", "Not a valid fully qualified domain name.")
    return v


def instructions(kind: str, value: str, method: str, token: str) -> list[str]:
    if method == "dns_txt":
        return [f"Create a DNS TXT record named {LABEL}.{value}", f"with the value {PREFIX}{token}", "Then choose Verify. DNS changes can take a few minutes."]
    return [f"Publish a plain-text file at http://{value}{WELL_KNOWN}", f"whose content is exactly {token}", "It must be reachable over HTTP on port 80 without a redirect. Then choose Verify."]


# ---------------------------------------------------------------- the two checks (injectable)
def public_addresses(host: str, resolve=socket.getaddrinfo) -> list[str]:
    """Every address of `host`; refuses the whole name if ANY address is not public (defence against DNS answers that point inward)."""
    try:
        a = ipaddress.ip_address(host)
        addrs = [a]
    except ValueError:
        try:
            addrs = sorted({ipaddress.ip_address(i[4][0]) for i in resolve(host, 80, type=socket.SOCK_STREAM)}, key=str)
        except OSError:
            raise OwnershipError("unresolvable", "The name does not resolve.") from None
    if not addrs or any(not x.is_global for x in addrs):
        raise OwnershipError("not_public", "The target resolves to a non-public address and cannot be checked.")
    return [str(x) for x in addrs]


def http_fetch(host: str, resolve=socket.getaddrinfo) -> str:
    addr = public_addresses(host, resolve)[0]
    url = f"http://[{addr}]{WELL_KNOWN}" if ":" in addr else f"http://{addr}{WELL_KNOWN}"
    with httpx.Client(timeout=5, follow_redirects=False, headers={"Host": host, "User-Agent": "NovrSOC-ownership-check/1"}) as c, c.stream("GET", url) as r:
        if r.status_code != 200:
            raise OwnershipError("not_found", f"The file was not served (HTTP {r.status_code}).")
        body = b""
        for chunk in r.iter_bytes(256):
            body += chunk
            if len(body) > MAX_BODY:
                raise OwnershipError("too_large", "The file is larger than expected.")
        return body.decode("utf-8", "replace")


def dns_txt(name: str, server: str = "1.1.1.1", timeout: float = 4.0) -> list[str]:
    """A minimal TXT query over UDP (no extra dependency). Returns the TXT strings of `name`."""
    qid = secrets.randbits(16)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", 16, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(4096)
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
        raise OwnershipError("dns_error", "Unexpected DNS answer.")
    an = struct.unpack(">H", data[6:8])[0]
    i = 12
    while data[i] != 0:                                         # skip the question name
        i += data[i] + 1
    i += 5
    out: list[str] = []
    for _ in range(an):
        if data[i] & 0xC0:                                      # skip the owner name: a pointer, or labels ending in 0
            i += 2
        else:
            while data[i] != 0:
                i += data[i] + 1
            i += 1
        typ, _cls, _ttl, ln = struct.unpack(">HHIH", data[i:i + 10])
        i += 10
        if typ == 16:
            j, end, txt = i, i + ln, ""
            while j < end:
                txt += data[j + 1:j + 1 + data[j]].decode("utf-8", "replace")
                j += 1 + data[j]
            out.append(txt)
        i += ln
    return out


LOOKUPS = {"dns": dns_txt, "http": http_fetch}                   # replaced in tests


def check(kind: str, value: str, method: str, token: str) -> str | None:
    """None when the proof is present, else a short reason."""
    try:
        if method == "dns_txt":
            ok = any(r.strip() == PREFIX + token for r in LOOKUPS["dns"](f"{LABEL}.{value}"))
            return None if ok else "The TXT record was not found or does not carry this organization's token."
        body = LOOKUPS["http"](value)
        return None if body.strip() == token else "The file does not contain this organization's token."
    except OwnershipError as e:
        return str(e)
    except (OSError, httpx.HTTPError, ValueError, IndexError, struct.error):
        return "The check could not be completed (network error). Try again."


# ---------------------------------------------------------------- persistence
def create(conn: Connection, user_id, kind: str, value: str, method: str):
    value = normalize(kind, value)
    if kind == "ip" and method != "http_file":
        raise OwnershipError("method_not_supported", "An IP address can only be verified with the HTTP file.")
    return conn.execute(text("""
        INSERT INTO novrsoc.vms_ownership (org_id, kind, value, method, token, created_by) VALUES (novrsoc.app_org(), :k, :v, :m, :t, :u)
        ON CONFLICT (org_id, kind, value) DO UPDATE SET method = EXCLUDED.method,
            token = CASE WHEN novrsoc.vms_ownership.status = 'verified' AND novrsoc.vms_ownership.method = EXCLUDED.method THEN novrsoc.vms_ownership.token ELSE EXCLUDED.token END,
            status = CASE WHEN novrsoc.vms_ownership.status = 'verified' AND novrsoc.vms_ownership.method = EXCLUDED.method THEN 'verified' ELSE 'pending' END,
            invalidated_at = NULL, invalidated_reason = ''
        RETURNING *"""), {"k": kind, "v": value, "m": method, "t": secrets.token_hex(16), "u": user_id}).one()


def verify(conn: Connection, ownership_id) -> tuple[object, bool]:
    r = conn.execute(text("SELECT * FROM novrsoc.vms_ownership WHERE id = :i FOR UPDATE"), {"i": ownership_id}).first()
    if r is None:
        raise OwnershipError("not_found", "Verification not found.", 404)
    why = check(r.kind, r.value, r.method, r.token)
    if why is None:
        row = conn.execute(text("""UPDATE novrsoc.vms_ownership SET status = 'verified', verified_at = now(), valid_until = now() + make_interval(days => :d), last_checked_at = now(),
                                          last_failure = '', invalidated_at = NULL, invalidated_reason = '' WHERE id = :i RETURNING *"""), {"d": VALID_DAYS, "i": ownership_id}).one()
        return row, True
    lost = r.status == "verified"
    if lost:                                                      # control was lost: the claim and everything derived from it end now
        invalidate(conn, ownership_id, "re-check failed: " + why[:200])
    row = conn.execute(text("UPDATE novrsoc.vms_ownership SET last_checked_at = now(), last_failure = :w, status = CASE WHEN status IN ('verified', 'invalidated') THEN status ELSE 'failed' END WHERE id = :i RETURNING *"),
                       {"w": why[:300], "i": ownership_id}).one()
    return row, False


def invalidate(conn: Connection, ownership_id, reason: str) -> int:
    """Ends the claim and expires every scope derived from it. Returns how many scopes were expired."""
    conn.execute(text("UPDATE novrsoc.vms_ownership SET status = 'invalidated', invalidated_at = now(), invalidated_reason = :r, valid_until = now() WHERE id = :i"),
                 {"r": reason[:300], "i": ownership_id})
    return conn.execute(text("UPDATE novrsoc.vms_scopes SET valid_until = now() WHERE ownership_id = :i AND valid_until > now()"), {"i": ownership_id}).rowcount


def covering(conn: Connection, ownership_id, kind: str, value: str):
    """The verified, unexpired claim if it covers the target: the same value, or a subdomain of a verified domain. Else None."""
    r = conn.execute(text("SELECT * FROM novrsoc.vms_ownership WHERE id = :i AND status = 'verified' AND valid_until > now()"), {"i": ownership_id}).first()
    if r is None:
        return None
    v = value.strip().lower().rstrip(".")
    if kind == "ip":
        return r if r.kind == "ip" and r.value == v else None
    host = v.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    return r if r.kind == "domain" and (host == r.value or host.endswith("." + r.value)) else None
