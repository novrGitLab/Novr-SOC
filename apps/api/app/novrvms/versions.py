"""Version comparison per packaging ecosystem. Versions are NEVER compared as plain strings.

  dpkg    Debian policy 5.6.12 (epoch:upstream-revision; '~' sorts before everything, even the end)
  rpm     rpmvercmp (epoch:version-release; '~' and '^' handled)
  generic dotted numeric components with optional alphanumeric suffix (Windows programs, language packages)

compare(ecosystem, a, b) returns -1, 0 or 1; raises ValueError for an empty or unusable version so the caller records
an UNCERTAIN match rather than guessing.
"""
from __future__ import annotations

import re

ECOSYSTEMS = ("dpkg", "rpm", "generic")


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1 if i < len(a) and not a[i].isdigit() else 0
            j += 1 if j < len(b) and not b[j].isdigit() else 0
            _ = first_diff
        ni = nj = 0
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        ni = int(a[si:i] or 0)
        nj = int(b[sj:j] or 0)
        if ni != nj:
            return -1 if ni < nj else 1
    return 0


def _split_dpkg(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isdigit():
            raise ValueError("bad epoch")
        epoch = int(e)
    rev = "0"
    if "-" in v:
        v, rev = v.rsplit("-", 1)
    return epoch, v, rev


def _dpkg(a: str, b: str) -> int:
    ea, ua, ra = _split_dpkg(a)
    eb, ub, rb = _split_dpkg(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


def _rpm_split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isdigit():
            raise ValueError("bad epoch")
        epoch = int(e)
    rel = ""
    if "-" in v:
        v, rel = v.rsplit("-", 1)
    return epoch, v, rel


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if not (i < len(a) and a[i] == "~"):
                return 1
            if not (j < len(b) and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if not (a[i] == "^"):
                return 1
            if not (b[j] == "^"):
                return -1
            i += 1
            j += 1
            continue
        if i >= len(a) or j >= len(b):
            break
        si, sj = i, j
        if a[i].isdigit():
            while i < len(a) and a[i].isdigit():
                i += 1
            while j < len(b) and b[j].isdigit():
                j += 1
            numeric = True
        else:
            while i < len(a) and a[i].isalpha():
                i += 1
            while j < len(b) and b[j].isalpha():
                j += 1
            numeric = False
        x, y = a[si:i], b[sj:j]
        if not y:
            return 1 if numeric else -1
        if numeric:
            x, y = x.lstrip("0"), y.lstrip("0")
            if len(x) != len(y):
                return -1 if len(x) < len(y) else 1
        if x != y:
            return -1 if x < y else 1
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _rpm(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _rpmvercmp(va, vb) or (_rpmvercmp(ra, rb) if ra and rb else 0)


_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def _generic(a: str, b: str) -> int:
    ta, tb = _TOKEN.findall(a), _TOKEN.findall(b)
    if not ta or not tb:
        raise ValueError("unusable version")
    for x, y in zip(ta, tb):
        if x.isdigit() and y.isdigit():
            if int(x) != int(y):
                return -1 if int(x) < int(y) else 1
        elif x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1      # a number outranks a pre-release word (1.0 > 1.0rc1 handled by length below)
        elif x.lower() != y.lower():
            return -1 if x.lower() < y.lower() else 1
    if len(ta) == len(tb):
        return 0
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    rest = longer[min(len(ta), len(tb)):]
    # extra numeric component (1.2.0 vs 1.2): equal when all zero, otherwise newer; an extra word is a pre-release: older
    if rest[0].isdigit():
        return sign if any(int(t) for t in rest if t.isdigit()) else 0
    return -sign


def compare(ecosystem: str, a: str, b: str) -> int:
    a, b = (a or "").strip(), (b or "").strip()
    if not a or not b:
        raise ValueError("empty version")
    if ecosystem == "dpkg":
        return _dpkg(a, b)
    if ecosystem == "rpm":
        return _rpm(a, b)
    if ecosystem == "generic":
        return _generic(a, b)
    raise ValueError(f"unsupported ecosystem {ecosystem}")
