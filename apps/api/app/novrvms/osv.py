"""Convert OSV records (https://ossf.github.io/osv-schema/) for Debian, Ubuntu, Rocky Linux and AlmaLinux into advisory items.

Only these distributions are mapped because their OSV package versions are the distribution's own package versions (the thing the endpoint
reports), which is what makes a match authoritative. Records for other ecosystems are counted as skipped, never guessed.
"""
from __future__ import annotations

import re

_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
_DISTROS = {"Debian": ("dpkg", "debian"), "Ubuntu": ("dpkg", "ubuntu"), "Rocky Linux": ("rpm", "rocky"), "AlmaLinux": ("rpm", "almalinux")}


def _distro(osv_ecosystem: str) -> tuple[str, str] | None:
    head, _, rest = osv_ecosystem.partition(":")
    if head not in _DISTROS or not rest:
        return None
    ver = rest.split(":")[0]
    eco, fam = _DISTROS[head]
    return eco, f"{fam}:{ver}"


def parse(records: list[dict]) -> tuple[list[dict], int]:
    """-> (advisory items, skipped record count)."""
    items: list[dict] = []
    skipped = 0
    for rec in records:
        cves = [a for a in (rec.get("aliases") or []) + [rec.get("id", "")] if _CVE.match(a)]
        if not cves:
            skipped += 1
            continue
        sev = "medium"
        ref = next((r.get("url", "") for r in rec.get("references", []) if r.get("type") in ("ADVISORY", "WEB")), "")[:500]
        made = False
        for aff in rec.get("affected", []):
            pkg = aff.get("package") or {}
            d = _distro(pkg.get("ecosystem", ""))
            if d is None or not pkg.get("name"):
                continue
            eco, distro = d
            for rng in aff.get("ranges", []):
                if rng.get("type") != "ECOSYSTEM":
                    continue
                intro = None
                for ev in rng.get("events", []):
                    if "introduced" in ev:
                        intro = None if ev["introduced"] in ("0", "") else ev["introduced"]
                    elif "fixed" in ev:
                        for cve in cves:
                            items.append({"cve_id": cve, "ecosystem": eco, "package_name": pkg["name"], "distro": distro, "status": "fixed", "introduced": intro,
                                          "fixed_version": ev["fixed"], "severity": sev, "reference": ref, "summary": (rec.get("summary") or "")[:1000]})
                        made = True
                    elif "last_affected" in ev:
                        for cve in cves:
                            items.append({"cve_id": cve, "ecosystem": eco, "package_name": pkg["name"], "distro": distro, "status": "affected", "introduced": intro,
                                          "last_affected": ev["last_affected"], "severity": sev, "reference": ref, "summary": (rec.get("summary") or "")[:1000]})
                        made = True
        if not made:
            skipped += 1
    return items, skipped
