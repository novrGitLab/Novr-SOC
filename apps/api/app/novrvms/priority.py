"""Remediation priority, kept SEPARATE from severity.

Severity is a property of the vulnerability (CVSS band). Priority is what to do first on THIS asset, from evidence we hold:
CVSS, KEV (known exploited), EPSS, the asset's criticality and whether a fix exists. Signals that are not available (for
example unknown exposure) are not invented: they contribute nothing and are listed in `missing`.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Priority:
    label: str            # P1..P4
    score: int            # 0..100
    factors: list[str]
    missing: list[str]


def severity_from_cvss(cvss: float | None, fallback: str = "medium") -> str:
    if cvss is None:
        return fallback
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low" if cvss > 0 else "info"


def prioritise(*, cvss: float | None, kev: bool, epss: float | None, asset_criticality: str | None, fix_available: bool,
               confidence: str, exposure: str | None = None) -> Priority:
    factors: list[str] = []
    missing: list[str] = []
    score = round((cvss or 0) * 6)                      # up to 60
    if cvss is None:
        missing.append("cvss")
    else:
        factors.append(f"cvss {cvss}")
    if kev:
        score += 25
        factors.append("known exploited (CISA KEV)")
    if epss is None:
        missing.append("epss")
    elif epss >= 0.1:
        score += 10 if epss >= 0.5 else 5
        factors.append(f"epss {epss:.2f}")
    if exposure == "internet_facing":
        score += 8
        factors.append("internet-facing asset")
    elif exposure in (None, "", "unknown"):
        missing.append("internet_exposure")
    crit = (asset_criticality or "").lower()
    if crit in ("critical", "high"):
        score += 10 if crit == "critical" else 6
        factors.append(f"asset criticality {crit}")
    elif not crit:
        missing.append("asset_criticality")
    if fix_available:
        factors.append("a fix is available")
    score = max(0, min(100, score))
    if confidence == "low":                             # an unconfirmed lead never outranks a confirmed finding
        score = min(score, 39)
        factors.append("unconfirmed (upstream range only)")
    label = "P1" if score >= 80 else "P2" if score >= 60 else "P3" if score >= 40 else "P4"
    return Priority(label, score, factors, missing)
