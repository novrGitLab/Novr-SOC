"""Explainable risk prioritization, formula 2.0. Pure functions.

The score is the scanner's own severity (CVSS when present) plus named, bounded adjustments. Every adjustment is a
`RiskFactor` with its source, so the number can always be explained and nothing is hidden in a weight. A factor whose input
is unknown contributes nothing and is listed under `missing`: unknown never counts as safe or as dangerous.

  base            CVSS v3 x 10, else the severity's score (critical 95, high 75, medium 50, low 25, info 5)
  exploited       the CVE is in CISA KEV (known exploited in the wild)                                +15
  epss            FIRST EPSS probability of exploitation in 30 days: >= 0.50 +10, >= 0.10 +5
  exposure        the asset is internet-facing                                                         +10
  criticality     the asset's recorded business criticality: critical +10, high +5, low -5
  corroboration   two or more independent sources report the same vulnerability                       +5
  authenticated   a credentialed scan confirmed it                                                     +5

Priority bands are those of formula 1.0 (P1 >= 90, P2 >= 70, P3 >= 40, else P4) so stored remediation due dates keep their meaning.
"""
from __future__ import annotations

FORMULA = "2.0"
SEVERITY_SCORE = {"critical": 95, "high": 75, "medium": 50, "low": 25, "info": 5}


def exploitability_class(cves: list[str], kev: bool, intel_known: bool) -> str:
    """exploited_in_the_wild only from CISA KEV; no_known_exploit only when intelligence exists for the CVE and it is not in KEV;
    unknown otherwise. No public-exploit class is derived: no exploit database is connected."""
    if kev:
        return "exploited_in_the_wild"
    if cves and intel_known:
        return "no_known_exploit"
    return "unknown"


def priority_of(score: int) -> str:
    return "P1" if score >= 90 else "P2" if score >= 70 else "P3" if score >= 40 else "P4"


def explain(*, severity: str, cvss: float | None, epss: float | None, kev: bool, exposure: str, criticality: str,
            sources: int, authenticated: bool, cves: list[str], intel_known: bool) -> dict:
    base = max(0, min(100, round(cvss * 10) if cvss is not None else SEVERITY_SCORE.get(severity, 25)))
    factors: list[dict] = []
    missing: list[str] = []

    def add(key: str, label: str, value: str, points: int, source: str, note: str = "") -> None:
        factors.append({"key": key, "label": label, "value": value, "points": points, "source": source, "note": note})

    if kev:
        add("exploited", "Known exploited in the wild", "CISA KEV", 15, "CISA KEV catalog",
            "Exploitation has been observed; remediation should not wait for the normal cycle.")
    elif cves and not intel_known:
        missing.append("No CVE intelligence yet for this finding's CVEs (KEV and EPSS unknown)")
    if epss is not None:
        pts = 10 if epss >= 0.5 else 5 if epss >= 0.1 else 0
        if pts:
            add("epss", "Likelihood of exploitation (EPSS)", f"{epss:.2f}", pts, "FIRST EPSS", "Probability of exploitation activity in the next 30 days.")
    elif cves and intel_known:
        missing.append("EPSS not available for these CVEs")
    if exposure == "internet_facing":
        add("exposure", "Internet-facing asset", "internet_facing", 10, "Asset inventory", "Reachable by anyone on the internet.")
    elif exposure == "unknown":
        missing.append("The asset's exposure is not recorded")
    if criticality in ("critical", "high", "low"):
        add("criticality", "Asset business criticality", criticality, {"critical": 10, "high": 5, "low": -5}[criticality], "Asset inventory")
    if sources >= 2:
        add("corroboration", "Reported by independent sources", f"{sources} sources", 5, "Finding correlation",
            "More than one scanner or agent reports the same vulnerability on the same asset.")
    if authenticated:
        add("authenticated", "Confirmed by a credentialed scan", "authenticated", 5, "Greenbone (authenticated)",
            "The vulnerable component was verified from inside the host, not inferred from a banner.")
    score = max(0, min(100, base + sum(f["points"] for f in factors)))
    return {"score": score, "priority": priority_of(score), "formula_version": FORMULA, "base": base, "factors": factors,
            "cvss": cvss, "epss": epss, "kev": kev, "asset_criticality": criticality or "medium", "exposure": exposure or "unknown",
            "exploitability": exploitability_class(cves, kev, intel_known), "missing": missing}
