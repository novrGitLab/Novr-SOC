"""The two layers of a finding. Pure functions over facts already stored: nothing here is generated, guessed or inferred beyond them.

human      what it is, why it matters HERE, what to do. Every sentence is built from a stored fact (the exploitation class, the asset's
           exposure and criticality, the number of sources, the scanner's own solution text). A fact that is not stored is not stated.
technical  check ids, CVEs, port, the sources, the detection state and the evidence.
"""
from __future__ import annotations

_URGENCY = {"P1": "Act now: within 2 days", "P2": "This week: within 7 days", "P3": "This month: within 30 days", "P4": "Routine: within 90 days"}


def why_it_matters(*, risk: dict, severity: str, asset_name: str, sources: list[str]) -> str:
    parts = []
    x = risk["exploitability"]
    if x == "exploited_in_the_wild":
        parts.append("It is listed by CISA as exploited in the wild, so attackers are already using it.")
    elif x == "no_known_exploit":
        parts.append("No exploitation of it is recorded in the CISA known-exploited catalog.")
    if risk.get("epss") is not None and risk["epss"] >= 0.1:
        parts.append(f"Its EPSS score of {risk['epss']:.2f} puts it among the vulnerabilities most likely to be exploited in the next 30 days.")
    if risk["exposure"] == "internet_facing":
        parts.append(f"{asset_name or 'The asset'} is reachable from the internet.")
    if risk["asset_criticality"] in ("critical", "high"):
        parts.append(f"The asset is recorded as {risk['asset_criticality']} criticality.")
    if len(sources) >= 2:
        parts.append(f"{len(sources)} independent sources ({', '.join(sources)}) report it.")
    if not parts:
        parts.append(f"It is a {severity}-severity finding; no exploitation, exposure or criticality information raises or lowers it.")
    return " ".join(parts)[:1200]


def what_to_do(*, solution: str, source: str, title: str) -> str:
    if solution.strip():
        return solution.strip()[:1200]
    if source == "wazuh_agent":
        return "Update the affected package on this endpoint to a version that fixes the CVE, then let the agent report again; the finding closes only after the agent stops reporting it."
    return "The scanner supplied no fix text for this finding. Review the technical detail and the vendor advisory for the CVE, apply the fix, then request a retest."


def urgency(priority: str, overdue: bool) -> str:
    return (_URGENCY.get(priority, "") + (" (overdue)" if overdue else ""))[:200]
