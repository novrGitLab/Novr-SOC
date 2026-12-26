"""The six VLM scan profiles and the plan a request resolves to. Pure functions: no database, no network.

A profile is a recipe of stages. A stage is one engine doing one job:
  nmap        network discovery and service identification (activity `ports`), scope-bound, TCP connect only
  subfinder + dnsx + httpx  external attack-surface discovery for domains (activity `discovery`)
  greenbone   vulnerability assessment, unauthenticated or authenticated (activity `vuln_openvas`): the vulnerability authority
  wazuh       endpoint intelligence: the agents' own vulnerability inventory, read from the Wazuh snapshot (no network traffic)
  nuclei      web template checks (activity `vuln_nuclei`): audited and not retained, see the Nuclei audit decision; always skipped

Discovery engines never decide authorization. A plan only names which stages a request would run and why a stage is skipped.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

PROFILE_KEYS = ("quick_discovery", "network_assessment", "authenticated_assessment", "deep_assessment",
                "endpoint_intelligence", "full_assessment")
# The Greenbone scan configuration each profile asks for (worker.GVM_CONFIG_IDS): discovery / standard (Full and fast) / full (Full and very deep).
GREENBONE_PROFILE = {"quick_discovery": "discovery", "network_assessment": "standard", "authenticated_assessment": "standard",
                     "deep_assessment": "full", "full_assessment": "full"}

LABELS = {
    "quick_discovery": ("A. Quick discovery", "Find what is alive and what it exposes. No vulnerability checks run.", False, True),
    "network_assessment": ("B. Network assessment", "Discovery, then an unauthenticated Greenbone vulnerability assessment of what answered.", False, True),
    "authenticated_assessment": ("C. Authenticated assessment", "A credentialed Greenbone assessment: patch and configuration level findings that a network probe cannot see.", True, True),
    "deep_assessment": ("D. Deep assessment", "Discovery and the deepest Greenbone scan configuration. Slow; for planned windows.", False, True),
    "endpoint_intelligence": ("E. Endpoint intelligence", "Read the vulnerability inventory the Wazuh agents already report. Nothing is sent to the network.", False, False),
    "full_assessment": ("F. Full assessment", "Discovery, a deep Greenbone assessment (credentialed when credentials are supplied) and the Wazuh endpoint intelligence, correlated into one finding set.", False, True),
}


@dataclass(frozen=True)
class Capabilities:
    discovery_engines: bool          # NOVRSOC_VLM_DISCOVERY: nmap, subfinder, dnsx, httpx are enabled
    nuclei: bool                     # NOVRSOC_VLM_NUCLEI
    wazuh_live: bool                 # a live Wazuh connector exists for the organization
    greenbone: bool = True


@dataclass
class Stage:
    key: str
    engine: str
    activity: str
    state: str = "planned"           # planned | skipped
    reason: str = ""
    profile: str | None = None       # the Greenbone configuration for a vuln_openvas stage
    targets: list[str] = field(default_factory=list)
    depends_on: str | None = None    # a stage that must finish first (its output becomes this stage's targets)

    def as_dict(self) -> dict:
        return {"key": self.key, "engine": self.engine, "activity": self.activity, "state": self.state, "reason": self.reason,
                "profile": self.profile, "targets": self.targets, "depends_on": self.depends_on}


def target_kind(t: str) -> str:
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if "/" in t:
        try:
            ipaddress.ip_network(t, strict=False)
            return "cidr"
        except ValueError:
            pass
    return "domain"


def _split(targets: list[str]) -> tuple[list[str], list[str]]:
    nets = [t for t in targets if target_kind(t) in ("ip", "cidr")]
    names = [t for t in targets if target_kind(t) == "domain"]
    return nets, names


def catalog(caps: Capabilities) -> list[dict]:
    """The profiles with their stage templates and whether this installation can run them."""
    out = []
    for key in PROFILE_KEYS:
        label, summary, needs_cred, traffic = LABELS[key]
        stages = _template(key, caps)
        problem = ""
        if key == "endpoint_intelligence" and not caps.wazuh_live:
            problem = "No live Wazuh connector is configured for this installation."
        if key in ("quick_discovery",) and not (caps.discovery_engines or caps.greenbone):
            problem = "No discovery engine is available."
        out.append({"key": key, "label": label, "summary": summary, "needs_credential": needs_cred, "sends_network_traffic": traffic,
                    "stages": [{"key": s.key, "engine": s.engine, "activity": s.activity, "purpose": s.reason} for s in stages],
                    "available": not problem, "unavailable_reason": problem})
    return out


def _template(key: str, caps: Capabilities) -> list[Stage]:
    s: list[Stage] = []
    if key in ("quick_discovery", "network_assessment", "deep_assessment", "full_assessment"):
        s.append(Stage("discover_network", "nmap", "ports", profile=GREENBONE_PROFILE.get(key, "standard"),
                       reason="Find live hosts and identify their services (TCP connect)"))
        s.append(Stage("discover_external", "subfinder", "discovery", reason="Find subdomains, resolve them and probe web services (subfinder, dnsx, httpx)"))
    if key == "quick_discovery" and not caps.discovery_engines:
        s.append(Stage("greenbone_discovery", "greenbone", "vuln_openvas", profile="discovery", reason="Greenbone host, port and service discovery"))
    if key in ("network_assessment", "authenticated_assessment", "deep_assessment", "full_assessment"):
        s.append(Stage("assess", "greenbone", "vuln_openvas", profile=GREENBONE_PROFILE[key],
                       reason="Greenbone vulnerability assessment" + (" with the supplied credentials" if key in ("authenticated_assessment", "full_assessment") else ""),
                       depends_on="discover_network" if key != "authenticated_assessment" and caps.discovery_engines else None))
    if key in ("endpoint_intelligence", "full_assessment"):
        s.append(Stage("endpoint", "wazuh", "wazuh_snapshot", reason="Wazuh agent vulnerability inventory (no network traffic)"))
    if key in ("deep_assessment", "full_assessment"):
        s.append(Stage("web_checks", "nuclei", "vuln_nuclei", reason="Web template checks (only when enabled by the platform owner)"))
    return s


def resolve(profile: str, targets: list[str], credential_ids: list, caps: Capabilities, activities_allowed: set[str]) -> dict:
    """Resolve a request to its stages, blockers and warnings. `activities_allowed` are the activities the scope permits."""
    blockers: list[str] = []
    warnings: list[str] = []
    if profile not in PROFILE_KEYS:
        return {"stages": [], "blockers": ["Unknown scan profile"], "warnings": [], "runnable": False}
    nets, names = _split(targets)
    stages = _template(profile, caps)
    resolved: list[Stage] = []
    for st in stages:
        st.targets = []
        if st.activity == "ports":
            if not nets:
                st.state, st.reason = "skipped", "No IP address or range among the targets"
            elif not caps.discovery_engines:
                st.state, st.reason = "skipped", "The Nmap discovery engine is not enabled in this installation; Greenbone performs host discovery"
            elif "ports" not in activities_allowed:
                st.state, st.reason = "skipped", "The scope does not allow network discovery (ports)"
            else:
                st.targets = nets
        elif st.activity == "discovery":
            if not names:
                st.state, st.reason = "skipped", "No domain among the targets"
            elif not caps.discovery_engines:
                st.state, st.reason = "skipped", "The external discovery engines are not enabled in this installation"
            elif "discovery" not in activities_allowed:
                st.state, st.reason = "skipped", "The scope does not allow external discovery"
            else:
                st.targets = names
        elif st.activity == "vuln_openvas":
            if "vuln_openvas" not in activities_allowed:
                st.state, st.reason = "skipped", "The scope does not allow vulnerability scanning"
                blockers.append("The scope does not allow vulnerability scanning (vuln_openvas)")
            else:
                has_range = any(target_kind(t) == "cidr" for t in targets)
                st.targets = [t for t in targets if target_kind(t) != "cidr"]     # listed hosts and names are scanned as listed
                chained = bool(st.depends_on) and caps.discovery_engines and "ports" in activities_allowed
                if has_range and chained:
                    st.state, st.reason = "waiting", "Starts when discovery has registered the hosts it found inside the range"
                elif has_range:
                    blockers.append("A vulnerability assessment needs individual hosts, not a range: enable discovery or list the hosts")
                    st.depends_on = None
                else:
                    st.depends_on = None
        elif st.activity == "vuln_nuclei":
            if not caps.nuclei:
                st.state, st.reason = "skipped", "Nuclei is not retained: it showed no coverage Greenbone does not already provide (see the Nuclei audit decision)"
            elif not names:
                st.state, st.reason = "skipped", "Nuclei checks web targets by name only"
            else:
                st.targets = names
        elif st.activity == "wazuh_snapshot":
            if not caps.wazuh_live:
                st.state, st.reason = "skipped", "No live Wazuh connector is configured"
        resolved.append(st)
    if profile in ("authenticated_assessment",) and not credential_ids:
        blockers.append("An authenticated assessment needs at least one vault credential bound to the scope")
    if profile == "full_assessment" and not credential_ids:
        warnings.append("No credential supplied: the Greenbone stage will be unauthenticated")
    if profile not in ("authenticated_assessment", "full_assessment") and credential_ids:
        warnings.append("Credentials are only used by the authenticated and full profiles; they are ignored for this profile")
    if profile == "endpoint_intelligence" and targets:
        warnings.append("Endpoint intelligence reads the Wazuh snapshot: the targets only filter which endpoints are reported")
    runnable_stages = [s for s in resolved if s.state != "skipped" and s.activity != "wazuh_snapshot"]
    if not runnable_stages and profile != "endpoint_intelligence":
        blockers.append("Nothing in this profile can run for these targets with the engines enabled")
    return {"stages": resolved, "blockers": blockers, "warnings": warnings, "runnable": not blockers}
