"""Package inventory x vulnerability intelligence -> candidate findings (pure logic, no database).

Confidence rules (stated, not implied):
  high    distribution advisory (status 'fixed' with a fix version, or 'affected') for the SAME ecosystem, package and
          distribution: the distributor already accounts for backported fixes.
  medium  an advisory for the same ecosystem and package without a distribution constraint.
  low     a generic upstream range (NVD style) applied to a dpkg/rpm package. Distributions backport fixes without changing the
          upstream version, so this is only a lead: the finding is recorded as UNCONFIRMED and never raises remediation priority.
A package whose version cannot be compared is reported as `uncertain`, never as vulnerable.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.novrvms import versions

DISTRO_ECOSYSTEM = {"dpkg", "rpm"}


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str
    arch: str = ""
    source: str = ""          # source package name where the package manager reports it


@dataclass(frozen=True)
class Advisory:
    cve_id: str
    ecosystem: str
    package_name: str
    distro: str = ""          # "debian:12", "ubuntu:22.04", "rhel:9", "" = any
    status: str = "fixed"     # fixed | affected | not_affected
    introduced: str | None = None
    fixed_version: str | None = None
    last_affected: str | None = None
    source: str = ""
    reference: str = ""
    severity: str = "medium"
    cvss: float | None = None


@dataclass
class Match:
    package: Package
    advisory: Advisory
    confidence: str
    reason: str
    fixed_version: str | None = None


@dataclass
class MatchResult:
    matches: list[Match] = field(default_factory=list)
    uncertain: list[tuple[Package, Advisory, str]] = field(default_factory=list)
    unsupported: list[Package] = field(default_factory=list)


def distro_matches(advisory_distro: str, endpoint_distro: str) -> bool:
    """"rocky:9" applies to an endpoint reporting "rocky:9.3"; "debian:12" only to "debian:12"."""
    if advisory_distro == endpoint_distro:
        return True
    fam, _, ver = advisory_distro.partition(":")
    efam, _, ever = endpoint_distro.partition(":")
    return fam == efam and fam in ("rocky", "almalinux", "rhel", "centos") and "." not in ver and ever.split(".")[0] == ver


def _in_range(adv: Advisory, installed: str, ecosystem: str) -> bool:
    cmp = lambda a, b: versions.compare(ecosystem, a, b)  # noqa: E731
    if adv.introduced and cmp(installed, adv.introduced) < 0:
        return False
    if adv.fixed_version:
        return cmp(installed, adv.fixed_version) < 0
    if adv.last_affected:
        return cmp(installed, adv.last_affected) <= 0
    return adv.status == "affected"


def match(packages: list[Package], advisories: list[Advisory], *, distro: str = "") -> MatchResult:
    """`distro` is the endpoint's own "id:version_id" (e.g. "debian:12"); an advisory pinned to another distribution never applies."""
    out = MatchResult()
    by_name: dict[tuple[str, str], list[Advisory]] = {}
    for a in advisories:
        by_name.setdefault((a.ecosystem, a.package_name.lower()), []).append(a)
    for pkg in packages:
        if pkg.ecosystem not in versions.ECOSYSTEMS:
            out.unsupported.append(pkg)
            continue
        names = {pkg.name.lower()} | ({pkg.source.lower()} if pkg.source else set())
        cands = [a for n in names for a in by_name.get((pkg.ecosystem, n), [])]
        for adv in cands:
            if adv.distro and distro and not distro_matches(adv.distro, distro):
                continue
            if adv.distro and not distro:
                out.uncertain.append((pkg, adv, "the endpoint's distribution is unknown"))
                continue
            if adv.status == "not_affected":
                continue
            try:
                hit = _in_range(adv, pkg.version, pkg.ecosystem)
            except ValueError:
                out.uncertain.append((pkg, adv, "the installed or fixed version could not be compared"))
                continue
            if not hit:
                continue
            if pkg.ecosystem in DISTRO_ECOSYSTEM and adv.distro:
                conf, why = "high", "distribution advisory for this distribution and package"
            elif pkg.ecosystem in DISTRO_ECOSYSTEM and adv.source.startswith("nvd"):
                conf, why = "low", "upstream range only; the distribution may have backported a fix"
            else:
                conf, why = "medium", "advisory for this package without a distribution constraint"
            out.matches.append(Match(pkg, adv, conf, why, adv.fixed_version))
    return out
