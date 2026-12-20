"""NovrVMS pure logic: version comparison per ecosystem, matching confidence and backports, priority vs severity, OSV normalisation."""
import pytest

from app.novrvms import matching, osv, priority, versions
from app.novrvms.matching import Advisory, Package


@pytest.mark.parametrize("eco,a,b,want", [
    ("dpkg", "1.0~rc1", "1.0", -1), ("dpkg", "1:1.0", "2.0", 1), ("dpkg", "1.10", "1.9", 1), ("dpkg", "3.0.9-1", "3.0.11-1~deb12u2", -1),
    ("dpkg", "2.36-9+deb12u1", "2.36-9+deb12u4", -1), ("dpkg", "1.2.3-1ubuntu1", "1.2.3-1ubuntu1", 0), ("dpkg", "1.0-1", "1.0", 1),
    ("dpkg", "1.0+dfsg-1", "1.0-1", 1), ("dpkg", "7.88.1-10+deb12u5", "7.88.1-10+deb12u12", -1),
    ("rpm", "1.0-1.el9", "1.0-2.el9", -1), ("rpm", "1.10", "1.9", 1), ("rpm", "1.0~rc1", "1.0", -1), ("rpm", "0:3.0.7-1.el9", "3.0.7-2.el9", -1),
    ("rpm", "1:1.0-1", "2.0-1", 1), ("rpm", "1.0^git1", "1.0", 1),
    ("generic", "1.2.0", "1.2", 0), ("generic", "10.0", "9.9", 1), ("generic", "1.0rc1", "1.0", -1), ("generic", "2.4.57", "2.4.58", -1)])
def test_version_comparison_is_ecosystem_aware(eco, a, b, want):
    assert versions.compare(eco, a, b) == want
    assert versions.compare(eco, b, a) == -want


def test_unusable_versions_raise_instead_of_guessing():
    for eco, a, b in [("dpkg", "", "1.0"), ("generic", "!!!", "1.0"), ("zip", "1", "2"), ("dpkg", "x:1", "1")]:
        with pytest.raises(ValueError):
            versions.compare(eco, a, b)


def adv(**kw):
    base = dict(cve_id="CVE-2024-0001", ecosystem="dpkg", package_name="openssl", distro="debian:12", status="fixed", fixed_version="3.0.11-1~deb12u2",
                source="osv", severity="high")
    base.update(kw)
    return Advisory(**base)


def test_distribution_advisory_is_a_high_confidence_match_only_below_the_fixed_version():
    r = matching.match([Package("openssl", "3.0.9-1", "dpkg")], [adv()], distro="debian:12")
    assert [(m.confidence, m.fixed_version) for m in r.matches] == [("high", "3.0.11-1~deb12u2")]
    # a backported fix has a higher distribution revision: not vulnerable even though the upstream version is "old"
    assert matching.match([Package("openssl", "3.0.11-1~deb12u2", "dpkg")], [adv()], distro="debian:12").matches == []
    assert matching.match([Package("openssl", "3.0.11-1~deb12u9", "dpkg")], [adv()], distro="debian:12").matches == []


def test_an_advisory_for_another_distribution_never_applies_and_unknown_distribution_is_uncertain():
    assert matching.match([Package("openssl", "3.0.9-1", "dpkg")], [adv(distro="debian:11")], distro="debian:12").matches == []
    r = matching.match([Package("openssl", "3.0.9-1", "dpkg")], [adv()], distro="")
    assert r.matches == [] and len(r.uncertain) == 1


def test_upstream_range_on_a_distribution_package_is_only_a_low_confidence_lead():
    a = adv(distro="", source="nvd", fixed_version="3.0.11")
    r = matching.match([Package("openssl", "3.0.9-1", "dpkg")], [a], distro="debian:12")
    assert [m.confidence for m in r.matches] == ["low"]


def test_source_package_names_match_and_rpm_major_distro_matches_point_release():
    r = matching.match([Package("libssl3", "3.0.9-1", "dpkg", source="openssl")], [adv()], distro="debian:12")
    assert len(r.matches) == 1
    a = adv(ecosystem="rpm", distro="rocky:9", package_name="openssl", fixed_version="1:3.0.7-28.el9_4")
    assert len(matching.match([Package("openssl", "1:3.0.7-1.el9", "rpm")], [a], distro="rocky:9.3").matches) == 1
    assert matching.match([Package("openssl", "1:3.0.7-1.el9", "rpm")], [a], distro="rocky:8.9").matches == []


def test_not_affected_and_unsupported_and_uncomparable_never_become_findings():
    r = matching.match([Package("openssl", "3.0.9-1", "dpkg"), Package("foo", "1", "apk"), Package("bar", "!!", "generic")],
                       [adv(status="not_affected", fixed_version=None), adv(ecosystem="generic", package_name="bar", distro="", fixed_version="2.0")], distro="debian:12")
    assert r.matches == [] and [p.name for p in r.unsupported] == ["foo"] and len(r.uncertain) == 1


def test_priority_is_separate_from_severity_and_low_confidence_never_outranks():
    assert priority.severity_from_cvss(9.8) == "critical" and priority.severity_from_cvss(5.0) == "medium" and priority.severity_from_cvss(None, "low") == "low"
    hot = priority.prioritise(cvss=7.5, kev=True, epss=0.9, asset_criticality="critical", fix_available=True, confidence="high", exposure="internet_facing")
    cold = priority.prioritise(cvss=7.5, kev=False, epss=None, asset_criticality="low", fix_available=True, confidence="high", exposure="internal")
    assert hot.label == "P1" and cold.label != "P1" and hot.score > cold.score
    lead = priority.prioritise(cvss=9.8, kev=True, epss=0.9, asset_criticality="critical", fix_available=True, confidence="low", exposure="internet_facing")
    assert lead.score <= 39 and lead.label == "P4"
    assert "epss" in cold.missing and "internet_exposure" not in cold.missing
    unknown = priority.prioritise(cvss=5, kev=False, epss=None, asset_criticality=None, fix_available=False, confidence="high")
    assert "internet_exposure" in unknown.missing and "asset_criticality" in unknown.missing


def test_osv_records_are_normalised_for_supported_distributions_only():
    recs = [
        {"id": "DSA-1", "aliases": ["CVE-2024-0001"], "summary": "openssl", "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}]}]},
        {"id": "USN-1", "aliases": ["CVE-2024-0002"], "affected": [{"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "7.0"}, {"fixed": "7.81.0-1ubuntu1.16"}]}]}]},
        {"id": "RLSA-1", "aliases": ["CVE-2024-0003"], "affected": [{"package": {"ecosystem": "Rocky Linux:9", "name": "bash"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "0:5.1.8-9.el9"}]}]}]},
        {"id": "GHSA-1", "aliases": ["CVE-2024-0004"], "affected": [{"package": {"ecosystem": "PyPI", "name": "django"}, "ranges": []}]},
        {"id": "NOALIAS-1", "affected": []}]
    items, skipped = osv.parse(recs)
    assert skipped == 2 and len(items) == 3
    got = {(i["package_name"], i["ecosystem"], i["distro"], i["introduced"], i["fixed_version"]) for i in items}
    assert got == {("openssl", "dpkg", "debian:12", None, "3.0.11-1~deb12u2"), ("curl", "dpkg", "ubuntu:22.04", "7.0", "7.81.0-1ubuntu1.16"),
                   ("bash", "rpm", "rocky:9", None, "0:5.1.8-9.el9")}
