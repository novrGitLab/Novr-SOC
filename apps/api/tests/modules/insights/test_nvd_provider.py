import uuid

from sqlalchemy import text

from app import devseed
from app.insights import nvd


def test_nvd_projection_and_tenant_retry(app_engine, owner, world):
    cve = "CVE-2021-44228"
    payload = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": cve, "published": "2021-12-10T12:00:00",
        "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov", "cvssData":
            {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]},
        "descriptions": [{"lang": "en", "value": "Public NVD description"}]}}]}
    with owner.begin() as c:
        org = devseed.create_org(c, f"nvd-{uuid.uuid4().hex[:6]}", "NVD test")
    def fetch(subject, key):
        return nvd.parse_cve(payload, subject)
    with app_engine.begin() as c:
        assert nvd.sync(c, org, "", cve, fetch=fetch)["stored"] == 1
        assert nvd.sync(c, org, "", cve, fetch=fetch)["stored"] == 0
        assert nvd.sync(c, org, "", fetch=fetch)["eligible"] == 0
        assert c.scalar(text("SELECT cvss_v3 FROM novrsoc.ti_cve_records WHERE source='nvd'")) == 10
        assert c.scalar(text("SELECT count(*) FROM novrsoc.vms_findings")) == 0
        c.execute(text("SELECT set_config('app.org_id', :o, true)"), {"o": str(world.beta)})
        assert c.scalar(text("SELECT count(*) FROM novrsoc.ti_cve_records WHERE source='nvd'")) == 0
    assert nvd.parse_cve({"vulnerabilities": [], "totalResults": 0}, cve) is None
