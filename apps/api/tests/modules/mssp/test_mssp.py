"""MSSP operations: credential vault (write-only, tenant-bound ciphertext), client-organization role guards, the
centrally maintained threat actor catalogue, integrations status, the portal's reporting overview, Threat Insights
overview, Email Security / Brand Protection live paths (mocked providers) and Brevo delivery (mocked)."""
import base64
import json
import os
import uuid

import httpx
import pytest
from sqlalchemy import text

from app.main import create_app


@pytest.fixture(scope="module")
def vault_app(fixture_settings, tmp_path_factory):
    key = tmp_path_factory.mktemp("vault") / "vault.key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    return create_app(fixture_settings.model_copy(update={"vault_key_file": str(key)}))


def test_vault_is_write_only_tenant_bound_and_audited(as_user, world, owner, vault_app, mapped):
    m = as_user("manager", vault_app)
    secret = "S3cret-" + uuid.uuid4().hex
    r = m.post("/api/v1/vault/credentials", {"kind": "ssh_password", "name": f"linux-scan-{uuid.uuid4().hex[:6]}",
                                             "username": "novrsoc-scan", "secret": secret}, org=world.alpha)
    assert r.status_code == 201, r.text
    body = r.json()
    assert secret not in json.dumps(body) and "secret" not in body and len(body["fingerprint"]) == 16
    listed = m.get("/api/v1/vault/credentials", org=world.alpha).json()
    assert listed["vault"] == "ready" and secret not in json.dumps(listed)
    with owner.connect() as c:
        row = c.execute(text("SELECT * FROM novrsoc.credential_vault WHERE id = :i"), {"i": body["id"]}).one()
    assert secret.encode() not in bytes(row.ciphertext)
    # A ciphertext copied into another organization's row does not decrypt (associated data binds org and row).
    from app import vault
    settings = vault_app.dependency_overrides  # noqa: F841
    s = next(iter(vault_app.dependency_overrides.values()))()
    assert vault.decrypt(s, row) == secret
    moved = type("R", (), {**{k: getattr(row, k) for k in row._fields}, "org_id": world.beta})()
    with pytest.raises(Exception):
        vault.decrypt(s, moved)
    # Other tenants never see it; client members cannot manage it.
    assert all(i["id"] != body["id"] for i in as_user("analyst_b", vault_app).get("/api/v1/vault/credentials").json().get("items", []))
    assert as_user("exec_a", vault_app).get("/api/v1/vault/credentials").status_code == 403
    rot = m.post(f"/api/v1/vault/credentials/{body['id']}/rotate", {"secret": secret + "-2"}, org=world.alpha).json()
    assert rot["version"] == 2 and rot["fingerprint"] != body["fingerprint"]
    rev = m.post(f"/api/v1/vault/credentials/{body['id']}/revoke", {}, org=world.alpha).json()
    assert rev["revoked_at"]
    with owner.connect() as c:
        acts = {r[0] for r in c.execute(text("SELECT action FROM novrsoc.audit_events WHERE resource_id = :i"), {"i": body["id"]})}
    assert {"VAULT_CREDENTIAL_CREATED", "VAULT_CREDENTIAL_ROTATED", "VAULT_CREDENTIAL_REVOKED"} <= acts


def test_vault_unconfigured_says_so(as_user, world):
    r = as_user("manager").post("/api/v1/vault/credentials", {"kind": "smb", "name": "smb-scan", "username": "scan", "secret": "x"},
                                org=world.alpha)
    assert r.status_code == 503 and "vault" in r.json()["error"]["message"].lower()


def test_client_organizations_get_no_operator_roles_and_no_cross_tenant_membership(as_user, world, owner):
    admin = as_user("admin")
    r = admin.post("/api/v1/admin/users", {"email": f"op-{uuid.uuid4().hex[:6]}@test.novrsoc.invalid", "display_name": "Client op",
                                          "role": "soc_manager", "access_scope": "home"}, org=world.alpha)
    assert r.status_code == 422 and "platform organization" in r.json()["error"]["message"]
    inv = admin.post(f"/api/v1/admin/organizations/{world.alpha}/invitations",
                     {"email": f"inv-{uuid.uuid4().hex[:6]}@test.novrsoc.invalid", "role": "analyst"}, org=world.platform)
    assert inv.status_code in (409, 422)
    # The database refuses a non-home membership for a client-home user, whoever inserts it.
    from sqlalchemy.exc import DBAPIError
    with pytest.raises(DBAPIError):
        with owner.begin() as c:
            c.execute(text("""INSERT INTO novrsoc.memberships (user_id, org_id, role_key, access_scope)
                              VALUES (:u, :o, 'executive', 'reporting')"""), {"u": world.users["exec_a"], "o": world.gamma})
    # A client member can never switch organization, even with a crafted header.
    me = as_user("exec_a").get("/api/v1/auth/me", org=world.gamma).json()
    assert me["active_org"]["id"] == str(world.alpha)


def test_threat_actors_are_maintained_centrally_and_shared_read_only(as_user, world):
    admin = as_user("admin")
    name = f"Central actor {uuid.uuid4().hex[:6]}"
    r = admin.post("/api/v1/insights/actors", {"name": name, "attribution": "suspected", "confidence": 40, "shared": True},
                   org=world.platform)
    assert r.status_code == 201, r.text
    actor = r.json()
    client_view = as_user("analyst_a").get("/api/v1/insights/actors").json()["items"]
    mine = next(a for a in client_view if a["id"] == actor["id"])
    assert mine["central"] and mine["shared"]
    assert as_user("analyst_a").post("/api/v1/insights/actors", {"name": "Tenant actor", "attribution": "unknown"}).status_code == 403
    assert as_user("analyst_a").put(f"/api/v1/insights/actors/{actor['id']}", {"name": name, "attribution": "unknown"}).status_code == 403
    assert as_user("analyst_a").post(f"/api/v1/insights/actors/{actor['id']}/links",
                                     {"link_type": "indicator", "ref_id": "x", "association": "suspected",
                                      "rationale": "test link"}).status_code == 403


def test_integrations_overview_and_threat_overview_are_tenant_scoped(as_user, world, fixture_alerts, owner):
    a, b = as_user("analyst_a"), as_user("analyst_b")
    ia = a.get("/api/v1/integrations").json()
    assert {p["provider"] for p in ia["providers"]} >= {"wazuh_agent", "syslog", "microsoft_graph", "cisco_umbrella"}
    assert not next(p for p in ia["providers"] if p["provider"] == "cisco_umbrella")["implemented"]
    assert any(i["type"] == "agent" for i in ia["items"])
    assert a.post("/api/v1/integrations/connectors", {"provider": "microsoft_graph", "display_name": "M365",
                                                      "external_tenant_id": "abc.example"}).status_code == 403   # operators only
    r = as_user("manager").post("/api/v1/integrations/connectors", {"provider": "cisco_duo", "display_name": "Duo",
                                                                    "external_tenant_id": "abc.example"}, org=world.alpha)
    assert r.status_code == 422                                                            # never claimed as working
    ov = a.get("/api/v1/insights/overview?days=30").json()
    assert ov["total"] >= 1 and ov["by_severity"] and any("not evidence" in x for x in ov["limitations"])
    ovb = b.get("/api/v1/insights/overview?days=30").json()
    with owner.connect() as c:   # each organization's overview counts exactly its own alerts (RLS), never another's
        for org, o in ((world.alpha, ov), (world.beta, ovb)):
            n = c.execute(text("SELECT count(*) FROM novrsoc.alerts WHERE org_id = :o AND observed_at > now() - interval '30 days'"),
                          {"o": org}).scalar()
            assert o["total"] == n
    portal = as_user("portal_a").get("/api/v1/mssp/client-overview").json()
    assert portal["organization"] and portal["alerts_30d"] >= 1 and "incidents" in portal
    assert as_user("portal_a").get("/api/v1/soar/playbooks").status_code == 403


def test_m365_connector_collects_email_threats_with_a_mocked_graph(as_user, world, owner, fixture_settings, tmp_path, app_engine):
    from app.connectors import email_providers as ep
    from app.connectors import worker as cw
    secret = tmp_path / "m365.secret"
    secret.write_text("not-a-real-secret")
    settings = fixture_settings.model_copy(update={"m365_client_id": "11111111-2222-3333-4444-555555555555",
                                                   "m365_client_secret_file": str(secret)})
    payload = base64.urlsafe_b64encode(json.dumps({"roles": ["SecurityAlert.Read.All"]}).encode()).decode().rstrip("=")
    token = f"h.{payload}.s"

    def handler(req: httpx.Request):
        if "oauth2/v2.0/token" in str(req.url):
            return httpx.Response(200, json={"access_token": token, "expires_in": 3600})
        if "/security/alerts_v2" in str(req.url):
            return httpx.Response(200, json={"value": [{"id": "a1", "createdDateTime": "2026-11-26T10:00:00Z", "category": "Phish",
                "evidence": [{"@odata.type": "#microsoft.graph.security.analyzedMessageEvidence", "networkMessageId": "n1",
                              "subject": "Invoice overdue", "recipientEmailAddress": "cfo@alpha.example", "deliveryAction": "delivered",
                              "deliveryLocation": "inbox", "p1Sender": {"emailAddress": "billing@evil.example"},
                              "receivedDateTime": "2026-11-26T09:59:00Z", "urls": ["https://evil.example/login"]}]}]})
        return httpx.Response(404)
    ep.transport = httpx.MockTransport(handler)
    ep._tokens.clear()
    try:
        m = as_user("manager")
        c = m.post("/api/v1/integrations/connectors", {"provider": "microsoft_graph", "display_name": "Alpha M365",
                                                       "external_tenant_id": f"alpha-{uuid.uuid4().hex[:6]}.example"}, org=world.alpha)
        assert c.status_code == 201, c.text
        totals = cw.run_cycle(app_engine, settings)
        assert totals["events"] >= 1, totals
        ev = m.get("/api/v1/protection/email/events", org=world.alpha).json()
        hit = next(e for e in ev["items"] if e["subject"] == "Invoice overdue")
        assert hit["risk"] in ("medium", "high", "critical") and hit["sender_domain"] == "evil.example"
        assert all(e["subject"] != "Invoice overdue" for e in as_user("analyst_b").get("/api/v1/protection/email/events").json()["items"])
        case = m.post(f"/api/v1/protection/email/events/{hit['id']}/case", {}, org=world.alpha)
        assert case.status_code == 201
    finally:
        ep.transport = None
        ep._tokens.clear()


def test_brevo_delivery_and_not_configured(fixture_settings, tmp_path):
    from app.notify import email as mail
    assert mail.send(fixture_settings, ["a@example.com"], "s", "b") == "not configured"
    key = tmp_path / "brevo.key"
    key.write_text("xkeysib-test")
    s = fixture_settings.model_copy(update={"mail_provider": "brevo", "brevo_api_key_file": str(key), "mail_from": "soc@novrsoc.example"})
    seen = {}

    def handler(req: httpx.Request):
        seen["key"] = req.headers.get("api-key")
        seen["body"] = json.loads(req.content)
        return httpx.Response(201, json={"messageId": "m1"})
    mail.transport = httpx.MockTransport(handler)
    try:
        assert mail.send(s, ["A@Example.com"], "Case #1", "Line one\nLine <two>") == "sent"
    finally:
        mail.transport = None
    assert seen["key"] == "xkeysib-test" and seen["body"]["sender"]["email"] == "soc@novrsoc.example"
    assert seen["body"]["to"] == [{"email": "a@example.com"}] and "&lt;two&gt;" in seen["body"]["htmlContent"]


def test_email_auth_parsing_and_brand_risk_are_explainable():
    from app.protection import live
    spf = live.parse_spf(["v=spf1 include:_spf.google.com +all"])
    assert any("+all" in e for e in spf["errors"])
    dmarc = live.parse_dmarc(["v=DMARC1; p=none; rua=mailto:r@x.example"])
    assert dmarc["policy"] == "none" and any("monitors" in w for w in dmarc["warnings"])
    assert live.risk(technique="omission", age_days=None, ti_hits=[])[0] == "low"           # similarity alone stays low
    assert live.risk(technique="homoglyph", age_days=3, ti_hits=["domain listed by urlhaus"])[0] in ("high", "critical")


def test_client_admin_reads_its_own_organization_only(app, owner, world, login):
    """Migration 0026: the client organization administrator sees its organization's alerts and cases read-only, never
    another organization, never platform administration, and no header can move it."""
    from app import devseed
    from tests.conftest import PASSWORD
    email = f"orgadmin-{uuid.uuid4().hex[:6]}@test.novrsoc.invalid"
    with owner.begin() as c:
        devseed.create_user(c, email, PASSWORD, "client_admin", world.alpha, {})
    from tests.conftest import Session
    s = Session(app, email)
    me = s.get("/api/v1/auth/me").json()
    assert me["role"] == "client_admin" and me["active_org"]["id"] == str(world.alpha)
    assert s.get("/api/v1/soc/alerts").status_code == 200 and s.get("/api/v1/soc/cases").status_code == 200
    assert s.get("/api/v1/mssp/client-overview").status_code == 200
    assert s.get("/api/v1/auth/me", org=world.beta).json()["active_org"]["id"] == str(world.alpha)   # header ignored
    assert s.get("/api/v1/soc/alerts", org=world.beta).status_code in (200, 403)
    assert all(a.get("org_id", str(world.alpha)) == str(world.alpha)
               for a in s.get("/api/v1/soc/alerts", org=world.beta).json().get("items", []))
    assert s.post("/api/v1/soc/cases", {"alert_ids": [], "title": "x", "severity": "low"}).status_code == 403   # no cases:write
    assert s.get("/api/v1/admin/organizations").status_code == 403
    assert s.get("/api/v1/soar/policy").status_code in (200, 403)
    assert s.post("/api/v1/soar/emergency-stop", {"active": True, "reason": "client tries"}).status_code == 403
