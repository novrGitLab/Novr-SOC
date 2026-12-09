"""CTI platform (migration 0029): intelligence source catalogue (no credential values, honest state, run history including
failures, feeder gating), threat advisories (own and shared, TLP rules, links, CVE context, revision history), STIX-derived
advisories and actor profiles (preview, idempotent, never overwriting), tenant isolation. Offline: no provider is called."""
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import text

from app import devseed
from app.insights import cti
from tests.helpers.rls import assert_tenant_isolation

SRC = "/api/v1/insights/sources"
ADV = "/api/v1/insights/advisories"


def _name(prefix="src"):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _feeder_token(owner, org):
    with owner.begin() as c:
        _, token = devseed.create_service_identity(c, org, "ti_feeder", f"feeder-{uuid.uuid4().hex[:6]}", scopes=["intel:ingest"])
    return token


def _plain(ip):
    return {"type": "ipv4", "value": ip, "tlp": "amber", "source": "adv-test", "first_seen_at": "2026-11-01T00:00:00Z", "confidence": 60}


def _bundle(*objects):
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects)}


def _indicator(ip):
    sid = f"indicator--{uuid.uuid4()}"
    return sid, {"type": "indicator", "spec_version": "2.1", "id": sid, "created": "2026-11-01T00:00:00Z", "modified": "2026-11-01T00:00:00Z",
                 "pattern": f"[ipv4-addr:value = '{ip}']", "pattern_type": "stix", "valid_from": "2026-11-01T00:00:00Z", "confidence": 70}


# ------------------------------------------------------------------------------------------------ pure helpers
def test_errors_are_sanitized_before_storage():
    raw = ("GET https://user:pa55@feed.example/api?key=abc123&x=1 failed: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
           "api_key=SECRET-VALUE token: zzz " + "A" * 40 + "\x00\x07 tail")
    out = cti.sanitize_error(raw)
    for leaked in ("pa55", "abc123", "eyJhbGciOiJIUzI1NiJ9", "SECRET-VALUE", "zzz", "A" * 40, "\x00", "user:"):
        assert leaked not in out, leaked
    assert "https://feed.example/api" in out and len(out) <= 300


def test_credential_references_and_configuration_refuse_secret_values():
    for ok in ("/etc/novrsoc-ti/threatfox.key", "NOVRSOC_THREATFOX_KEY_FILE", f"vault:{uuid.uuid4()}", ""):
        cti.check_auth_ref(ok)
    for bad in ("sk-live-0123456789abcdef0123456789", "key=abc", "relative/path.key", "Bearer x"):
        try:
            cti.check_auth_ref(bad)
            raise AssertionError(bad)
        except Exception as e:                                  # ApiError 422
            assert getattr(e, "status", None) == 422
    cti.check_config({"collection_id": "abc", "page_size": 100, "nested": {"api_root": "https://taxii.example/api1/"}})
    for bad in ({"api_key": "x"}, {"nested": {"password": "x"}}, {"url": "https://u:p@host.example/"}, {"x": "y" * 501}):
        try:
            cti.check_config(bad)
            raise AssertionError(bad)
        except Exception as e:
            assert getattr(e, "status", None) == 422


# ------------------------------------------------------------------------------------------------ source catalogue
def test_source_catalogue_is_operator_managed_disabled_by_default_and_never_holds_secrets(as_user, world, owner):
    body = {"name": _name("threatfox"), "provider": "abusech_threatfox", "kind": "indicators", "runner": "edge_feeder",
            "licence_note": "abuse.ch terms: CC0 for data, fair use of the API"}
    assert as_user("analyst_a").post(SRC, body).status_code == 403                    # a client cannot register feeds
    m = as_user("manager")
    r = m.post(SRC, body, org=world.alpha)
    assert r.status_code == 201, r.text
    src = r.json()
    assert src["enabled"] is False and src["state"] == "disabled"
    src = m.put(f"{SRC}/{src['id']}", {**body, "enabled": True}, org=world.alpha).json()
    assert src["state"] == "configuration_required"                                     # ThreatFox needs a credential reference
    assert m.put(f"{SRC}/{src['id']}", {**body, "enabled": True, "auth_mode": "api_key_file", "auth_ref": "a1b2" * 8},
                 org=world.alpha).status_code == 422                                    # a value, not a reference
    assert m.put(f"{SRC}/{src['id']}", {**body, "config": {"auth_key": "x"}}, org=world.alpha).status_code == 422
    src = m.put(f"{SRC}/{src['id']}", {**body, "enabled": True, "auth_mode": "api_key_file", "auth_ref": "/etc/novrsoc-ti/threatfox.key",
                                       "config": {"days": 1}}, org=world.alpha).json()
    assert src["state"] == "never_run" and src["credential_present"] is None           # the API never knows the credential
    assert m.post(SRC, body, org=world.alpha).status_code == 409
    listed = as_user("analyst_a").get(SRC).json()["items"]
    assert any(x["name"] == body["name"] for x in listed)
    assert all(x["name"] != body["name"] for x in as_user("analyst_b").get(SRC).json()["items"])     # another tenant never sees it
    with owner.connect() as c:
        row = c.execute(text("SELECT auth_ref, config FROM novrsoc.ti_sources WHERE name = :n"), {"n": body["name"]}).one()
    assert row.auth_ref == "/etc/novrsoc-ti/threatfox.key" and row.config == {"days": 1}


def test_feeder_delivery_registers_a_source_records_health_and_a_disabled_source_is_refused(fixture_app, owner, world, as_user):
    token = _feeder_token(owner, world.alpha)
    feeder = TestClient(fixture_app)
    h = {"Authorization": f"Bearer {token}"}
    name = _name("isac")
    _, ind = _indicator("198.51.100.77")
    r = feeder.post("/api/v1/insights/ingest/stix", json={"source": name, "collection": "c1", "bundle": _bundle(ind)}, headers=h)
    assert r.status_code == 200, r.text
    a = as_user("analyst_a")
    src = next(x for x in a.get(SRC).json()["items"] if x["name"] == name)
    assert src["enabled"] and src["state"] == "healthy" and src["runner"] == "edge_feeder" and src["registered_by"].startswith("feeder:")
    assert src["indicators_total"] >= 1
    # A failed attempt: reported by the feeder with a code; the message is sanitized before it is stored or shown.
    r = feeder.post("/api/v1/insights/ingest/run-report", json={"source": name, "collection": "c1", "error_code": "http_503",
                                                                 "error": "upstream 503 at https://u:secretpw@taxii.example/x?token=abc"}, headers=h)
    assert r.status_code == 200 and r.json()["outcome"] == "failed"
    hist = a.get(f"{SRC}/{src['id']}/runs").json()
    assert hist["source"]["state"] == "failing" and hist["source"]["consecutive_failures"] == 1
    assert "secretpw" not in hist["source"]["last_error"] and "abc" not in hist["source"]["last_error"]
    assert [x["outcome"] for x in hist["runs"]][:2] == ["failed", "succeeded"]
    # Retry is requested centrally; the feeder sees it through its own catalogue view.
    assert as_user("manager").post(f"{SRC}/{src['id']}/retry", org=world.alpha).status_code == 200
    state = next(x for x in feeder.get("/api/v1/insights/ingest/sources", headers=h).json()["items"] if x["name"] == name)
    assert state["enabled"] and state["retry_requested"]
    # A success clears the failure and the retry request.
    feeder.post("/api/v1/insights/ingest/stix", json={"source": name, "collection": "c1", "bundle": _bundle(_indicator("198.51.100.78")[1])}, headers=h)
    src = next(x for x in a.get(SRC).json()["items"] if x["name"] == name)
    assert src["state"] == "healthy" and src["consecutive_failures"] == 0 and src["retry_requested_at"] is None
    # Disabled centrally: the next delivery is refused and nothing is stored.
    body = {k: src[k] for k in ("name", "title", "provider", "kind", "runner", "auth_mode", "auth_ref", "licence_note",
                                "poll_interval_minutes", "config")}
    as_user("manager").put(f"{SRC}/{src['id']}", {**body, "enabled": False}, org=world.alpha)
    r = feeder.post("/api/v1/insights/ingest/stix", json={"source": name, "bundle": _bundle(_indicator("198.51.100.79")[1])}, headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "source_disabled"
    assert all(i["value"] != "198.51.100.79" for i in a.get("/api/v1/insights/indicators?limit=1000").json()["items"])
    assert not next(x for x in feeder.get("/api/v1/insights/ingest/sources", headers=h).json()["items"] if x["name"] == name)["enabled"]


def test_only_feeder_identities_use_the_feeder_catalogue_interface(fixture_app, owner, world):
    with owner.begin() as c:
        _, fwd = devseed.create_service_identity(c, world.platform, "forwarder", f"fwd-{uuid.uuid4().hex[:6]}", scopes=["alerts:ingest"])
    t = TestClient(fixture_app)
    h = {"Authorization": f"Bearer {fwd}"}
    assert t.get("/api/v1/insights/ingest/sources", headers=h).status_code == 403
    assert t.post("/api/v1/insights/ingest/run-report", json={"source": "x-feed", "error_code": "http_500"}, headers=h).status_code == 403


# ------------------------------------------------------------------------------------------------ advisories
def _advisory(**kw):
    return {"reference": f"ADV-{uuid.uuid4().hex[:6]}", "title": "Exploitation of a VPN appliance", "publisher": "Example CERT",
            "severity": "high", "cves": ["CVE-2023-4966"], "affected_products": ["Example VPN 13.x"],
            "external_references": [{"source_name": "Example CERT", "url": "https://cert.example/adv/1"}], "tlp": "amber", **kw}


def test_advisories_are_tenant_owned_shared_only_by_the_platform_and_keep_history(as_user, world, owner):
    a, b, admin = as_user("analyst_a"), as_user("analyst_b"), as_user("admin")
    own = a.post(ADV, _advisory())
    assert own.status_code == 201, own.text
    own = own.json()
    assert own["revision"] == 1 and own["central"] is False and own["cve_context"][0]["cve_id"] == "CVE-2023-4966"
    assert a.post(ADV, _advisory(reference=own["reference"])).status_code == 409                  # deduplicated per publisher
    assert a.post(ADV, _advisory(shared=True, tlp="clear")).status_code == 422                     # only the platform shares
    assert admin.post(ADV, _advisory(shared=True, tlp="amber"), org=world.platform).status_code == 422   # shared needs clear/green
    shared = admin.post(ADV, _advisory(shared=True, tlp="clear", title="Shared platform advisory"), org=world.platform).json()
    # alpha sees its own and the shared one; beta sees the shared one only
    assert {own["id"], shared["id"]} <= {x["id"] for x in a.get(ADV).json()["items"]}
    beta_ids = {x["id"] for x in b.get(ADV).json()["items"]}
    assert shared["id"] in beta_ids and own["id"] not in beta_ids
    assert b.get(f"{ADV}/{own['id']}").status_code == 404
    assert next(x for x in a.get(ADV).json()["items"] if x["id"] == shared["id"])["central"] is True
    assert a.put(f"{ADV}/{shared['id']}", _advisory(title="Changed by a tenant")).status_code == 404     # read-only to tenants
    upd = a.put(f"{ADV}/{own['id']}", {**_advisory(reference=own["reference"]), "analyst_notes": "Patched on 3 of 4 gateways"}).json()
    assert upd["revision"] == 2 and upd["analyst_notes"].startswith("Patched")
    revs = a.get(f"{ADV}/{own['id']}/revisions").json()["items"]
    assert [r["action"] for r in revs] == ["updated", "created"] and all(len(r["sha256"]) == 64 for r in revs)
    assert any(x["id"] == own["id"] for x in a.get(f"{ADV}?cve=CVE-2023-4966").json()["items"])
    assert all(x["id"] != own["id"] for x in a.get(f"{ADV}?severity=low").json()["items"])


def test_advisory_links_reach_only_records_visible_in_the_organization(as_user, world, owner):
    a, b = as_user("analyst_a"), as_user("analyst_b")
    adv = a.post(ADV, _advisory()).json()
    a.post("/api/v1/insights/indicators", {"source": "adv-test", "indicators": [_plain("198.51.100.90")]})
    ind = next(i for i in a.get("/api/v1/insights/indicators?limit=1000").json()["items"] if i["value"] == "198.51.100.90")
    r = a.post(f"{ADV}/{adv['id']}/links", {"link_type": "indicator", "ref_id": ind["id"], "rationale": "Listed in the advisory"})
    assert r.status_code == 201 and r.json()["links"][0]["label"] == "198.51.100.90"
    b.post("/api/v1/insights/indicators", {"source": "adv-test", "indicators": [_plain("198.51.100.91")]})
    other = next(i for i in b.get("/api/v1/insights/indicators?limit=1000").json()["items"] if i["value"] == "198.51.100.91")
    assert a.post(f"{ADV}/{adv['id']}/links", {"link_type": "indicator", "ref_id": other["id"], "rationale": "another tenant"}).status_code == 404
    assert b.post(f"{ADV}/{adv['id']}/links", {"link_type": "indicator", "ref_id": other["id"], "rationale": "not mine"}).status_code == 404
    link = r.json()["links"][0]["id"]
    assert a.delete(f"{ADV}/{adv['id']}/links/{link}").json()["links"] == []
    assert [x["action"] for x in a.get(f"{ADV}/{adv['id']}/revisions").json()["items"]] == ["unlinked", "linked", "created"]


# ------------------------------------------------------------------------------------------------ STIX-derived records
def _report_bundle(source_tag: str):
    ind_id, ind = _indicator("198.51.100.120")
    vuln = {"type": "vulnerability", "spec_version": "2.1", "id": f"vulnerability--{uuid.uuid4()}", "created": "2026-11-01T00:00:00Z",
            "modified": "2026-11-01T00:00:00Z", "name": "CVE-2024-3400",
            "external_references": [{"source_name": "cve", "external_id": "CVE-2024-3400"}]}
    actor = {"type": "intrusion-set", "spec_version": "2.1", "id": f"intrusion-set--{uuid.uuid4()}", "created": "2026-11-01T00:00:00Z",
             "modified": "2026-11-01T00:00:00Z", "name": f"Example Set {source_tag}", "aliases": [f"ES-{source_tag}"], "confidence": 40,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1190", "url": "https://attack.example/T1190"}]}
    report = {"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid4()}", "created": "2026-11-02T00:00:00Z",
              "modified": "2026-11-02T00:00:00Z", "name": f"Gateway exploitation {source_tag}", "published": "2026-11-02T00:00:00Z",
              "report_types": ["threat-report"], "object_refs": [ind_id, vuln["id"], actor["id"]],
              "external_references": [{"source_name": "Example ISAC", "external_id": f"ISAC-{source_tag}", "url": "https://isac.example/r"}]}
    return _bundle(ind, vuln, actor, report), actor


def test_stix_reports_and_intrusion_sets_are_previewed_then_imported_idempotently(as_user, world):
    m = as_user("manager")
    tag = uuid.uuid4().hex[:6]
    source = f"isac-{tag}"
    bundle, actor = _report_bundle(tag)
    assert m.post("/api/v1/insights/stix/bundles", {"source": source, "bundle": bundle}, org=world.alpha).status_code == 200
    # actors first (so the advisory can link the imported profile)
    pre = m.post("/api/v1/insights/actors/import-stix", {"preview": True, "source": source}, org=world.alpha).json()
    assert pre["preview"] and [i["action"] for i in pre["items"]] == ["create"] and pre["created"] == 0
    assert all(x["name"] != actor["name"] for x in m.get("/api/v1/insights/actors", org=world.alpha).json()["items"])
    done = m.post("/api/v1/insights/actors/import-stix", {"preview": False, "source": source}, org=world.alpha).json()
    assert done["created"] == 1
    prof = next(x for x in m.get("/api/v1/insights/actors", org=world.alpha).json()["items"] if x["name"] == actor["name"])
    assert prof["attribution"] == "suspected" and prof["confidence"] == 40 and prof["techniques"] == ["T1190"]
    assert prof["sources"][0]["name"] == f"STIX feed {source}"
    again = m.post("/api/v1/insights/actors/import-stix", {"preview": False, "source": source}, org=world.alpha).json()
    assert again["created"] == 0 and again["items"][0]["action"] == "unchanged"
    assert as_user("analyst_a").post("/api/v1/insights/actors/import-stix", {"preview": False}).status_code == 403

    pre = m.post(f"{ADV}/import-stix", {"preview": True, "source": source}, org=world.alpha).json()
    assert [i["action"] for i in pre["items"]] == ["create"]
    done = m.post(f"{ADV}/import-stix", {"preview": False, "source": source}, org=world.alpha).json()
    assert done["created"] == 1
    adv = next(x for x in m.get(ADV, org=world.alpha).json()["items"] if x["reference"] == f"ISAC-{tag}")
    full = m.get(f"{ADV}/{adv['id']}", org=world.alpha).json()
    assert full["cves"] == ["CVE-2024-3400"] and full["publisher"] == "Example ISAC" and full["stix_id"].startswith("report--")
    assert {(l["link_type"], l["label"]) for l in full["links"]} == {("indicator", "198.51.100.120"), ("actor", actor["name"])}
    again = m.post(f"{ADV}/import-stix", {"preview": False, "source": source}, org=world.alpha).json()
    assert again["created"] == 0 and again["updated"] == 0 and again["items"][0]["action"] == "unchanged"
    detail = m.get(f"/api/v1/insights/actors/{prof['id']}", org=world.alpha).json()
    assert [x["id"] for x in detail["advisories"]] == [adv["id"]] and detail["revisions"][0]["action"] == "imported"
    # another organization sees none of it
    b = as_user("analyst_b")
    assert all(x["reference"] != f"ISAC-{tag}" for x in b.get(ADV).json()["items"])
    assert b.get(f"/api/v1/insights/actors/{prof['id']}").status_code == 404


def test_an_analyst_profile_with_the_same_name_is_never_overwritten_by_an_import(as_user, world):
    m = as_user("manager")
    tag = uuid.uuid4().hex[:6]
    bundle, actor = _report_bundle(tag)
    mine = m.post("/api/v1/insights/actors", {"name": actor["name"], "attribution": "unknown", "description": "analyst notes"},
                  org=world.alpha).json()
    m.post("/api/v1/insights/stix/bundles", {"source": f"isac-{tag}", "bundle": bundle}, org=world.alpha)
    out = m.post("/api/v1/insights/actors/import-stix", {"preview": False, "source": f"isac-{tag}"}, org=world.alpha).json()
    assert out["created"] == 0 and out["items"][0]["action"] == "skip"
    detail = m.get(f"/api/v1/insights/actors/{mine['id']}", org=world.alpha).json()
    assert detail["actor"]["description"] == "analyst notes" and detail["actor"]["attribution"] == "unknown"
    assert [r["action"] for r in detail["revisions"]] == ["created"]


# ------------------------------------------------------------------------------------------------ isolation
def test_new_cti_tables_are_tenant_isolated(owner, app_engine, world):
    assert_tenant_isolation(owner, app_engine, table="novrsoc.ti_sources", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "name": _name(), "provider": "taxii", "kind": "stix", "runner": "manual"},
                            update_set="enabled = true")
    assert_tenant_isolation(owner, app_engine, table="novrsoc.ti_advisories", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "reference": _name(), "title": "Isolation test", "publisher": "Example",
                                                  "source": "manual"},
                            update_set="analyst_notes = 'x'")
    assert_tenant_isolation(owner, app_engine, table="novrsoc.ti_revisions", org_a=world.alpha, org_b=world.beta,
                            make_row=lambda org: {"org_id": org, "object_type": "actor", "object_id": uuid.uuid4(), "action": "created",
                                                  "content": "{}", "sha256": "0" * 64},
                            update_set=None)


def test_a_tenant_never_reads_another_tenants_private_advisory_even_with_the_platform_policy(owner, app_engine, world):
    with owner.begin() as c:   # beta's advisory marked shared is still private: only the PLATFORM organization can share
        c.execute(text("""INSERT INTO novrsoc.ti_advisories (org_id, reference, title, publisher, source, tlp, shared)
                          VALUES (:o, :r, 'Beta private', 'Example', 'manual', 'clear', true)"""), {"o": world.beta, "r": _name()})
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
        assert c.execute(text("SELECT count(*) FROM novrsoc.ti_advisories WHERE org_id = :b"), {"b": world.beta}).scalar() == 0
