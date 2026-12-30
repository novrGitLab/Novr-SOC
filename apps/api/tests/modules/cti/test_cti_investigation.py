"""CTI milestone 3: adapters (ATT&CK, Infoblox, Invictus IR, Carpathian), indicator freshness, lookup, phishing queue, threat matches, and the CVE Program baseline."""
import hashlib
import io
import json
import random
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import devseed
from app.cti import feeds, ingest, intel, runner
from tests.conftest import PASSWORD
from tests.modules.conftest import Client
from tests.modules.cti.test_cti_vulnerabilities import cve_id, cve_program_doc, live, tenant  # noqa: F401

KEYS = ("mitre_attack", "infoblox", "invictus_ir", "carpathian")
NOW = datetime.now(timezone.utc)


def ip() -> str:
    return f"203.0.{random.randint(1, 250)}.{random.randint(1, 250)}"


def name(p="x") -> str:
    return f"{p}-{uuid.uuid4().hex[:8]}"


@pytest.fixture
def open_sources(owner):
    """The four investigation sources enabled and permitted FOR THE TEST ONLY (the seed leaves them denied and disabled), restored afterwards."""
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET rights = 'permitted', display_allowed = true, enabled = true, cursor = '{}', consecutive_failures = 0 WHERE key = ANY(:k)"), {"k": list(KEYS)})
        c.execute(text("DELETE FROM novrsoc.cti_indicator_obs WHERE source_key = 'carpathian'"))
    yield
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET rights = 'denied', display_allowed = false, enabled = false, cursor = '{}', consecutive_failures = 0 WHERE key = ANY(:k)"), {"k": list(KEYS)})


@pytest.fixture
def other(owner):
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        org = devseed.create_org(c, f"ci-{tag}", f"CTI inv {tag}")
        devseed.create_user(c, f"ci-a-{tag}@test.novrsoc.invalid", PASSWORD, "analyst", org)
    return {"org": org, "a": f"ci-a-{tag}"}


def bundle(tactic_short="execution", actor="APT Test", alias="Shared Alias", extra=None, version="1.0"):
    uid = uuid.uuid4().hex
    objs = [{"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": version},
            {"type": "x-mitre-tactic", "id": f"x-mitre-tactic--{uid}", "name": "Execution", "x_mitre_shortname": tactic_short, "modified": "2026-01-01T00:00:00Z",
             "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}]},
            {"type": "attack-pattern", "id": f"attack-pattern--{uid}a", "name": "Scripting", "modified": "2026-01-01T00:00:00Z", "kill_chain_phases": [{"phase_name": tactic_short}],
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}], "x_mitre_platforms": ["Windows"]},
            {"type": "attack-pattern", "id": f"attack-pattern--{uid}b", "name": "PowerShell", "x_mitre_is_subtechnique": True, "modified": "2026-01-01T00:00:00Z",
             "kill_chain_phases": [{"phase_name": tactic_short}], "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}]},
            {"type": "attack-pattern", "id": f"attack-pattern--{uid}c", "name": "Old", "revoked": True, "modified": "2026-01-01T00:00:00Z", "kill_chain_phases": [{"phase_name": tactic_short}],
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1000"}]},
            {"type": "intrusion-set", "id": f"intrusion-set--{uid}", "name": actor, "aliases": [alias], "description": "A test group.", "modified": "2026-01-01T00:00:00Z",
             "external_references": [{"source_name": "mitre-attack", "external_id": "G9999"}]},
            {"type": "tool", "id": f"tool--{uid}", "name": "DualUseTool", "modified": "2026-01-01T00:00:00Z"},
            {"type": "relationship", "id": f"relationship--{uid}", "relationship_type": "uses", "source_ref": f"intrusion-set--{uid}", "target_ref": f"attack-pattern--{uid}a"},
            {"type": "relationship", "id": f"relationship--{uid}t", "relationship_type": "uses", "source_ref": f"intrusion-set--{uid}", "target_ref": f"tool--{uid}"},
            {"type": "relationship", "id": f"relationship--{uid}x", "relationship_type": "uses", "source_ref": f"intrusion-set--{uid}", "target_ref": "attack-pattern--missing"}]
    return {"type": "bundle", "id": f"bundle--{uid}", "objects": objs + (extra or [])}


def run(owner, key, produce):
    return runner.run_source(owner, key, produce)


# ---------------------------------------------------------------- gating
def test_a_denied_source_contributes_nothing_and_cannot_run(app, owner, tenant):
    value = ip()
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET enabled = true WHERE key = 'carpathian'"))
        with pytest.raises(ingest.SourceGated):
            ingest.start_run(c, "carpathian")
        c.execute(text("UPDATE novrsoc.cti_sources SET enabled = false WHERE key = 'carpathian'"))
        iid = c.execute(text("INSERT INTO novrsoc.cti_indicators (itype, value) VALUES ('ip', :v) RETURNING id"), {"v": value}).scalar()
        c.execute(text("INSERT INTO novrsoc.cti_indicator_obs (indicator_id, source_key, category, observed_at, snapshot_member) VALUES (:i, 'carpathian', 'malicious_ip', now(), true)"), {"i": iid})
    a = Client(app, tenant["a"])
    r = a.post("/api/v1/cti/indicators/lookup", json={"values": [value]}).json()["items"][0]
    assert r["verdict"] == "unknown" and "not evidence the value is safe" in r["explanation"]
    assert a.get(f"/api/v1/cti/ioc/ips?q={value}").json()["total"] == 0
    # the configured endpoint is also required: no endpoint, no run
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET rights = 'permitted', enabled = true WHERE key = 'infoblox'"))
    res = run(owner, "infoblox", feeds.infoblox_produce(lambda u, p: {}, lambda u, p: ""))
    assert res["status"] == "failed"
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.cti_sources SET rights = 'denied', enabled = false, consecutive_failures = 0, next_run_at = NULL WHERE key = 'infoblox'"))
        c.execute(text("DELETE FROM novrsoc.cti_indicator_obs WHERE source_key = 'carpathian'"))


# ---------------------------------------------------------------- ATT&CK
def test_attack_release_matrix_revoked_hidden_alias_conflict_queued_and_replay_unchanged(app, owner, tenant, open_sources):
    a1, a2 = name("APT"), name("APT")
    shared = name("Shared")
    b1 = bundle(actor=a1, alias=shared, version=name("v"))
    r = run(owner, "mitre_attack", feeds.attack_produce(lambda u, p: b1, domains=("enterprise",)))
    assert r["status"] == "succeeded", r
    b2 = bundle(actor=a2, alias=shared, version=name("v"))
    run(owner, "mitre_attack", feeds.attack_produce(lambda u, p: b2, domains=("enterprise",)))
    c = Client(app, tenant["a"])
    m = c.get("/api/v1/cti/attack/matrix?domain=enterprise").json()
    tactic = next(t for t in m["tactics"] if t["shortname"] == "execution")
    assert any(t["code"] == "T1059" and t["subtechniques"] >= 1 for t in tactic["techniques"]) and all(t["code"] != "T1000" for t in tactic["techniques"])   # revoked is hidden
    assert m["release"] and m["release"].startswith("v-")
    with owner.connect() as cx:
        assert cx.execute(text("SELECT count(*) FROM novrsoc.cti_attack_releases WHERE domain = 'enterprise' AND active")).scalar() == 1      # exactly one active release
    actors = {i["name"]: i for i in c.get(f"/api/v1/cti/threat-actors/profiles?q={a1}").json()["items"]}
    assert actors[a1]["technique_count"] == 1 and actors[a1]["related_count"] >= 2
    # two different groups sharing an alias are NOT merged: both exist and the pair is queued
    d2 = c.get(f"/api/v1/cti/threat-actors/directory?q={a2}").json()["items"][0]
    detail = c.get(f"/api/v1/cti/intel/entities/{d2['id']}").json()
    assert shared.lower() in detail["pending_alias_review"] and c.get(f"/api/v1/cti/threat-actors/directory?q={a1}").json()["total"] == 1
    # the dual-use tool stays a tool
    kinds = {i["name"]: i["kind"] for i in c.get("/api/v1/cti/threat-library/known-threats?q=DualUse&limit=100").json()["items"]}
    assert set(kinds.values()) == {"tool"} and c.get("/api/v1/cti/threat-library/malware?q=DualUse").json()["total"] == 0
    # replaying the same release changes nothing
    assert run(owner, "mitre_attack", feeds.attack_produce(lambda u, p: b2, domains=("enterprise",)))["status"] == "unchanged"
    rel = c.get(f"/api/v1/cti/threat-actors/relationships?q={a1}").json()
    assert rel["total"] == 2 and {x["rel"] for x in rel["items"]} == {"uses"}


# ---------------------------------------------------------------- indicators: freshness and lookup
def test_freshness_is_not_renewed_by_reimport_undated_is_context_only_and_unfamiliar_layouts_are_quarantined(app, owner, tenant, open_sources):
    fresh, old, undated = name("fresh") + ".example.org", name("old") + ".example.org", name("none") + ".example.org"
    d = lambda days: (NOW - timedelta(days=days)).strftime("%Y-%m-%d")  # noqa: E731
    csv_text = f"indicator,type,first_seen\n{fresh.replace('.', '[.]')},domain,{d(2)}\n{old},domain,{d(45)}\n{undated},domain,\nnot a value!!,domain,{d(1)}\n"
    prod = lambda: feeds.infoblox_produce(lambda u, p: {"sha": "c1"} if "commits/HEAD" in u else {"tree": [{"type": "blob", "path": "phishing/list.csv"}]},   # noqa: E731
                                          lambda u, p: csv_text, base="o/r")
    r = run(owner, "infoblox", prod())
    assert r["status"] == "succeeded" and r["rejected"] == 1 and r["accepted"] == 3
    c = Client(app, tenant["a"])
    res = {x["input"]: x for x in c.post("/api/v1/cti/indicators/lookup", json={"values": [fresh.upper(), old, undated, "never-listed-" + name() + ".example.org", "%%%"]}).json()["items"]}
    assert res[fresh.upper()]["verdict"] == "listed_current" and res[fresh.upper()]["normalized"] == fresh
    assert res[old]["verdict"] == "listed_context_only" and res[undated]["verdict"] == "listed_context_only"
    assert [v["verdict"] for k, v in res.items() if k.startswith("never")] == ["unknown"] and res["%%%"]["verdict"] == "invalid"
    # re-importing the old file later does not make the old observation fresh
    with owner.begin() as cx:
        cx.execute(text("UPDATE novrsoc.cti_sources SET cursor = '{}' WHERE key = 'infoblox'"))
    run(owner, "infoblox", feeds.infoblox_produce(lambda u, p: {"sha": "c2"} if "commits/HEAD" in u else {"tree": [{"type": "blob", "path": "phishing/list.csv"}]}, lambda u, p: csv_text, base="o/r"))
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [old]}).json()["items"][0]["verdict"] == "listed_context_only"
    listed = {i["value"]: i for i in c.get(f"/api/v1/cti/ioc/domains?q=example.org&limit=100").json()["items"]}
    assert listed[fresh]["freshness"] == "current" and listed[undated]["undated"] is True and listed[old]["freshness"] == "context_only"
    # an unfamiliar layout is quarantined as one record, never guessed at
    bad = feeds.parse_infoblox("colour,shape\nred,round\n", "x/odd.csv")
    assert len(bad) == 1 and isinstance(bad[0], runner.Bad)
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": ["a.example.org"] * 501}).status_code == 422


def test_misp_json_and_invictus_ioc_and_technique_files_map_separately_and_a_suspicious_ip_alone_is_not_phishing(app, owner, tenant, open_sources):
    dom, ipv = name("phish") + ".example.net", ip()
    misp = {"Event": {"Attribute": [{"type": "domain", "value": dom, "category": "Network activity", "comment": "phishing kit", "timestamp": str(int((NOW - timedelta(days=1)).timestamp()))},
                                    {"type": "ip-dst", "value": ipv, "timestamp": str(int(NOW.timestamp()))}, {"type": "comment", "value": "ignored"}]}}
    run(owner, "infoblox", feeds.infoblox_produce(lambda u, p: {"sha": "m1"} if "commits/HEAD" in u else {"tree": [{"type": "blob", "path": "misp/event.json"}]}, lambda u, p: json.dumps(misp), base="o/r"))
    c = Client(app, tenant["a"])
    assert dom in {i["value"] for i in c.get("/api/v1/cti/phishing/domains?limit=100").json()["items"]}
    assert ipv in {i["value"] for i in c.get("/api/v1/cti/ioc/ips?limit=100").json()["items"]}
    assert ipv not in {i["value"] for i in c.get("/api/v1/cti/phishing/domains?limit=100").json()["items"]}          # an IP never classifies a domain as phishing
    # Invictus: separate header sets
    actor = name("InvActor")
    tech = [intel.EntityRec("mitre_attack", "technique", name("t"), "Scripting", domain="enterprise", code="T1059")]
    with owner.begin() as cx:
        from app.cti.intel import EntityRec
        EntityRec("mitre_attack", "technique", "attack-pattern--inv-" + actor, "Scripting", domain="enterprise", code="T1059").apply(cx, None)
    ioc_csv = f"indicator,type,actor,date\n{name('ioc')}.example.com,domain,{actor},{NOW.strftime('%Y-%m-%d')}\n"
    tech_csv = f"actor,technique_id\n{actor},T1059\n{actor},TXXXX\n"
    files = {"iocs.csv": ioc_csv, "techniques.csv": tech_csv}
    tree = lambda u, p: {"sha": "i1"} if "commits/HEAD" in u else {"tree": [{"type": "blob", "path": k} for k in files]}   # noqa: E731
    r = run(owner, "invictus_ir", feeds.invictus_produce(tree, lambda u, p: files[u.rsplit("/", 1)[-1]], base="o/r"))
    assert r["status"] == "succeeded" and r["rejected"] >= 1                                                           # the unknown technique id is quarantined
    prof = c.get(f"/api/v1/cti/threat-actors/profiles?q={actor}").json()["items"]
    assert prof and prof[0]["technique_count"] == 1
    assert feeds.parse_invictus("foo,bar\n1,2\n", "odd.csv")[0].reason.startswith("unfamiliar")


# ---------------------------------------------------------------- Carpathian
def test_carpathian_snapshot_validates_holds_empty_or_shrunk_snapshots_and_expires_removed_members(app, owner, tenant, open_sources):
    ips = sorted({ip() for _ in range(40)})
    body = "\n".join(ips) + "\n# comment\n/etc/shadow\n"
    man = lambda text_, gen: {"generated_at": gen, "sha256": hashlib.sha256(text_.encode()).hexdigest(), "count": len([x for x in text_.splitlines() if x.strip() and not x.startswith("#")])}   # noqa: E731
    state = {"m": man(body, "2026-12-30T10:00:00Z"), "b": body}
    prod = lambda: feeds.carpathian_produce(lambda u, p: state["m"], lambda u, p: state["b"], manifest_url="https://x.invalid/manifest.json")   # noqa: E731
    assert run(owner, "carpathian", prod())["status"] == "succeeded"
    c = Client(app, tenant["a"])
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [ips[0]]}).json()["items"][0]["verdict"] == "listed_current"
    assert "/etc/shadow" not in c.get("/api/v1/cti/ioc/ips?limit=100").text                                         # a path pattern is context only, never an indicator
    # a digest mismatch is rejected and membership stays
    state["m"] = {**man(body, "2026-12-30T11:00:00Z"), "sha256": "0" * 64}
    assert run(owner, "carpathian", prod())["rejected"] == 1
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [ips[0]]}).json()["items"][0]["verdict"] == "listed_current"
    # an empty or collapsed snapshot is held: the previous membership is kept
    for gen, new_body in (("2026-12-30T12:00:00Z", "# nothing\n"), ("2026-12-30T13:00:00Z", "\n".join(ips[:5]) + "\n")):
        state["m"], state["b"] = man(new_body, gen), new_body
        assert run(owner, "carpathian", prod())["rejected"] == 1
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [ips[39]]}).json()["items"][0]["verdict"] == "listed_current"
    # a valid snapshot that drops a member expires only that member
    keep = "\n".join(ips[:-1]) + "\n"
    state["m"], state["b"] = man(keep, "2026-12-30T14:00:00Z"), keep
    assert run(owner, "carpathian", prod())["status"] == "succeeded"
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [ips[-1], ips[0]]}).json()["items"][0]["verdict"] == "unknown"
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [ips[0]]}).json()["items"][0]["verdict"] == "listed_current"
    # a failed fetch never removes anyone
    def boom(u, p):
        raise RuntimeError("down")
    assert run(owner, "carpathian", feeds.carpathian_produce(boom, boom, manifest_url="https://x.invalid/manifest.json"))["status"] == "failed"
    assert c.post("/api/v1/cti/indicators/lookup", json={"values": [ips[0]]}).json()["items"][0]["verdict"] == "listed_current"


# ---------------------------------------------------------------- phishing queue and threat matches (tenant data)
def test_phishing_submissions_are_private_redacted_and_never_visited_and_matches_need_a_current_indicator(app, owner, tenant, other, open_sources):
    c, o = Client(app, tenant["a"]), Client(app, other["a"])
    s = c.post("/api/v1/cti/phishing/submissions", json={"url": "https://user:pw@Evil.EXAMPLE.org/login?token=SECRET123&id=7#frag"})
    assert s.status_code == 201
    body = s.json()
    assert "SECRET123" not in json.dumps(body) and "pw" not in body["url"] and body["url"].endswith("token=REDACTED&id=REDACTED") and body["host"] == "evil.example.org"
    assert body["visited"] is False and body["state"] == "queued"
    assert o.get("/api/v1/cti/phishing/submissions").json()["total"] == 0 and c.get("/api/v1/cti/phishing/submissions").json()["total"] == 1
    assert c.post("/api/v1/cti/phishing/submissions", json={"url": "ftp://example.org/x"}).status_code == 422
    # threat matches: only a CURRENT indicator creates one
    cur, old, value = ip(), ip(), name("m") + ".example.com"
    with owner.begin() as cx:
        for v, days in ((cur, 1), (old, 60)):
            iid = cx.execute(text("INSERT INTO novrsoc.cti_indicators (itype, value) VALUES ('ip', :v) RETURNING id"), {"v": v}).scalar()
            cx.execute(text("INSERT INTO novrsoc.cti_indicator_obs (indicator_id, source_key, category, observed_at) VALUES (:i, 'infoblox', 'ioc', now() - make_interval(days => :d))"), {"i": iid, "d": days})
    ev = lambda i, v: {"event_id": i, "asset_ref": "srv-01", "timestamp": NOW.isoformat(), "indicator": v}   # noqa: E731
    batch = {"external_batch_id": name("ev"), "events": [ev("e1", cur), ev("e2", old), ev("e3", ip()), {"event_id": "bad"}]}
    r = c.post("/api/v1/cti/exposure/events", json=batch)
    assert r.status_code == 202 and r.json()["accepted"] == 3 and r.json()["rejected"] == 1
    assert c.post("/api/v1/cti/exposure/events", json=batch).json()["replayed"] is True
    ms = c.get("/api/v1/cti/exposure/threat-matches").json()
    assert ms["total"] == 1 and ms["items"][0]["indicator_value"] == cur and ms["items"][0]["priority"] == "P2" and ms["items"][0]["priority_rule"].startswith("P2:")
    assert o.get("/api/v1/cti/exposure/threat-matches").json()["total"] == 0
    mid = ms["items"][0]["id"]
    assert c.patch(f"/api/v1/cti/exposure/threat-matches/{mid}", json={"state": "dismissed"}).status_code == 422
    assert c.patch(f"/api/v1/cti/exposure/threat-matches/{mid}", json={"state": "dismissed", "reason": "test host"}).json()["state"] == "dismissed"
    assert o.patch(f"/api/v1/cti/exposure/threat-matches/{mid}", json={"state": "investigating"}).status_code == 404
    # the indicator ages out: the match is no longer current and is not a P2
    with owner.begin() as cx:
        cx.execute(text("UPDATE novrsoc.cti_indicator_obs SET observed_at = now() - interval '40 days' WHERE indicator_id = (SELECT id FROM novrsoc.cti_indicators WHERE value = :v)"), {"v": cur})
    aged = c.get("/api/v1/cti/exposure/threat-matches").json()["items"][0]
    assert aged["freshness"] == "stale" and aged["priority"] == "review"


# ---------------------------------------------------------------- CVE Program baseline
def baseline_zip(ids):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        for i in ids:
            z.writestr(f"cves/2099/{i[9:13]}xxx/{i}.json", json.dumps(cve_program_doc(i)))
        z.writestr("cves/2099/broken/CVE-2099-0000.json", "{not json")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    return outer.getvalue()


def test_the_cve_program_baseline_loads_pins_the_commit_and_incremental_runs_follow(app, owner, tenant, live, tmp_path):
    ids = [cve_id(), cve_id()]
    rel = {"tag_name": "cve_2099-12-30_0000Z", "assets": [{"name": "2099-12-30_all_CVEs_at_midnight.zip.zip", "browser_download_url": "https://example.invalid/a.zip"}]}

    def get(url, params):
        if url.endswith("/releases/latest"):
            return rel
        if "/commits/" in url:
            return {"sha": "basecommit"}
        raise AssertionError(url)

    def download(url):
        p = tmp_path / "baseline.zip"
        p.write_bytes(baseline_zip(ids))
        return str(p)
    # without a downloader the run still refuses (baseline_required)
    assert runner.run_source(owner, "cve_program", runner.cve_program_produce(get))["status"] == "failed"
    r = runner.run_source(owner, "cve_program", runner.cve_program_produce(get, download))
    assert r["status"] == "succeeded" and r["accepted"] == 2 and r["rejected"] == 1
    with owner.connect() as c:
        cur = c.execute(text("SELECT cursor FROM novrsoc.cti_sources WHERE key = 'cve_program'")).scalar()
        assert cur["commit"] == "basecommit"
        assert c.execute(text("SELECT count(*) FROM novrsoc.cti_cves WHERE cve_id = ANY(:i)"), {"i": ids}).scalar() == 2
    assert not (tmp_path / "baseline.zip").exists()                                                             # the temporary download is removed
    # the next run is incremental from the pinned commit (nothing changed upstream)
    head = lambda url, params: {"sha": "basecommit"}   # noqa: E731
    assert runner.run_source(owner, "cve_program", runner.cve_program_produce(head, download))["status"] == "unchanged"
