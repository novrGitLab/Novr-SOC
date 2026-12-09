"""abuse.ch sources (ThreatFox, URLhaus): converted to validated STIX indicators, the Auth-Key only in a header, bounded
answers, unsupported IOCs dropped, delivered through the same organization-bound sink as TAXII. No network is used."""
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path[:0] = [os.path.dirname(HERE), HERE, os.path.join(ROOT, "packages", "contracts", "python")]

from novrsoc_contracts import stix21  # noqa: E402
from novrsoc_ti import abusech  # noqa: E402
from novrsoc_ti.feeder import run_once  # noqa: E402
from novrsoc_ti.taxii import TaxiiError  # noqa: E402
from test_taxii import FakeSink  # noqa: E402

KEY = "test-auth-key-value"
THREATFOX = {"query_status": "ok", "data": [
    {"id": "1", "ioc": "198.51.100.7:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware": "win.cobalt_strike",
     "malware_printable": "Cobalt Strike", "confidence_level": 75, "first_seen": "2026-11-20 10:01:02 UTC", "last_seen": None, "tags": ["c2"]},
    {"id": "2", "ioc": "bad.example.test", "ioc_type": "domain", "threat_type": "payload_delivery", "confidence_level": 50,
     "first_seen": "2026-11-20 11:00:00 UTC"},
    {"id": "3", "ioc": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ioc_type": "sha256_hash",
     "threat_type": "payload", "first_seen": "2026-11-20 12:00:00 UTC"},
    {"id": "4", "ioc": "not-an-ip:80", "ioc_type": "ip:port"},
    {"id": "5", "ioc": "xyz", "ioc_type": "sha256_hash"}]}
URLHAUS = {"query_status": "ok", "urls": [
    {"id": "9", "url": "http://203.0.113.9/dl/x'.exe", "url_status": "online", "threat": "malware_download",
     "date_added": "2026-11-20 09:00:00 UTC", "urlhaus_reference": "https://urlhaus.abuse.ch/url/9/", "tags": ["exe"]}]}


class Opener:
    def __init__(self, answer, status=200, size=None):
        self.answer, self.status, self.size, self.requests = answer, status, size, []

    def open(self, req, timeout=None):
        self.requests.append(req)
        if self.status != 200:
            raise urllib.error.HTTPError(req.full_url, self.status, "refused", {}, None)
        body = b"x" * self.size if self.size else json.dumps(self.answer).encode()
        return io.BytesIO(body)


class AbuseCh(unittest.TestCase):
    def test_threatfox_iocs_become_valid_stix_and_bad_ones_are_dropped(self):
        op = Opener(THREATFOX)
        objs = abusech.threatfox(KEY, 1, opener=op)
        self.assertEqual(len(objs), 3)
        pats = {o["pattern"] for o in objs}
        self.assertIn("[ipv4-addr:value = '198.51.100.7']", pats)
        self.assertIn("[domain-name:value = 'bad.example.test']", pats)
        self.assertTrue(any("SHA-256" in p for p in pats))
        valid, rejected = stix21.normalize_bundle({"type": "bundle", "objects": objs})
        self.assertEqual((len(valid), len(rejected)), (3, 0))
        req = op.requests[0]
        self.assertEqual(req.get_header("Auth-key"), KEY)                 # header only
        self.assertNotIn(KEY, req.full_url)
        self.assertEqual(json.loads(req.data), {"query": "get_iocs", "days": 1})
        self.assertEqual(objs[0]["confidence"], 75)
        self.assertEqual(objs, abusech.threatfox(KEY, 1, opener=Opener(THREATFOX)))   # deterministic ids: dedup across runs

    def test_urlhaus_urls_are_data_quoted_and_never_fetched(self):
        op = Opener(URLHAUS)
        objs = abusech.urlhaus(KEY, 100, opener=op)
        self.assertEqual(objs[0]["pattern"], "[url:value = 'http://203.0.113.9/dl/x\\'.exe']")
        self.assertEqual(len(op.requests), 1)                              # only the provider's API, never the IOC URL
        self.assertIn("/limit/100/", op.requests[0].full_url)
        self.assertEqual(stix21.normalize_bundle({"type": "bundle", "objects": objs})[1], [])

    def test_refused_key_and_oversized_answers_fail_safely(self):
        with self.assertRaisesRegex(TaxiiError, "Auth-Key refused"):
            abusech.threatfox(KEY, opener=Opener(None, status=401))
        saved = abusech.MAX_BYTES
        abusech.MAX_BYTES = 100
        try:
            with self.assertRaisesRegex(TaxiiError, "exceeds"):
                abusech.urlhaus(KEY, opener=Opener(None, size=200))
        finally:
            abusech.MAX_BYTES = saved

    def test_feeder_delivers_through_the_organization_sink_and_skips_disabled_sources(self):
        with tempfile.TemporaryDirectory() as d:
            for name, v in (("key", KEY), ("token", "nsk_test")):
                with open(os.path.join(d, name), "w") as f:
                    f.write(v)
            cfg = {"api_url": "https://api.example.test", "state_file": os.path.join(d, "state.json"), "sources": [
                {"name": "threatfox", "kind": "threatfox", "enabled": True, "auth_key_file": os.path.join(d, "key"),
                 "token_file": os.path.join(d, "token")},
                {"name": "urlhaus", "kind": "urlhaus", "enabled": False, "auth_key_file": os.path.join(d, "key"),
                 "token_file": os.path.join(d, "token")}]}
            sink, logs = FakeSink(), []
            res = run_once(cfg, lambda e, f: logs.append((e, f)), sink=sink, abusech_opener=Opener(THREATFOX))
        self.assertEqual(res["threatfox"]["sent"], 3)
        self.assertNotIn("urlhaus", res)
        self.assertEqual(sink.calls[0][:3], ("nsk_test", "threatfox", "threatfox"))
        self.assertNotIn(KEY, json.dumps(logs))


if __name__ == "__main__":
    unittest.main()


def test_threatfox_posts_and_urlhaus_gets():
    """ThreatFox is queried with a JSON POST; URLhaus 'recent' with a GET (POST is refused with 405)."""
    import io
    from novrsoc_ti import abusech
    seen = []

    class Op:
        def open(self, req, timeout=None):
            seen.append((req.get_method(), req.data is not None, req.get_header("Auth-key")))
            return io.BytesIO(json.dumps({"query_status": "ok", "data": [], "urls": []}).encode())
    abusech.threatfox("k", 1, None, Op())
    abusech.urlhaus("k", 10, None, Op())
    assert seen == [("POST", True, "k"), ("GET", False, "k")]


def test_indicators_expire_after_their_ttl():
    from datetime import datetime, timedelta, timezone
    from novrsoc_ti import abusech
    o = abusech.indicator("ThreatFox", "ip:port", "198.51.100.7:443", name="x", confidence=50, first_seen="2026-11-01 10:00:00 UTC",
                          last_seen=None, reference="", labels=[], ttl_days=30)
    vu = datetime.strptime(o["valid_until"], "%Y-%m-%dT%H:%M:%S.000Z").replace(tzinfo=timezone.utc)
    assert o["valid_until"] > o["valid_from"]
    assert timedelta(days=29) < vu - datetime.now(timezone.utc) <= timedelta(days=30, minutes=1)


FEODO = [{"ip_address": "198.51.100.20", "port": 443, "status": "online", "malware": "QakBot", "first_seen": "2026-11-20 08:00:00",
          "last_online": "2026-12-05"},
         {"ip_address": "203.0.113.21", "port": 8080, "status": "offline", "malware": "Emotet", "first_seen": "2026-10-01 08:00:00",
          "last_online": "2026-10-20"},
         {"ip_address": "not-an-ip", "status": "online"}, "garbage"]


def test_feodo_is_keyless_a_get_and_yields_valid_stix_with_status_confidence():
    from novrsoc_ti import abusech
    seen = []

    class Op:
        def open(self, req, timeout=None):
            seen.append((req.get_method(), req.data, req.get_header("Auth-key"), req.full_url))
            return io.BytesIO(json.dumps(FEODO).encode())
    objs = abusech.feodo(None, Op())
    assert seen == [("GET", None, None, abusech.FEODO_URL)]                       # no key header, no body, fixed address
    assert [(o["pattern"], o["confidence"]) for o in objs] == [("[ipv4-addr:value = '198.51.100.20']", 90),
                                                               ("[ipv4-addr:value = '203.0.113.21']", 40)]
    assert stix21.normalize_bundle({"type": "bundle", "objects": objs})[1] == []
    assert objs[0]["external_references"][0]["source_name"] == "FeodoTracker"
    assert abusech.feodo(None, Op()) == objs                                       # deterministic ids: no duplicates across runs


def test_feodo_rejects_an_answer_that_is_not_a_list():
    from novrsoc_ti import abusech
    try:
        abusech.feodo(None, Opener({"not": "a list"}))
    except TaxiiError:
        return
    raise AssertionError("expected TaxiiError")


def test_feodo_source_is_keyless_in_the_boundary_and_delivered_when_enabled():
    from novrsoc_ti.feeder import validate_source
    base = {"name": "feodo", "kind": "feodo", "token_file": os.path.abspath("/etc/novrsoc-ti/org.token"), "enabled": True}
    assert validate_source(base, {}) == []
    assert validate_source({**base, "auth_key_file": os.path.abspath("/etc/novrsoc-ti/abusech.key")}, {})   # a key is refused
    assert validate_source({**base, "api_root": "https://elsewhere.example/"}, {})                           # no URL from config
    with tempfile.TemporaryDirectory() as d:
        token = os.path.join(d, "token")
        with open(token, "w") as f:
            f.write("nsk_test")
        cfg = {"api_url": "https://api.example.test", "state_file": os.path.join(d, "state.json"),
               "sources": [{**base, "token_file": token}, {**base, "name": "feodo-off", "token_file": token, "enabled": False}]}
        sink = FakeSink()
        res = run_once(cfg, lambda e, f: None, sink=sink, abusech_opener=Opener(FEODO))
    assert res["feodo"]["sent"] == 2 and "feodo-off" not in res
    assert sink.calls[0][:3] == ("nsk_test", "feodo", "feodo")


class FeodoSource(unittest.TestCase):
    """The module-level Feodo tests above, also collected by `unittest discover`."""

    def test_adapter_is_keyless_and_valid(self):
        test_feodo_is_keyless_a_get_and_yields_valid_stix_with_status_confidence()

    def test_non_list_answer_is_refused(self):
        test_feodo_rejects_an_answer_that_is_not_a_list()

    def test_boundary_and_delivery(self):
        test_feodo_source_is_keyless_in_the_boundary_and_delivered_when_enabled()
