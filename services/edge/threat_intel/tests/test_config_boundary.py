"""The feeder's configuration boundary: invalid sources are skipped and reported, never polled; nothing arbitrary is fetched."""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path[:0] = [os.path.dirname(HERE), HERE, os.path.join(ROOT, "packages", "contracts", "python")]
from novrsoc_ti.feeder import run_once, validate_source  # noqa: E402
from novrsoc_ti.taxii import TaxiiError  # noqa: E402

TOKEN = os.path.abspath("/etc/novrsoc-ti/org.token")
TAXII = {"name": "isac-feed", "api_root": "https://taxii.example.org/api1/", "collection_id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116",
         "token_file": TOKEN, "enabled": True}


class Boundary(unittest.TestCase):
    def test_a_well_formed_taxii_source_is_accepted(self):
        self.assertEqual(validate_source(TAXII, {}), [])

    def test_plain_http_credentials_query_and_private_hosts_are_refused(self):
        for root in ("http://taxii.example.org/api1/", "https://u:p@taxii.example.org/api1/", "https://taxii.example.org/api1/?x=1",
                     "https://127.0.0.1/api1/", "https://10.0.0.5/api1/", "https://169.254.169.254/latest/", "https://localhost/api1/"):
            self.assertTrue(validate_source({**TAXII, "api_root": root}, {}), root)

    def test_allowed_hosts_restricts_when_present(self):
        self.assertTrue(validate_source(TAXII, {"allowed_hosts": ["other.example.org"]}))
        self.assertEqual(validate_source(TAXII, {"allowed_hosts": ["taxii.example.org"]}), [])

    def test_unknown_kind_and_inline_secrets_paths_and_ranges_are_refused(self):
        self.assertTrue(validate_source({**TAXII, "kind": "custom"}, {}))
        self.assertTrue(validate_source({**TAXII, "token_file": "relative.token"}, {}))
        self.assertTrue(validate_source({**TAXII, "page_size": 100000}, {}))
        self.assertTrue(validate_source({**TAXII, "name": "Bad Name"}, {}))

    def test_abusech_sources_take_no_url_and_need_a_key_file(self):
        tf = {"name": "threatfox", "kind": "threatfox", "token_file": TOKEN, "auth_key_file": os.path.abspath("/etc/novrsoc-ti/abusech.key"), "enabled": True}
        self.assertEqual(validate_source(tf, {}), [])
        self.assertTrue(validate_source({**tf, "api_root": "https://elsewhere.example/"}, {}))
        self.assertTrue(validate_source({k: v for k, v in tf.items() if k != "auth_key_file"}, {}))
        self.assertTrue(validate_source({**tf, "days": 30}, {}))

    def test_invalid_sources_are_skipped_and_reported_without_values(self):
        events = []
        cfg = {"api_url": "https://api.example.test", "state_file": os.path.abspath("/nonexistent/state.json"),
               "sources": [{**TAXII, "api_root": "http://taxii.example.org/api1/"}]}
        out = run_once(cfg, lambda e, f: events.append((e, f)))
        self.assertEqual(out["isac-feed"]["error"], "invalid_configuration")
        self.assertEqual(events[0][0], "source_invalid")

    def test_duplicate_names_are_refused(self):
        events = []
        with tempfile.TemporaryDirectory() as d:
            token = os.path.join(d, "org.token")
            with open(token, "w") as f:
                f.write("nsk_test")
            src = {**TAXII, "token_file": token}
            cfg = {"api_url": "https://api.example.test", "state_file": os.path.join(d, "state.json"), "sources": [src, dict(src)]}

            class Down:
                def api_root(self, _url):
                    raise TaxiiError("down")

            run_once(cfg, lambda e, f: events.append((e, f)), client_factory=lambda s: Down(), sink=object())
        self.assertEqual([e for e, _ in events].count("source_invalid"), 1)   # the second use of the name


if __name__ == "__main__":
    unittest.main()
