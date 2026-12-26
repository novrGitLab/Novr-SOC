"""Tests for the VLM engines worker's decisions: scope and route enforcement before any packet, target limits, domain confinement and the
health layers. No tool runs and no network is used; addresses and names are documentation ranges and reserved test domains."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "vms-worker"))
import vlm_engines as v  # noqa: E402


class FakeApi:
    def __init__(self):
        self.calls, self.vlm_calls = [], []

    def call(self, path, body=None):
        self.calls.append((path, body))
        return 200, {}

    def vlm(self, path, body=None):
        self.vlm_calls.append((path, body))
        return 200, {}


def cfg(allowed="203.0.113.0/24", **env):
    return v.Config({"VMS_ALLOWED_NETWORKS": allowed, **env})


def nmap_job(targets, protected=()):
    return {"job_id": "j1", "activity": "ports", "profile": "standard", "protected_networks": list(protected),
            "targets": [{"kind": "ip", "value": t} for t in targets]}


class Nmap(unittest.TestCase):
    def run_job(self, job, config):
        api = FakeApi()
        with mock.patch.object(v, "run_tool", side_effect=AssertionError("a tool must not run for a refused target")) as rt:
            out = v.run_nmap_job(api, job, config, lambda: False)
        return api, rt, out

    def test_target_outside_the_declared_route_is_not_attempted(self):
        api, rt, (outcome, detail) = self.run_job(nmap_job(["198.51.100.10"]), cfg())
        rt.assert_not_called()
        self.assertEqual(outcome, "failed")
        results = [b for p, b in api.calls if p.endswith("/results")][0]
        self.assertEqual(results["per_target_outcome"], {"198.51.100.10": "no_route"})

    def test_range_overlapping_a_protected_network_is_refused_whole(self):
        api, rt, (outcome, _) = self.run_job(nmap_job(["203.0.113.0/25"], protected=["203.0.113.64/28"]), cfg())
        rt.assert_not_called()
        results = [b for p, b in api.calls if p.endswith("/results")][0]
        self.assertEqual(results["per_target_outcome"]["203.0.113.0/25"], "refused_out_of_scope")

    def test_a_hostname_is_not_scanned_and_nothing_is_reported_up(self):
        api, rt, (outcome, _) = self.run_job(nmap_job(["host.example.test"]), cfg())
        rt.assert_not_called()
        self.assertEqual(outcome, "failed")
        self.assertEqual(api.vlm_calls, [])

    def test_no_declared_route_means_nmap_does_not_run(self):
        api = FakeApi()
        with mock.patch.object(v, "run_tool", side_effect=AssertionError):
            out, detail = v.run_nmap_job(api, nmap_job(["203.0.113.5"]), v.Config({}), lambda: False)
        self.assertEqual(out, "failed")
        self.assertIn("VMS_ALLOWED_NETWORKS", detail)

    def test_targets_beyond_the_per_job_limit_are_not_run(self):
        config = cfg(VLM_MAX_TARGETS_PER_JOB="2")
        ran = []
        with mock.patch.object(v, "run_tool", side_effect=lambda args, *_: ran.append(args[-1]) or "<nmaprun></nmaprun>"):
            v.run_nmap_job(FakeApi(), nmap_job(["203.0.113.1", "203.0.113.2", "203.0.113.3"]), config, lambda: False)
        self.assertEqual(ran, ["203.0.113.1", "203.0.113.2"])

    def test_nmap_is_connect_scan_only_with_no_scripts_or_os_detection(self):
        for profile in ("discovery", "standard", "full"):
            args = v.nmap_args(profile, 100, "203.0.113.5")
            self.assertNotIn("-sS", args)
            self.assertNotIn("-O", args)
            self.assertFalse(any(a.startswith("--script") or a == "-sC" or a == "-A" for a in args))
            self.assertEqual(args[-2:], ["--", "203.0.113.5"])           # the target can never be read as an option
        self.assertIn("-sT", v.nmap_args("standard", 100, "203.0.113.5"))


class External(unittest.TestCase):
    def test_only_names_under_the_scope_entry_are_resolved(self):
        seen = {}

        def fake(args, stdin, poll, timeout=0):
            if args[0] == "subfinder":
                return '{"host":"www.example.test"}\n{"host":"evil.other.test"}\n{"host":"example.test.attacker.test"}\n'
            if args[0] == "dnsx":
                seen["dnsx"] = stdin.split("\n")
                return ""
            raise AssertionError(args)
        job = {"job_id": "j2", "activity": "discovery", "targets": [{"kind": "domain", "value": "example.test"}]}
        with mock.patch.object(v, "run_tool", side_effect=fake):
            v.run_external_job(FakeApi(), job, cfg(), lambda: False)
        self.assertEqual(sorted(seen["dnsx"]), ["example.test", "www.example.test"])

    def test_an_ip_target_is_not_discovered_as_a_domain(self):
        api = FakeApi()
        job = {"job_id": "j3", "activity": "discovery", "targets": [{"kind": "ip", "value": "203.0.113.5"}]}
        with mock.patch.object(v, "run_tool", side_effect=AssertionError):
            out, _ = v.run_external_job(api, job, cfg(), lambda: False)
        self.assertEqual(out, "failed")


class Health(unittest.TestCase):
    def test_missing_tool_reports_failure_and_missing_route_reports_unreachable(self):
        rows = v.engine_reports(None, {"nmap": "7.95", "subfinder": None, "dnsx": "unknown", "httpx": "1.6.9"})
        state = {(r["engine"], r["layer"]): r["state"] for r in rows}
        self.assertEqual(state[("subfinder", "installed")], "fail")
        self.assertEqual(state[("dnsx", "functional")], "fail")
        self.assertEqual(state[("nmap", "reachable")], "fail")
        self.assertEqual(state[("httpx", "functional")], "ok")

    def test_rate_limits_are_bounded(self):
        for bad in ("0", "1001"):
            with self.assertRaises(SystemExit):
                cfg(VLM_NMAP_MAX_RATE=bad)

    def test_a_declared_network_wider_than_slash_8_is_refused(self):
        with self.assertRaises(SystemExit):
            v.Config({"VMS_ALLOWED_NETWORKS": "0.0.0.0/0"})


if __name__ == "__main__":
    unittest.main()
