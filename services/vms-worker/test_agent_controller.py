"""MOCK tests for the Greenbone Agent Controller read side. No controller is involved: the XML follows the GMP 22.8 reference."""
import unittest
import xml.etree.ElementTree as ET

import agent_controller as ac
import gmp

RESPONSE = """<get_agents_response status="200" status_text="OK">
  <agent id="a1b2c3d4-0000-4000-8000-000000000001"><name>GAT-29</name><hostname>GAT-29</hostname><agent_id>GAT-29-p0MPX0FT</agent_id>
    <authorized>1</authorized><connection_status>active</connection_status><last_update>2026-12-20T10:00:00Z</last_update>
    <last_updater_heartbeat>2026-12-20T11:59:30Z</last_updater_heartbeat><scanner id="s1"><name>Agent Controller</name></scanner>
    <ip>10.0.0.5</ip><ip>fe80::1</ip><agent_version>1.2.3</agent_version><updater_version>1.0.0</updater_version>
    <operating_system>Ubuntu 24.04</operating_system><architecture>amd64</architecture><agent_update_available>1</agent_update_available></agent>
  <agent id="a1b2c3d4-0000-4000-8000-000000000002"><hostname>OLD-PC</hostname><agent_id>OLD-PC-x</agent_id><authorized>0</authorized>
    <connection_status>inactive</connection_status></agent>
  <agent><hostname>no-id</hostname></agent>
  <agent_count>3<filtered>3</filtered></agent_count></get_agents_response>"""


class ParseAgents(unittest.TestCase):
    def test_documented_fields_are_normalised_and_unidentifiable_elements_skipped(self):
        agents = ac.parse_agents(ET.fromstring(RESPONSE))
        self.assertEqual([a.agent_id for a in agents], ["GAT-29-p0MPX0FT", "OLD-PC-x"])
        a = agents[0]
        self.assertTrue(a.authorized and a.connected and a.update_available)
        self.assertEqual((a.hostname, a.ips, a.scanner_id, a.architecture), ("GAT-29", ("10.0.0.5", "fe80::1"), "s1", "amd64"))
        self.assertIsNotNone(a.last_heartbeat)

    def test_unauthorised_and_inactive_agents_are_never_connected(self):
        b = ac.parse_agents(ET.fromstring(RESPONSE))[1]
        self.assertFalse(b.authorized)
        self.assertFalse(b.connected)

    def test_unknown_connection_status_is_not_treated_as_connected(self):
        x = ET.fromstring('<r><agent id="u"><agent_id>x</agent_id><connection_status>weird</connection_status></agent></r>')
        self.assertFalse(ac.parse_agents(x)[0].connected)

    def test_snapshot_carries_no_secrets_and_is_bounded(self):
        snap = ac.snapshot(ac.parse_agents(ET.fromstring(RESPONSE)))
        self.assertEqual(len(snap), 2)
        self.assertNotIn("raw_fields", snap[0])
        self.assertTrue(all(len(s["ips"]) <= 16 for s in snap))


class RequestShapes(unittest.TestCase):
    """The requests are the GMP 22.8 shapes only."""

    def setUp(self):
        self.sent = []
        client = gmp.GmpClient.__new__(gmp.GmpClient)
        client.send_command = lambda xml: self.sent.append(xml) or ET.fromstring("<r status='200'/>")
        self.c = client

    def test_get_agents(self):
        self.c.get_agents()
        self.c.get_agents(agent_id="u1")
        self.assertEqual(self.sent, ["<get_agents/>", '<get_agents agent_id="u1"/>'])

    def test_create_agent_group(self):
        self.c.create_agent_group("g1", ["u1", "u2"], comment="c", scheduler_cron_time="0 2 * * *")
        self.assertEqual(self.sent[0], '<create_agent_group><name>g1</name><comment>c</comment><scheduler_cron_time>0 2 * * *</scheduler_cron_time>'
                                       '<agents><agent id="u1"/><agent id="u2"/></agents></create_agent_group>')

    def test_delete_agent_requires_ids(self):
        with self.assertRaises(gmp.GvmError):
            self.c.delete_agent([])
        self.c.delete_agent(["u1"])
        self.assertEqual(self.sent[0], '<delete_agent><agents><agent id="u1"/></agents></delete_agent>')

    def test_installer_instruction(self):
        self.c.get_agent_installer_instruction("s1", "https://ctl.example.invalid")
        self.assertEqual(self.sent[0], '<get_agent_installer_instruction scanner_id="s1" language="en" origin_url="https://ctl.example.invalid"/>')


if __name__ == "__main__":
    unittest.main()


class SyncPass(unittest.TestCase):
    """MOCK: a fake API and a fake GMP session. Proves what is sent, not that a controller works."""

    class Resp:
        def __init__(self, data): self.data = data
        def raise_for_status(self): pass
        def json(self): return self.data

    class Http:
        def __init__(self, controllers): self.controllers, self.posted = controllers, []
        def get(self, url, **kw): return SyncPass.Resp(self.controllers)
        def post(self, url, json=None, **kw):
            self.posted.append(json)
            return SyncPass.Resp({"updated": 0})

    class Session:
        def __init__(self, fail=None): self.fail = fail
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def authenticate(self, u, p): pass
        def get_agents(self):
            if self.fail: raise self.fail
            return ET.fromstring(RESPONSE)

    ENV = {"NOVRSOC_API_URL": "https://api.example.invalid", "VMS_WORKER_TOKEN": "t", "GVM_AGENT_CONTROLLER_ID": "c1"}

    def test_reachable_controller_posts_its_agents(self):
        import agent_sync
        http = self.Http([{"id": "c1"}])
        self.assertEqual(agent_sync.run(self.ENV, lambda env: self.Session(), http), 0)
        self.assertEqual((http.posted[0]["state"], len(http.posted[0]["agents"])), ("reachable", 2))

    def test_unreachable_controller_posts_a_state_not_agents(self):
        import agent_sync
        http = self.Http([{"id": "c1"}])
        err = type("GvmError", (Exception,), {})("socket closed")
        self.assertEqual(agent_sync.run(self.ENV, lambda env: self.Session(err), http), 1)
        self.assertEqual((http.posted[0]["state"], http.posted[0]["agents"]), ("unreachable", []))

    def test_auth_failure_is_its_own_state(self):
        import agent_sync
        http = self.Http([{"id": "c1"}])
        err = type("GvmResponseError", (Exception,), {"status": "400"})("authentication failed")
        agent_sync.run(self.ENV, lambda env: self.Session(err), http)
        self.assertEqual(http.posted[0]["state"], "auth_failed")

    def test_an_unregistered_controller_posts_nothing(self):
        import agent_sync
        http = self.Http([{"id": "other"}])
        self.assertEqual(agent_sync.run(self.ENV, lambda env: self.Session(), http), 3)
        self.assertEqual(http.posted, [])
