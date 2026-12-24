"""Greenbone service identification (replaces the separate nmap pass) and profile -> scan configuration mapping.

    python -m unittest test_greenbone_services
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import worker  # noqa: E402

REPORT = """<report><report><results>
<result><host>192.0.2.10<hostname>app.test</hostname></host><port>22/tcp</port><threat>Log</threat>
  <nvt oid="1.3.6.1.4.1.25623.1.0.10330"><name>Services</name></nvt><description>An SSH server is running on this port.
second line</description></result>
<result><host>192.0.2.10</host><port>22/tcp</port><threat>Log</threat><nvt oid="x"><name>Services</name></nvt><description>duplicate</description></result>
<result><host>192.0.2.10</host><port>443/tcp</port><threat>Log</threat><nvt oid="1.3.6.1.4.1.25623.1.0.10330"><name>Services</name></nvt>
  <description>A TLScustom server answered</description></result>
<result><host>192.0.2.10</host><port>general/tcp</port><threat>Log</threat><nvt oid="1.3.6.1.4.1.25623.1.0.10330"><name>Services</name></nvt></result>
<result><host>192.0.2.10</host><port>80/tcp</port><threat>High</threat><nvt oid="1.2.3"><name>A vulnerability</name></nvt></result>
<result><host>192.0.2.10</host><port>8080/tcp</port><threat>Log</threat><nvt oid="9.9.9"><name>Something else</name></nvt></result>
<result><host>198.51.100.7</host><port>25/tcp</port><threat>Log</threat><nvt oid="1.3.6.1.4.1.25623.1.0.10330"><name>Services</name></nvt></result>
</results></report></report>"""


class Services(unittest.TestCase):
    def test_log_level_detections_become_service_observations_once_per_port(self):
        out = worker.openvas_services(REPORT, attribute=lambda ip, name: ip if ip == '192.0.2.10' else None)
        self.assertEqual([(s['port'], s['protocol']) for s in out], [(22, 'tcp'), (443, 'tcp')])
        self.assertEqual(out[0]['product'], 'An SSH server is running on this port.')   # first line only
        self.assertTrue(all(s['host'] == '192.0.2.10' for s in out))                        # the unsubmitted host is never attributed

    def test_vulnerabilities_are_not_services_and_unreadable_xml_raises(self):
        out = worker.openvas_services(REPORT, attribute=lambda ip, name: ip)
        self.assertNotIn(80, [s['port'] for s in out])
        self.assertNotIn(8080, [s['port'] for s in out])
        with self.assertRaises(Exception):
            worker.openvas_services('<not xml')

    def test_every_profile_maps_to_a_scan_configuration(self):
        self.assertEqual(set(worker.GVM_CONFIG_IDS), {'discovery', 'standard', 'full'})
        self.assertEqual(worker.GVM_CONFIG_IDS['standard'], worker.GVM_CONFIG_ID)
        self.assertEqual(len(set(worker.GVM_CONFIG_IDS.values())), 3)


if __name__ == '__main__':
    unittest.main()
