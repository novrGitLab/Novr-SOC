"""Supervisor tests with STUBBED system commands (dpkg, systemctl, ip). They prove the report logic, not behaviour on a real host."""
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

SUPERVISOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "apps", "api", "app", "modules", "install", "novrvms", "novragent-supervisor.sh")
HERE = os.path.dirname(os.path.abspath(__file__))
BASH = shutil.which("sh") or shutil.which("bash")


def stub(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", newline="\n") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)


@unittest.skipUnless(BASH, "no POSIX shell")
class Supervisor(unittest.TestCase):
    def report(self, *, wazuh="active", greenbone=None, ip_lines="2: eth0    inet 10.1.2.3/24 brd x scope global eth0\n2: eth0    inet6 fe80::1/64 scope link\n1: lo inet 127.0.0.1/8"):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        installed = {"wazuh-agent": "5.0.0"}
        if greenbone is not None:
            installed["openvas-scan-agent"] = "1.4.2"
        stub(d, "dpkg-query", 'for a in "$@"; do last="$a"; done\ncase "$last" in\n' +
             "".join(f'  {k}) printf "install ok installed {v}";;\n' for k, v in installed.items()) + "  *) exit 1;;\nesac")
        stub(d, "dpkg", 'case "$2" in\n  wazuh-agent) echo /lib/systemd/system/wazuh-agent.service;;\n  openvas-scan-agent) echo /usr/lib/systemd/system/gb-agent.service;;\nesac')
        stub(d, "systemctl", 'case "$2" in\n  wazuh-agent.service) echo ' + wazuh + ';;\n  gb-agent.service) echo ' + (greenbone or "inactive") + ';;\nesac')
        stub(d, "ip", f"cat <<'X'\n{ip_lines}\nX")
        env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"])
        out = subprocess.run([BASH, SUPERVISOR, "--print"], capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def comps(self, rep):
        return {c["component"]: c for c in rep["components"]}

    def test_wazuh_running_greenbone_not_installed_are_reported_independently(self):
        c = self.comps(self.report(wazuh="active"))
        self.assertEqual((c["wazuh"]["state"], c["wazuh"]["version"]), ("running", "5.0.0"))
        self.assertEqual(c["greenbone_agent"]["state"], "not_installed")

    def test_a_failed_wazuh_agent_does_not_change_the_greenbone_state(self):
        c = self.comps(self.report(wazuh="failed", greenbone="active"))
        self.assertEqual((c["wazuh"]["state"], c["greenbone_agent"]["state"]), ("failed", "running"))
        self.assertEqual(c["greenbone_agent"]["version"], "1.4.2")

    def test_a_stopped_greenbone_agent_is_reported_stopped(self):
        self.assertEqual(self.comps(self.report(greenbone="inactive"))["greenbone_agent"]["state"], "stopped")

    def test_interfaces_exclude_loopback_and_keep_both_families(self):
        rep = self.report()
        eth = next(i for i in rep["interfaces"] if i["name"] == "eth0")
        self.assertEqual(sorted(eth["addresses"]), ["10.1.2.3", "fe80::1"])
        self.assertFalse(any(i["name"].startswith("lo") for i in rep["interfaces"]))

    def test_an_unenrolled_device_sends_nothing(self):
        out = subprocess.run([BASH, SUPERVISOR], capture_output=True, text=True, timeout=30,
                             env=dict(os.environ, NOVRAGENT_CONF="/nonexistent/device.env"))
        self.assertEqual(out.returncode, 2)
        self.assertIn("not enrolled", out.stderr)


if __name__ == "__main__":
    unittest.main()
