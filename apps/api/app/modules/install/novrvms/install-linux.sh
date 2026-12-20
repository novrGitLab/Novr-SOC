#!/bin/sh
# NovrVMS Agent installer (Linux, systemd). Run as root from the directory that holds novrvms_agent.py.
# Requires the NovrAgent device file /etc/novragent/device.env (written by the NovrAgent installer at enrollment).
# Remediation stays DISABLED; to allow approved package upgrades set "remediation_enabled": true in /etc/novrvms/agent.json yourself.
set -eu
umask 077
[ "$(id -u)" -eq 0 ] || { echo 'Run as root.' >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo 'python3 (3.8 or newer) is required.' >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo 'python3 3.8 or newer is required.' >&2; exit 1; }
[ -f /etc/novragent/device.env ] || { echo 'No NovrAgent device file (/etc/novragent/device.env): enroll with the NovrAgent installer first.' >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
install -d -m 0755 /opt/novrvms
install -d -m 0700 /etc/novrvms /var/lib/novrvms
install -m 0755 "$HERE/novrvms_agent.py" /opt/novrvms/novrvms_agent.py
[ -f /etc/novrvms/agent.json ] || printf '{\n  "remediation_enabled": false\n}\n' > /etc/novrvms/agent.json
cat > /etc/systemd/system/novrvms-agent.service <<'UNIT'
[Unit]
Description=NovrVMS Agent (endpoint vulnerability assessment)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/novrvms/novrvms_agent.py run
Restart=on-failure
RestartSec=30
UMask=0077
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/novrvms-agent.service
systemctl daemon-reload
systemctl enable --now novrvms-agent.service
echo 'NovrVMS Agent installed and started. Check: python3 /opt/novrvms/novrvms_agent.py diagnostics'
