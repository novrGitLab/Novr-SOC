#!/bin/sh
# Remove the NovrVMS Agent. The NovrAgent device credential (/etc/novragent) belongs to NovrAgent and is NOT removed here.
# To stop NovrSOC accepting this endpoint at all, also revoke it in NovrSOC (Assets > the endpoint > Revoke).
set -eu
[ "$(id -u)" -eq 0 ] || { echo 'Run as root.' >&2; exit 1; }
systemctl disable --now novrvms-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/novrvms-agent.service
systemctl daemon-reload
rm -rf /opt/novrvms /var/lib/novrvms
[ "${1:-}" = "--purge" ] && rm -rf /etc/novrvms
echo 'NovrVMS Agent removed (findings already in NovrSOC are kept).'
