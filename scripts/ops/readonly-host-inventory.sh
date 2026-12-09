#!/bin/sh
# Read-only host inventory for asset onboarding. Run it on the host through access that is ALREADY authorised for that host
# (for example `ssh <alias> 'sh -s' < scripts/ops/readonly-host-inventory.sh`). It changes nothing: no sudo, no package or
# service command, no firewall, SSH or routing change, no file is written, and it reads no secret (no key, token, password,
# environment dump, or configuration file body). It prints to standard output only; keep the output with the onboarding record.
#
# Each section ends with its own marker line so a partial run is visible. A command that needs more privilege than the login has
# prints "not permitted" for that item: the answer is to record it as unknown, never to widen the account.
set -u

section() { printf '\n== %s\n' "$1"; }
try() { "$@" 2>/dev/null || echo "not available or not permitted: $1"; }

section "identity"
try hostname
try uname -srm
if [ -r /etc/os-release ]; then . /etc/os-release; echo "os: ${PRETTY_NAME:-unknown}"; fi
try uptime

section "resources"
try nproc
if [ -r /proc/meminfo ]; then grep -E '^(MemTotal|SwapTotal):' /proc/meminfo; fi
try df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay

section "network (addresses and routes only)"
try ip -br address
try ip route

section "listening sockets (names of processes only where the login may see them)"
try ss -tuln

section "services"
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' | sort
else
  echo "systemctl not available"
fi

section "containers (names, images and status; no environment, no inspect)"
if command -v docker >/dev/null 2>&1; then
  docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null || echo "not permitted: docker ps"
else
  echo "docker not installed"
fi

section "software versions"
for c in nginx apache2 openssl sshd python3 node php mysqld postgres; do
  if command -v "$c" >/dev/null 2>&1; then printf '%s: ' "$c"; "$c" -v 2>&1 | head -n 1 || true; fi
done
if command -v dpkg >/dev/null 2>&1; then echo "dpkg packages: $(dpkg -l 2>/dev/null | grep -c '^ii')"; fi
if command -v apt-get >/dev/null 2>&1; then
  echo "pending upgrades (simulation only): $(apt-get -s upgrade 2>/dev/null | grep -c '^Inst')"
fi

section "security posture (read-only facts)"
if [ -r /etc/ssh/sshd_config ]; then
  grep -E -i '^\s*(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|Port)\b' /etc/ssh/sshd_config
fi
if [ -r /etc/ssh/sshd_config.d ] || [ -d /etc/ssh/sshd_config.d ]; then
  cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -E -i '^\s*(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|Port)\b'
fi
echo "unattended-upgrades installed: $(dpkg -l unattended-upgrades 2>/dev/null | grep -c '^ii')"
echo "wazuh-agent installed: $(dpkg -l wazuh-agent 2>/dev/null | grep -c '^ii')"
echo "wazuh-agent active: $(systemctl is-active wazuh-agent 2>/dev/null || echo unknown)"

section "end"
echo "complete"
