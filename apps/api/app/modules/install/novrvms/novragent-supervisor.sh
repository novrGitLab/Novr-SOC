#!/bin/sh
# NovrAgent supervisor (Linux). Observes the vendor agents installed on THIS host and reports their local state to NovrSOC.
#
#   supervisor.sh            report once (run by a systemd timer about once a minute)
#   supervisor.sh --print    print the report JSON and exit; nothing is sent (diagnostics, tests)
#
# It does NOT install, replace or reconfigure anything, and one vendor agent's failure never changes how the other is read.
# NovrVMS Agent: /opt/novrvms/novrvms_agent.py and unit novrvms-agent.service (read-only observation; the agent reports its own health).
# Wazuh agent:    package `wazuh-agent`, unit `wazuh-agent.service`.
# Greenbone agent: package `openvas-scan-agent` (the package name in Greenbone's removal instructions); its service unit is read from the
#                  package's own file list, never assumed.
# Configuration:  /etc/novragent/device.env (mode 0600, root): NOVRAGENT_URL=https://... and NOVRAGENT_CREDENTIAL=<device credential>.
# The credential is sent only as an Authorization header read from a private file; it is never on a command line or in a log.
set -u
umask 077
CONF="${NOVRAGENT_CONF:-/etc/novragent/device.env}"
VERSION="1.0.0"

pkg_version() {   # $1 package -> version, or empty when not installed
    if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Status} ${Version}' "$1" 2>/dev/null | awk '$1=="install" && $3=="installed" {print $4}'
    elif command -v rpm >/dev/null 2>&1; then rpm -q --qf '%{VERSION}' "$1" 2>/dev/null | grep -v 'not installed'
    fi
}
pkg_units() {     # $1 package -> its systemd service unit names
    if command -v dpkg >/dev/null 2>&1; then dpkg -L "$1" 2>/dev/null
    elif command -v rpm >/dev/null 2>&1; then rpm -ql "$1" 2>/dev/null
    fi | sed -n 's#.*/\([A-Za-z0-9@._-]*\.service\)$#\1#p' | sort -u
}
state_of() {      # $1 package, $2 units (newline separated) -> not_installed | running | stopped | failed
    ver="$(pkg_version "$1")"
    [ -n "$ver" ] || { echo not_installed; return; }
    [ -n "$2" ] || { echo installed; return; }
    result=stopped
    for u in $2; do
        s="$(systemctl is-active "$u" 2>/dev/null)"
        case "$s" in active) echo running; return ;; failed) result=failed ;; esac
    done
    echo "$result"
}
safe() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._+:~@-' | cut -c1-80; }

component() {     # $1 name, $2 package, $3 units
    ver="$(safe "$(pkg_version "$2")")"
    st="$(state_of "$2" "$3")"
    printf '{"component":"%s","state":"%s","version":"%s"}' "$1" "$st" "$ver"
}

interfaces() {
    first=1
    ip -o addr show 2>/dev/null | awk '{print $2, $4}' | while read -r name cidr; do
        case "$name" in lo|lo:*) continue ;; esac
        printf '%s %s\n' "$name" "${cidr%%/*}"
    done | sort | awk '
        { a[$1] = a[$1] (a[$1] ? "," : "") "\"" $2 "\""; }
        END { n = 0; for (k in a) { gsub(/[^A-Za-z0-9._:-]/, "", k); printf "%s{\"name\":\"%s\",\"addresses\":[%s]}", (n++ ? "," : ""), k, a[k] } }'
}

novrvms_component() {   # the NovrVMS Agent: its own heartbeat to NovrSOC is authoritative; this is only what this host can see locally
    if [ ! -f /opt/novrvms/novrvms_agent.py ]; then printf '{"component":"novrvms","state":"not_installed","version":""}'; return; fi
    ver="$(safe "$(python3 /opt/novrvms/novrvms_agent.py version 2>/dev/null)")"
    case "$(systemctl is-active novrvms-agent.service 2>/dev/null)" in active) st=running ;; failed) st=failed ;; *) st=stopped ;; esac
    printf '{"component":"novrvms","state":"%s","version":"%s"}' "$st" "$ver"
}

report() {
    wz="$(component wazuh wazuh-agent "$(pkg_units wazuh-agent)")"
    gb="$(component greenbone_agent openvas-scan-agent "$(pkg_units openvas-scan-agent)")"
    nv="$(novrvms_component)"
    printf '{"version":"%s","components":[%s,%s,%s],"interfaces":[%s]}' "$VERSION" "$wz" "$gb" "$nv" "$(interfaces)"
}

evidence() {      # DeviceEvidence JSON for enrollment: observations only, the server decides what they identify
    hw="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null | tr 'A-F' 'a-f' | tr -cd '0-9a-f-' | cut -c1-64)"
    sn="$(cat /sys/class/dmi/id/product_serial 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-100)"
    macs="$(for f in /sys/class/net/*/address; do n="${f#/sys/class/net/}"; n="${n%/address}"; [ "$n" = lo ] && continue
            m="$(tr 'A-F' 'a-f' < "$f" 2>/dev/null)"; [ "${#m}" -eq 17 ] && [ "$m" != "00:00:00:00:00:00" ] && printf '"%s"\n' "$m"; done | paste -sd, -)"
    addrs="$(ip -o addr show 2>/dev/null | awk '$2 != "lo" {print $4}' | cut -d/ -f1 | tr -cd 'A-Fa-f0-9:.\n' | awk 'NF {printf "%s\"%s\"", (n++ ? "," : ""), $0}')"
    printf '{"hardware_uuid":%s,"serial":%s,"macs":[%s],"addresses":[%s],"platform":"linux","architecture":"%s"}' \
        "$([ -n "$hw" ] && printf '"%s"' "$hw" || printf null)" "$([ -n "$sn" ] && printf '"%s"' "$sn" || printf null)" "$macs" "$addrs" "$(uname -m | tr -cd 'A-Za-z0-9_-')"
}

if [ "${1:-}" = "--evidence" ]; then evidence; echo; exit 0; fi
if [ "${1:-}" = "--print" ]; then report; echo; exit 0; fi

[ -r "$CONF" ] || { echo "novragent: $CONF is missing; this device is not enrolled" >&2; exit 2; }
# shellcheck disable=SC1090
. "$CONF"
[ -n "${NOVRAGENT_URL:-}" ] && [ -n "${NOVRAGENT_CREDENTIAL:-}" ] || { echo "novragent: device configuration is incomplete" >&2; exit 2; }
hdr="$(mktemp)"; trap 'rm -f "$hdr"' EXIT
printf 'Authorization: Bearer %s\n' "$NOVRAGENT_CREDENTIAL" > "$hdr"
code="$(report | curl -sS -o /dev/null -w '%{http_code}' --max-time 30 --proto '=https' --tlsv1.2 \
        -H @"$hdr" -H 'Content-Type: application/json' --data-binary @- "${NOVRAGENT_URL%/}/api/v1/novragent/heartbeat" 2>/dev/null)"
case "$code" in
    200) exit 0 ;;
    401) echo "novragent: the server refused this device credential (revoked or unknown)" >&2; exit 3 ;;
    *)   echo "novragent: heartbeat failed (HTTP ${code:-none})" >&2; exit 1 ;;
esac
