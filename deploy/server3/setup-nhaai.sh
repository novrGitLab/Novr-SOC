#!/bin/sh
# Server 3: NHAAI private inference host. Idempotent; run as root. No WireGuard, no browser IDE.
#   * Ollama (pinned version), loopback only, one request at a time, all cores for the one model
#   * nginx: TLS 1.2+, mutual TLS (private CA), bearer token, source allow-list = Server 2, inference endpoints only
#   * private CA + server and client certificates (CA key stays on this host, 0400 root)
#   * ufw: SSH as before, 443 from Server 2 only, everything else refused
# Secrets (token, keys) are generated here and never printed.
set -eu
OLLAMA_VERSION="${OLLAMA_VERSION:-0.40.16}"
MODEL="${NHAAI_MODEL:-qwen2.5:1.5b}"
# Both addresses are deployment inputs (never committed): SERVER2_IP = the NHAAI worker host that may connect,
# SERVER3_IP = this host's address as Server 2 reaches it (certificate SAN, nginx server_name).
: "${SERVER2_IP:?set SERVER2_IP to the address of the NHAAI worker host (Server 2)}"
: "${SERVER3_IP:?set SERVER3_IP to this host's address as Server 2 reaches it}"
case "$SERVER2_IP$SERVER3_IP" in *[!0-9a-fA-F.:]*) echo "SERVER2_IP / SERVER3_IP must be plain IP addresses" >&2; exit 2;; esac
SRC="$(cd "$(dirname "$0")" && pwd)"
umask 077

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx curl openssl ufw >/dev/null

# ---- Ollama, loopback only
if ! command -v ollama >/dev/null || ! ollama --version 2>/dev/null | grep -q "$OLLAMA_VERSION"; then
    curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION="$OLLAMA_VERSION" sh
fi
install -d -m 0755 /etc/systemd/system/ollama.service.d
cat > /etc/systemd/system/ollama.service.d/nhaai.conf <<'EOF'
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_KEEP_ALIVE=30m"
Environment="OLLAMA_CONTEXT_LENGTH=8192"
EOF
systemctl daemon-reload
systemctl enable --now ollama
systemctl restart ollama
for i in $(seq 1 30); do curl -fs http://127.0.0.1:11434/api/version >/dev/null && break; sleep 1; done
ollama list | grep -q "^${MODEL} " || ollama pull "$MODEL"

# ---- private CA and certificates
D=/etc/novrsoc-nhaai/tls
install -d -m 0750 -o root -g www-data /etc/novrsoc-nhaai "$D"
if [ ! -f "$D/ca.key" ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 1825 -subj "/CN=NovrSOC NHAAI private CA" \
        -keyout "$D/ca.key" -out "$D/ca.pem" 2>/dev/null
fi
if [ ! -f "$D/server.key" ]; then
    openssl req -newkey rsa:3072 -nodes -subj "/CN=nhaai.novrsoc.internal" -keyout "$D/server.key" -out "$D/server.csr" 2>/dev/null
    printf 'subjectAltName=DNS:nhaai.novrsoc.internal,IP:%s\nextendedKeyUsage=serverAuth\n' "$SERVER3_IP" > "$D/server.ext"
    openssl x509 -req -in "$D/server.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -days 825 -extfile "$D/server.ext" \
        -out "$D/server.pem" 2>/dev/null
fi
if [ ! -f "$D/client.key" ]; then
    openssl req -newkey rsa:3072 -nodes -subj "/CN=novrsoc-server2-nhaai-worker" -keyout "$D/client.key" -out "$D/client.csr" 2>/dev/null
    printf 'extendedKeyUsage=clientAuth\n' > "$D/client.ext"
    openssl x509 -req -in "$D/client.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -days 825 -extfile "$D/client.ext" \
        -out "$D/client.pem" 2>/dev/null
fi
chmod 0400 "$D"/*.key; chmod 0444 "$D"/*.pem
chgrp www-data "$D/server.key"; chmod 0440 "$D/server.key"

# ---- bearer token (generated once; nginx map file; copied to Server 2 by the operator procedure, never printed)
if [ ! -f /etc/novrsoc-nhaai/proxy.token ]; then
    openssl rand -hex 32 > /etc/novrsoc-nhaai/proxy.token
fi
chmod 0400 /etc/novrsoc-nhaai/proxy.token
printf '"Bearer %s" 1;\n' "$(cat /etc/novrsoc-nhaai/proxy.token)" > /etc/nginx/nhaai-token.map
chown root:www-data /etc/nginx/nhaai-token.map; chmod 0640 /etc/nginx/nhaai-token.map

# ---- nginx
sed -e "s/__SERVER2_IP__/${SERVER2_IP}/" -e "s/__SERVER3_IP__/${SERVER3_IP}/" "$SRC/nginx-nhaai.conf" > /etc/nginx/sites-available/nhaai
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/nhaai /etc/nginx/sites-enabled/nhaai
sed -i 's/^\s*# *server_tokens off;/\tserver_tokens off;/' /etc/nginx/nginx.conf
nginx -t
systemctl enable nginx
systemctl reload nginx || systemctl restart nginx

# ---- firewall
ufw --force default deny incoming
ufw --force default allow outgoing
ufw allow 22/tcp comment 'SSH (unchanged exposure)'
ufw allow from "$SERVER2_IP" to any port 443 proto tcp comment 'NHAAI inference: Server 2 only'
ufw --force enable

echo "nhaai_setup_ok model=${MODEL} ollama=$(ollama --version | tail -1)"
