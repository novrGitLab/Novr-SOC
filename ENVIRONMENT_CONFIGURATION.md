# NovrSOC MSSP release — environment configuration

Release `mssp20261126` (migration `0025_mssp_operations`). Every name below is read by the implemented code
(`apps/api/app/core/config.py` uses the prefix `NOVRSOC_`; outbound TLS settings use `<PREFIX>_CA_CERT`,
`<PREFIX>_TLS_SERVERNAME`, `<PREFIX>_CLIENT_CERT`, `<PREFIX>_CLIENT_KEY` from `apps/api/app/core/tls.py`).

**Rules.** No secret is ever written in this file, in Git, in a shell argument or in chat. Secrets live in files
(`0400`) or in root-only environment files (`0600`). Use the non-echoing procedures in §8.

Shorthand used below (Server 2):

```sh
cd /opt/novrsoc-v2/source/deploy/server2
CF="-f compose.yaml -f compose.greenbone-existing.yaml -f compose.web-tag.yaml"
P="--profile vms --profile greenbone --profile connectors --profile nhaai"
```

## 1. Status at handoff

| Item | State |
|---|---|
| Server 2 release | api, jobs, web on `mssp20261128`; vms-worker, vms-greenbone, connector-worker, nhai-worker on `mssp20261126`; schema `0026_client_admin_role` |
| Server 3 NHAAI inference | Ollama 0.40.16 on `127.0.0.1:11434`, model `qwen2.5:1.5b`; nginx 443 with mutual TLS + bearer token; ufw: 443 from the Server 2 address only |
| Server 1 legacy NHAI worker + Ollama | **retired 2026-11-27** (stopped and disabled; files and models kept for rollback, §9) |
| Credential vault | key installed; ready |
| Brevo email | **enabled** (key installed, authenticates; sender `soc@cybernovr.com` active). Domain `cybernovr.com` **not yet authenticated at Brevo** (duplicate DMARC records; §4) |
| Microsoft 365 / Google Workspace | **not configured** (needs NovrSOC app credentials, §5) |
| Brand Protection | `rdap` (RDAP + certificate transparency, public, no key); verified live 2026-11-27; no watch subject configured yet |
| Email Security DNS checks | `NOVRSOC_DOH_URL=https://cloudflare-dns.com/dns-query` (public, no key); verified live (`novrsoc.com`: score 30, no DMARC, no DKIM at known selectors) |
| Verified rule catalogue | 16 imported (sha256 `c147e1db...3c35`), **15 enabled**; `92213` held disabled until live events prove the `100210` tuning (§6) |
| SOAR live execution | off (`live_enabled=false`, bridge `adapter=simulated`, `allow_live=false`) |

## 2. Server 2 — `/etc/novrsoc-v2/api.env` (api and jobs containers)

Existing values were kept. New or changed by this release:

| Variable | Purpose | Required | Value source | State |
|---|---|---|---|---|
| `NOVRSOC_VAULT_KEY_FILE` | Path of the AES-256-GCM vault key (32 random bytes, base64) | Required for credential-based scans | Generated on Server 2 | `/run/novrsoc/vault.key` — installed |
| `NOVRSOC_VAULT_KEY_ID` | Key identifier stored with each ciphertext | Required with the vault | Fixed | `v1` |
| `NOVRSOC_EXPECTED_RULE_COUNT` | Number of operated Wazuh rules the catalogue must hold | Optional (default 16) | Owner | `16` |
| `NOVRSOC_BRAND_RESOLVER` | `unconfigured` / `rdap` (on-demand brand monitoring from the UI) | Optional | Fixed | `rdap` |
| `NOVRSOC_DOH_URL` | DNS-over-HTTPS JSON endpoint for SPF/DKIM/DMARC/MX checks | Optional | Public resolver | `https://cloudflare-dns.com/dns-query` |
| `NOVRSOC_MAIL_PROVIDER` | `disabled` / `brevo` | Optional | Owner | `brevo` |
| `NOVRSOC_BREVO_API_KEY_FILE` | Path of the Brevo API key file | Required when `brevo` | **Brevo (you)** | `/run/novrsoc/brevo.key` — installed by the owner |
| `NOVRSOC_MAIL_FROM` | Sender address verified at Brevo (owner's choice) | Required when `brevo` | **You** | `soc@cybernovr.com` |
| `NOVRSOC_MAIL_FROM_NAME` | Sender display name | Optional (default `NovrSOC`) | You | default |
| `NOVRSOC_SOC_NOTIFY_EMAIL` | Operations mailbox copied on SOC notifications | Optional | You | empty |
| `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED` | Gate for any external AI provider (also set in `nhai-worker.env`) | Optional | Fixed | `false` — **do not change** until DEC-2 approves evidence categories (NVIDIA NIM is selected under DEC-1) |
| `NOVRSOC_NHAI_BACKEND` | `ollama` (default) / `nim` (NVIDIA NIM primary, Ollama fallback) — `nhai-worker.env` only | Optional | Owner | `ollama` until the cutover |
| `NOVRSOC_NHAI_NIM_API_KEY_FILE` | Path of the file holding only the NVIDIA API key (mode 0400) — `nhai-worker.env` only | Required for `nim` | **Owner (already saved)** | `/run/novrsoc-nhaai/nim.key` |
| `NP_LLM_BASE_URL` (or `NIM_BASE_URL`) | NIM base URL; https, host ends in `.nvidia.com` | Optional | Fixed | `https://integrate.api.nvidia.com/v1` |
| `NP_BULK_MODEL` | NIM model identifier | Optional | Developer-supplied; confirm against the catalogue | `nvidia/nemotron-3.5-bolt-e4b` |
| `NOVRSOC_NHAI_NIM_ALLOWED_HOSTS` | Extra permitted NIM hosts (a self-hosted NIM) | Optional | Owner | empty |
| `NOVRSOC_NHAI_NIM_TIMEOUT_SECONDS` | Per-request NIM timeout (10 to 300) | Optional | Fixed | `60` |
| `NOVRSOC_TI_COUNTRY_DB` | Path of the local DB-IP Country Lite SQLite index the API reads for the indicator country estimate (read-only; missing file = "Unavailable") | Optional | Owner | `/run/novrsoc/geo/country.sqlite` |
| `NOVRSOC_TI_KEV_CORRELATION_MINUTES` | Interval of KEV-to-alert correlation in the jobs worker (0 = off; evidence only) | Optional | Owner | `0` |
| `NOVRSOC_TI_KEV_LOOKBACK_DAYS` | How far back each correlation run looks at alerts (1 to 90) | Optional | Fixed | `7` |
| `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` | Outbound evidence allow-list (comma-separated) | Optional | Management (DEC-2) | empty = nothing may leave |
| `NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY` | **Removed** (owner decision 2026-12-08: no token cap). Ignored if still set. | — | — | — |
| `NOVRSOC_MFA_ISSUER` | Name shown in authenticator apps | Optional | Fixed | `NovrSOC` |
| `NOVRSOC_MFA_REQUIRED_ROLES` | Roles that must have MFA to sign in | Optional | Management (DEC-7) | **empty** — enforcement off until policy and recovery are approved (`docs/public/MFA_RECOVERY.md`) |
| `NOVRSOC_RETENTION_INDICATORS_DAYS` / `NOVRSOC_RETENTION_AI_USAGE_DAYS` | Retention periods used by the dry run only | Optional | Management (DEC-12) | `0` = disabled |
| `NOVRSOC_RETENTION_DRY_RUN_INTERVAL_HOURS` | How often the jobs worker reports eligible rows | Optional | Fixed | `24` |
| `NOVRSOC_RETENTION_APPLY_ENABLED` | Reserved. No purge exists, so this has no effect | Optional | Fixed | `false` |

The MFA, usage and retention rows depend on migrations `0027_ai_usage_mfa` and `0028_retention_dry_runs`, which have **not**
been applied. Applying them is a separate, approved step. MFA also needs the vault key above (it encrypts authenticator
secrets); without it, enrolled accounts cannot sign in (`mfa_unavailable`).

Unchanged existing values that are reused (not shown): `NOVRSOC_DATABASE_URL`, `WAZUH_*`, `WAZUH_INDEXER_*`,
`NOVRSOC_SOAR_BRIDGE_*`, `NOVRSOC_NHAI_BACKEND`, `NOVRSOC_NHAI_MODEL`, `NOVRSOC_VMS_*`, `NOVRSOC_PLATFORM_HOSTS`,
`NOVRSOC_PUBLIC_PLATFORM_HOST`, `NOVRSOC_PORTAL_BASE_DOMAIN`.

Restart after a change: `docker compose $CF up -d --force-recreate api jobs`

## 3. Server 2 — `/etc/novrsoc-v2/connector.env` (connector-worker only)

The connector worker is the only process with provider secrets and provider egress. It also reads `api.env`.

| Variable | Purpose | Required | Value source | State |
|---|---|---|---|---|
| `NOVRSOC_M365_CLIENT_ID` | Application (client) id of NovrSOC's multi-tenant Entra app | For Microsoft 365 | **Microsoft Entra (you)** | missing |
| `NOVRSOC_M365_CLIENT_SECRET_FILE` | Path of the client secret file | For Microsoft 365 | **Microsoft Entra (you)** | missing |
| `NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE` | Path of the service-account JSON key | For Google Workspace | **Google Cloud (you)** | missing |
| `NOVRSOC_BRAND_RESOLVER` | Scheduled brand monitoring source | Optional | Fixed | `rdap` |
| `NOVRSOC_DOH_URL` | DNS-over-HTTPS endpoint | Optional | Public | Cloudflare |
| `NOVRSOC_CONNECTOR_INTERVAL_MINUTES` | Collection interval per connector | Optional (15) | — | 15 |
| `NOVRSOC_PROTECTION_INTERVAL_HOURS` | Brand monitoring / domain check interval | Optional (24) | — | 24 |

Secret files live in `/etc/novrsoc-v2/files/connectors/` (directory `0500`, files `0400`, owner `10001`), mounted at
`/run/novrsoc-connectors/`. Restart: `docker compose $CF --profile connectors up -d --force-recreate connector-worker`

## 4. Brevo transactional email

Used for: portal invitations (when "Email the link" is ticked), SOC case notifications, approval requests.

1. **Sending domain** (Brevo → Senders, Domains & Dedicated IPs → Domains → Add a domain), e.g. `novrsoc.com` or a
   subdomain such as `mail.novrsoc.com` (a subdomain keeps Brevo's reputation separate from your own mail). Brevo shows
   the exact values; publish them at your DNS provider:
   - the **Brevo code** TXT record on the domain (`brevo-code:...`);
   - the **DKIM** records Brevo lists (`brevo1._domainkey`, `brevo2._domainkey` CNAMEs, or one TXT key);
   - **SPF**: add `include:spf.brevo.com` to the domain's existing `v=spf1` record (one SPF record only);
   - **DMARC**: `_dmarc.<domain>` TXT, e.g. `v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>` (start with `p=none`
     if the domain already sends mail elsewhere).
   Click *Authenticate this domain*; wait until Brevo shows it authenticated. Then add the sender
   (Senders → Add a sender), e.g. `soc@<domain>`, named `NovrSOC`.
   You can check the published records from NovrSOC itself: Email security → add the domain → **Check now**.
2. **API key**: SMTP & API → API keys → Generate (name `novrsoc-server2`). Restrict it to Server 2: Security →
   Authorised IPs → add the Server 2 public address. Copy the key to your clipboard only, then install it on Server 2 with §8.1 as
   `/etc/novrsoc-v2/files/brevo.key` (the prompt does not echo; never paste it into chat, a ticket or a shell argument).
3. In `api.env`: `NOVRSOC_MAIL_PROVIDER=brevo`, `NOVRSOC_BREVO_API_KEY_FILE=/run/novrsoc/brevo.key`,
   `NOVRSOC_MAIL_FROM=<your verified sender>`; optionally `NOVRSOC_SOC_NOTIFY_EMAIL`.
4. Restart api and jobs (§2). Check (sends one message to the address you type):

```sh
read -r -p "Test recipient: " TO
docker compose $CF exec -T -e TO="$TO" api python -c "import os; from app.core.config import get_settings; from app.notify import email; print(email.send(get_settings(), [os.environ['TO']], 'NovrSOC email check', 'Brevo delivery works.'))"
# expected: sent
```

**Status check (sends nothing):** `docker compose $CF exec -T api python -m app.cli mail-check` reports authentication,
sender and domain state. On 2026-11-28: authenticated, sender active, domain `cybernovr.com` registered but not
authenticated. `cybernovr.com` publishes the Brevo code and both Brevo DKIM CNAMEs, but **two DMARC records**
(`v=DMARC1; p=none;` and `v=DMARC1; p=quarantine;`): a domain may have only one, so receivers ignore both. Delete one
(keep `v=DMARC1; p=quarantine; rua=mailto:<reports address>`), then Brevo → Domains → cybernovr.com → Authenticate.

## 5. Email Security provider credentials

### Microsoft 365 (Microsoft Graph)

1. In NovrSOC's own Entra tenant: App registrations → New registration, **multi-tenant**. Redirect URI is not used.
2. API permissions → Microsoft Graph → **Application** permission `SecurityAlert.Read.All` only (no `Mail.Read`).
3. Certificates & secrets → new client secret. Install it with §8.1 as
   `/etc/novrsoc-v2/files/connectors/m365.secret`; put the application id in `NOVRSOC_M365_CLIENT_ID` and
   `NOVRSOC_M365_CLIENT_SECRET_FILE=/run/novrsoc-connectors/m365.secret` in `connector.env`.
4. Each customer's Global Administrator grants admin consent:
   `https://login.microsoftonline.com/<customer tenant>/adminconsent?client_id=<NOVRSOC_M365_CLIENT_ID>`.
5. In NovrSOC → Integrations → Add connector (Microsoft 365, the customer's tenant id or verified domain) → Test.
   Requires Defender for Office 365 alerts in the customer tenant.

### Google Workspace

1. In a NovrSOC Google Cloud project: create a service account, enable the Admin SDK API, create a JSON key.
   Install the key with §8.2 as `/etc/novrsoc-v2/files/connectors/google-sa.json`; set
   `NOVRSOC_GOOGLE_WORKSPACE_SA_KEY_FILE=/run/novrsoc-connectors/google-sa.json`.
2. Each customer's super admin: Admin console → Security → API controls → Domain-wide delegation → add the service
   account's client id with scope `https://www.googleapis.com/auth/admin.reports.audit.readonly`.
3. Integrations → Add connector (Google Workspace, the admin address the service account acts as) → Test.

Cisco APIs (Umbrella, Duo, Meraki, Secure Endpoint) are **not implemented** in this release; use syslog forwarding.

## 6. Verified Wazuh rule catalogue (alert-to-case)

The Server 1 manager holds no NovrSOC-specific rule set (only the stock example rule 100001 in `local_rules.xml`, no
`<integration>` rule filter) and production has no approved mapping: **0 rules are verified, not 16**. Until you
approve them, alerts are stored, searchable and feed Threat Insights, and no case opens automatically.

Load them from a reviewed JSON file (each entry: `rule_id`, `title`, `classification` A/B/C, `incident_group`,
`entity`, thresholds, `enabled`, `verified`); every rule is checked against the live manager first:

```sh
docker compose $CF exec -T api python -m app.cli rule-catalogue verify            # read-only: real definitions
docker compose $CF cp ./catalogue.json api:/tmp/catalogue.json
docker compose $CF exec -T api python -m app.cli rule-catalogue import --file /tmp/catalogue.json            # prints sha256
docker compose $CF exec -T api python -m app.cli rule-catalogue import --file /tmp/catalogue.json --approve <sha256>
docker compose $CF exec -T api python -m app.cli rule-catalogue show
```

Fallback used on 2026-11-28 (the API's manager user `novrsoc_api_ro` has no `rules:read`): generate a read-only
extract of the installed ruleset on Server 1 with `deploy/catalogue/ruleset-evidence.sh`, stream it into the api
container's `/tmp`, and add `--ruleset-evidence /tmp/ruleset-evidence.json` to `verify` / `import`. Every rule is then
checked against the installed definition and its documented Wazuh level; the reference records the file's SHA-256.

## 7. VMS credential vault and authenticated scans

| Item | Value |
|---|---|
| Key file | `/etc/novrsoc-v2/files/vault.key` (`0400`, uid 10001) — installed; **keep an offline copy** (without it stored credentials cannot be decrypted) |
| API | `NOVRSOC_VAULT_KEY_FILE=/run/novrsoc/vault.key`, `NOVRSOC_VAULT_KEY_ID=v1` |
| Who receives a secret | only the VMS worker holding the claimed job that references it (`POST /api/v1/vms/worker/jobs/{id}/credential`, audited) |
| Greenbone | the credential is created in gvmd for that job only and deleted with its task and target |

Check: VMS → Scans and schedules shows "Scan credentials" with no "Vault not configured" message. Use dedicated,
least-privilege scan accounts. No production scan was started by this release.

### Offline backup of the vault key (owner, on Server 2)

The nightly database backups contain only ciphertext; the key is **not** in them. Keep one encrypted copy offline.
Nothing below prints the key or sends it in the clear; the passphrase prompt does not echo.

```sh
# 1. Encrypt the key with a passphrase you choose (AES-256), into root's home only
sudo gpg --symmetric --cipher-algo AES256 --pinentry-mode loopback --output /root/vault.key.gpg /etc/novrsoc-v2/files/vault.key
# 2. Prove the encrypted copy decrypts to exactly the installed key (prints only "match")
sudo sh -c 'gpg --quiet --pinentry-mode loopback --decrypt /root/vault.key.gpg | cmp -s - /etc/novrsoc-v2/files/vault.key && echo match'
# 3. Move ONLY the encrypted file to offline media (USB or your password manager's file vault), then remove it here
scp novrsoc-mssp-s2:/root/vault.key.gpg ./     # or copy from the server console; it is encrypted
sudo shred -u /root/vault.key.gpg
```

Store the passphrase separately from the file (e.g. a second person or a sealed record). Restore: decrypt to
`/etc/novrsoc-v2/files/vault.key`, `chown 10001:10001`, `chmod 0400`, recreate api.

## 8. Installing secrets interactively (nothing echoed)

### 8.1 One-line secret (Brevo key, Microsoft client secret)

```sh
sudo sh -c 'umask 077; printf "Paste the secret, then Enter: " >&2; stty -echo; read -r S; stty echo; echo >&2;
  printf "%s" "$S" > "$0"; unset S; chown 10001:10001 "$0"; chmod 0400 "$0"' /etc/novrsoc-v2/files/brevo.key
# same command with /etc/novrsoc-v2/files/connectors/m365.secret for the Microsoft client secret
```

### 8.2 A key file you downloaded (Google service-account JSON)

```sh
scp ./google-sa.json novrsoc-mssp-s2:/tmp/g.json      # from your workstation; then on Server 2:
sudo install -o 10001 -g 10001 -m 0400 /tmp/g.json /etc/novrsoc-v2/files/connectors/google-sa.json && shred -u /tmp/g.json
```

### 8.3 A non-secret value in an env file

```sh
sudo sed -i 's#^NOVRSOC_MAIL_PROVIDER=.*#NOVRSOC_MAIL_PROVIDER=brevo#' /etc/novrsoc-v2/api.env
grep -q '^NOVRSOC_MAIL_FROM=' /etc/novrsoc-v2/api.env || echo 'NOVRSOC_MAIL_FROM=soc@<your domain>' | sudo tee -a /etc/novrsoc-v2/api.env >/dev/null
```

## 9. NHAAI private inference (Server 3, no WireGuard)

| Where | Variable / file | Purpose | State |
|---|---|---|---|
| Server 2 `nhai-worker.env` | `NOVRSOC_DATABASE_URL` | role `novrsoc_nhai` inside the internal `db` network, `sslmode=require` (password reused from `secrets/pg_nhai_password`) | installed |
| | `NOVRSOC_NHAI_BACKEND=ollama`, `NOVRSOC_NHAI_MODEL=qwen2.5:1.5b`, `NOVRSOC_NHAI_NUM_THREAD=8`, `NOVRSOC_NHAI_MAX_OUTPUT_TOKENS=768`, `NOVRSOC_NHAI_NUM_CTX=8192`, timeouts | worker and model limits | installed |
| | `OLLAMA_URL=https://<server3-address>`, `OLLAMA_TLS_SERVERNAME=nhaai.novrsoc.internal` | Server 3 proxy | installed |
| | `OLLAMA_CA_CERT` | NovrSOC NHAAI private CA (base64 PEM) | installed |
| | `OLLAMA_CLIENT_CERT`, `OLLAMA_CLIENT_KEY` | mutual TLS client certificate (`files/nhaai/`, `0400` uid 10001) | installed |
| | `OLLAMA_PROXY_TOKEN` | bearer token (same value as Server 3 `/etc/novrsoc-nhaai/proxy.token`) | installed |
| Server 3 | `/etc/novrsoc-nhaai/tls/{ca,server,client}.{pem,key}` | private CA (key never leaves Server 3), server cert (SAN `nhaai.novrsoc.internal` and the Server 3 address), client cert | installed, valid 825 days |
| Server 3 | `/etc/nginx/nhaai-token.map`, `/etc/systemd/system/ollama.service.d/nhaai.conf` | token map; Ollama loopback, 1 parallel request, 1 loaded model, 30 min keep-alive | installed |
| `pg_hba.conf` (postgres volume) | `hostssl novrsoc novrsoc_nhai 172.18.0.0/16 scram-sha-256` | the worker inside the db network (backup `pg_hba.conf.pre-mssp-*`) | installed |

Measured on Server 3 (one diagnostic run, synthetic data): generation 13.5 tokens/s (Server 1: ~2.6), worst case 166 s
for the largest admitted job (timeout 300 s), structured synthetic job valid and cited. Concurrency: **1 job at a
time** (8 vCPU, no GPU; a second parallel CPU inference would not be faster).

Check: `docker compose $CF --profile nhaai exec -T nhai-worker python -m app.nhai.diagnose --skip-inference`

**Old Server 1 path: retired 2026-11-27** after a real case investigation ran end to end through Server 2 and Server 3
(job claimed by the Server 2 worker, 207 s, 3 statements, all cited). Only `novrsoc-nhai-worker` used Server 1's
Ollama. Rollback:

```sh
ssh novrsoc-mssp-s1 'sudo systemctl enable --now ollama novrsoc-nhai-worker'
```

Rotate the Server 3 token: on Server 3 delete `/etc/novrsoc-nhaai/proxy.token`, rerun
`SERVER2_IP=<server2-address> SERVER3_IP=<server3-address> sh deploy/server3/setup-nhaai.sh` (both are required; the
script stops without them), copy the new token into `OLLAMA_PROXY_TOKEN`, recreate `nhai-worker`.

## 10. Restarting only what changed

| Changed | Command (Server 2) |
|---|---|
| `api.env`, `files/brevo.key`, `files/vault.key` | `docker compose $CF up -d --force-recreate api jobs` |
| `connector.env`, `files/connectors/*` | `docker compose $CF --profile connectors up -d --force-recreate connector-worker` |
| `nhai-worker.env`, `files/nhaai/*` | `docker compose $CF --profile nhaai up -d --force-recreate nhai-worker` |
| `vms-greenbone.env` | `docker compose $CF --profile greenbone up -d --force-recreate vms-greenbone` |
| Server 3 nginx / token | `ssh novrsoc-mssp-s3 'sudo nginx -t && sudo systemctl reload nginx'` |

## 11. Narrow connection checks

| Integration | Check | Expected |
|---|---|---|
| API | `curl -s http://127.0.0.1:8000/readyz`; `docker compose $CF logs api \| grep check-env -A8` | `ready`; every line `OK` |
| Brevo | §4 step 4 | `sent` |
| Microsoft 365 / Google | Integrations → connector → **Test** | `Connected: ...` |
| Brand Protection | Brand protection → watch subject → Run monitoring; Brand audit | `completed`, resolver `rdap` |
| Email DNS | Email security → domain → Check now | score and SPF/DMARC findings |
| Vault | VMS → Scans → Scan credentials | no "Vault not configured" |
| NHAAI | §9 check; NHAAI analysis page readiness | ok; worker heartbeat fresh |
| Server 3 exposure | from any host other than Server 2: `curl -k --connect-timeout 5 https://<server3-address>/` | no connection |
| SOAR stays dry run | Server 1: `/etc/novrsoc-bridge/bridge.json` | `adapter: simulated`, `allow_live: false` |

## 12. Rollback

Post-deployment backup checked 2026-11-27: `novrsoc-20261127T013022Z-615aad8b.nvsb` (nightly, after 0025) restore
drill succeeded, 90 tables (the 84 of 0024 plus the 6 new tables). Backups hold vault CIPHERTEXT only: keep the key's
encrypted offline copy (§7).


1. Backup taken before the switch: `/var/backups/novrsoc-v2/novrsoc-20261126T191756Z-8f3954ee.nvsb`
   (sha256 `3314a70f014cd7a5e9672909994a69086f6e4bc8b8d8f5a2b113de07d5dad1e4`, restore drill succeeded, 84 tables).
2. Source before the switch: `/opt/novrsoc-v2/releases/source-cl20261121-20261126T191750Z.tgz`; env backups
   `*.pre-mssp-20261126T192814Z`; `pg_hba.conf.pre-mssp-*` in the postgres volume.
3. Schema: `docker compose $CF run --rm migrate alembic downgrade 0024_cve_enrichment` (with the NEW image; it
   restores the converted membership from its log and removes the 0025 tables).
4. Images: restore `.env` and `compose.web-tag.yaml` from their `.pre-mssp-*` copies (tags `cl20261121`,
   `cl20261121a`, `cl20261121w`), then `docker compose $CF --profile vms --profile greenbone up -d --wait` and
   `docker compose $CF stop connector-worker nhai-worker`.
5. 2026-11-28 deploy: backup `novrsoc-20261128T100423Z-48b565db.nvsb` (drill OK, 90 tables); source archive
   `source-mssp20261126-20261128T101619Z.tgz`; `compose.web-tag.yaml.pre-mssp20261128`; `api.env.pre-mssp20261128-*`;
   `local_rules.xml.pre-92213-20261128T100607Z` on Server 1. Undo 0026: `docker compose $CF run --rm migrate alembic
   downgrade 0025_mssp_operations`, restore the override and api.env copies, `docker compose $CF up -d --no-deps api jobs web`.
   Undo the tuning: restore the `local_rules.xml` copy and restart `wazuh-manager`. Rules: set `enabled` off per rule
   (Alert rules page or the catalogue CLI).
6. NHAAI: Server 1's worker and Ollama are disabled but installed: `sudo systemctl enable --now ollama novrsoc-nhai-worker`.
