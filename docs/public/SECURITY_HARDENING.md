# Security hardening: review and firewall plan

Status: **review and plan only.** Nothing in this document has been applied to a server. Every command below is for an
operator to run after reading it, on the host named, and none is run by the release tooling.

## 1. What the source enforces today

| Area | Control | Where |
|---|---|---|
| Production start | Refuses to start unless: session cookies are `Secure`; `NOVRSOC_PUBLIC_SCHEME=https`; forwarded-host trust is off; API docs are off by default; **rate limiting is on** (new: `NOVRSOC_RATE_LIMITS_ENABLED=false` is refused in production); **MFA-required roles need a vault key file** (new) | `apps/api/app/core/config.py` |
| Test-only overrides | The test suite switches rate limits off on its own settings object (`tests/conftest.py`). The production default is `true` and cannot be turned off in production | `config.py`, `tests/conftest.py` |
| Sign-in | Per-address limit before the password is checked (30 per 5 minutes, all accounts); per-account lockout after repeated failures; every outcome audited (`LOGIN_FAILED` with a reason, `LOGIN_SUCCEEDED`) | `routers/auth.py`, `core/ratelimit.py` |
| Second factor | TOTP (RFC 6238) with a replay guard (one time-step is accepted once), recovery codes stored as digests and spent by compare-and-swap, a login challenge bound to the portal that issued it, valid 300 s and void after five wrong codes, its own rate-limit group (20 per 5 minutes) | `auth/mfa.py`, `core/totp.py`, migration `0027` |
| Vault key | The TOTP secret is sealed by the credential vault. With no vault key, enrolment is refused (503) and sign-in does not fall back to password only for an enrolled account | `vault.py`, `auth/mfa.py` |
| Session lifecycle | Logout revokes the session; a password change revokes the other sessions; disabling MFA revokes **all** sessions in the same database call; an operator reset revokes sessions and forces a new password | `routers/auth.py`, `cli.py mfa-reset` |
| Tenant boundary | Row-level security keyed on `novrsoc.app_org()` on every tenant table, including the two new ones. The application role has `SELECT` only on `users`; writes go through `SECURITY DEFINER` functions that refuse unless the context user is the target | migration `0001` onwards; `0027` and `0028` for the new tables |
| Function execution | The nine `auth_mfa_*` functions are revoked from `PUBLIC` and granted to the application role only; the NHAAI worker role cannot call them | migration `0027` |
| NHAAI worker role | Column-level grants only (`novrsoc_nhai`); the exact grants are pinned by a test | migrations `0016`, `0027`, `test_nhai_worker_role.py` |
| Admin endpoints | Platform-administrator actions check the platform role, not only the permission; exports and organization edits are audited; the organization edit endpoint now writes only the columns of its request model (allow-list) | `modules/admin` |
| SQL | Values are always bound parameters. The few dynamic identifiers come from constants or allow-lists; each static-analysis finding was reviewed individually, and a suppression comment carries its specific reason | whole API |
| Retention | Non-destructive: a scheduled dry run records what *would* be eligible; there is no delete path (DEC-12). `retention_apply_enabled` stays `false` | `insights/retention.py`, migration `0028` |
| Audit | `audit_events` is append-only: the application role has `SELECT, INSERT` only and triggers refuse update, delete and truncate; outcomes are `success`, `denied` or `failure` (a database check); the NHAAI worker may insert audit rows only | migrations `0001`, `0016` |
| Machine routes | `/api/v1/vms/worker/` is refused at NGINX; `/soc/ingest/` and `/insights/ingest/` are allowed from the WireGuard network only | `deploy/server2/nginx-novrsoc.conf` |
| TLS | TLS 1.2 and 1.3, HSTS (one year, subdomains), `X-Frame-Options: DENY`, 4 MB body limit | `nginx-novrsoc.conf` |

Known gaps in the source, not changed here: NGINX has no `limit_req` of its own (the limits above are in the
application and the database, which is sufficient for the sign-in path but is not a defence against volumetric
requests); the challenge functions `auth_mfa_challenge_start` and `auth_mfa_challenge_clear` take a user id without a
context-user check because they run before a session exists, so they rely on being executable by the application role
only.

## 2. What is verified and what is not

- Verified earlier, on a disposable local database (not production): the API test suite passed 407 tests at the end of the
  verification phase, including MFA, the exact worker-role grants, and the 0026 to 0028 upgrade and scoped downgrade.
- **Not re-run in this pass.** The changes made here (config guard, allow-lists, Bandit comments, identifier masking,
  usage accounting, provider policy) have been checked by parsing and by AST comparison only. Run the suite before relying on them.
- Not verified at all: the live firewall state of any server, SSH configuration, listening sockets, and the NHAAI worker heartbeat.

## 3. Firewall deployment plan (NOT APPLIED)

Principles: default deny inbound; every opening has an owner and a source; services that have no reason to be public
listen on loopback or an internal network only; each change is reversible in one command.

### 3.1 Record the starting point (read only; run on each server first)

```sh
sudo ufw status numbered
sudo ss -ltnp
sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin|pubkeyauthentication|allowusers|allowgroups'
docker network inspect novrsoc_db --format '{{.Internal}}'
```

Keep the output with the change record. Compare it with the target below. Only the differences become changes.

### 3.2 Target posture, Server 2 (application host)

| Port | Source | Purpose | Note |
|---|---|---|---|
| 443/tcp, 80/tcp | any | NGINX (80 only redirects) | The only public application listener |
| SSH | named operator addresses, later the staff VPN only | administration | See 3.4 |
| WireGuard (wg0, wg1) | the peers' public addresses | links to Server 1 and the VMS plane | Unchanged |
| 8000, 3210 | loopback | API, web | Never published |
| PostgreSQL | none | database | Internal Docker network only; no `ports:` entry; `hostssl` rules for the worker roles only |
| 1514/1515 | n/a on this host | agent traffic goes to Server 1 | Do not open here |

### 3.3 Target posture, Server 3 (NHAAI inference)

443/tcp from the Server 2 address only (mutual TLS and a bearer token behind it); SSH as in 3.4; nothing else. Ollama on
loopback. This is what `deploy/server3/setup-nhaai.sh` writes when given `SERVER2_IP` and `SERVER3_IP`.

### 3.4 SSH

The operators' egress address changes (it changed several times during the verification phase), so an address allow-list
breaks without warning and tempts people to open it wider. Plan, in this order:

1. Keep the address allow-list while it works. Add the new address **before** removing the old one, from a session that is
   already open.
2. Require keys and refuse passwords and root login: `PasswordAuthentication no`, `PermitRootLogin no`,
   `AllowUsers <named operators>` in `/etc/ssh/sshd_config.d/10-novrsoc.conf`; check with `sudo sshd -t`, reload with
   `sudo systemctl reload ssh`, and test a **second** session before closing the first.
3. When the staff VPN plane is approved and running, allow SSH from its subnet only and drop the address allow-list. That
   design is separate and not approved yet; this plan does not depend on it.

### 3.5 Proposed commands (review, then run one at a time)

```sh
# Server 2. Replace <operator-address> with a reviewed address; run from an open session.
sudo ufw status numbered                                   # note the rule numbers first
sudo ufw allow from <operator-address> to any port 22 proto tcp comment 'operator SSH'
sudo ufw delete <number-of-the-old-rule>                   # only after a second session works
# Rollback of any ufw change: sudo ufw delete <number>, or re-add the rule printed in the starting-point record.
```

Never run `ufw reset` or `ufw default` changes on a host you can only reach over SSH without a console or provider
snapshot to fall back on.

### 3.6 NGINX (optional hardening)

A `limit_req_zone` on `/api/v1/auth/` (for example 10 requests per minute per address, burst 10) adds a layer in front of
the application limits. Test it from a non-production host first: the web container and the host NGINX both pass
`X-Forwarded-For`, so the zone must key on the real client address (`$binary_remote_addr` after the real-IP module), or
every user would share one bucket.

## 4. Secrets, admin access and audit: checks for each release

| Check | How | Expected |
|---|---|---|
| No secret in the repository or templates | `python scripts/release/preflight.py` | secret scan clean; templates hold placeholders only |
| No real address in published files | same, `publication` check | clean once the manifest is regenerated (`python scripts/release/publication.py`) |
| Secret files | `stat -c '%a %U' /etc/novrsoc-v2/files/*` | `400`/`600`, owner root, never world-readable |
| Vault key | present, backed up apart from the database | MFA secrets are unreadable without it (DEC-14) |
| MFA required roles | `NOVRSOC_MFA_REQUIRED_ROLES` empty until DEC-7 and a rehearsed recovery | enforcement off |
| Rate limits | `NOVRSOC_RATE_LIMITS_ENABLED` not set to `false` | API refuses to start otherwise |
| Admin accounts | sign-in audit (`LOGIN_SUCCEEDED`, `MFA_RESET_BY_OPERATOR`) reviewed weekly | no unexplained platform-administrator sign-ins |
| Retention | `NOVRSOC_RETENTION_APPLY_ENABLED=false` | nothing is deleted by retention |

Related: [DEPLOYMENT.md](DEPLOYMENT.md), [MFA_RECOVERY.md](MFA_RECOVERY.md), [NOVR_INTELLIGENCE.md](NOVR_INTELLIGENCE.md).
