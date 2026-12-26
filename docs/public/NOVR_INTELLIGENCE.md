# NHAAI and NOVR INTELLIGENCE (NVIDIA only)

NHAAI drafts evidence-grounded analyses for a human to review. **NVIDIA NIM is the only inference provider.** Ollama, local models
and fallback providers are removed. Deterministic security logic (detection, severity, validation, grounding, SLA, lifecycle) never
depends on a language model.

## One central layer

| Step | Component |
|---|---|
| Evidence bundle (active organization only, bounded) | `app/nhai/evidence.py`, `app/nhai/posture.py` (API process) |
| Queue and review | `app/modules/nhai` (jobs are drafts; nothing executes from a result) |
| Organization controls and outbound filter | `app/nhai/egress.py` + `ai_org_controls` |
| Model per capability | `app/nhai/models.py` |
| Policy, retry, no fallback | `app/connectors/provider_policy.py` |
| Gateway: allow-list, size, concurrency, timeout, usage | `app/ai_gateway/core.py` |
| The only HTTP client to NVIDIA | `app/connectors/nim.py` |
| Deterministic validation and grounding | `app/nhai/validate.py` |

NovrChat, SOAR case analysis, alert/finding explanations, asset summaries and posture analysis all queue NHAAI jobs; the NHAAI worker
(`python -m app.nhai.worker`) is the only process that calls NVIDIA. A test (`tests/test_architecture.py`) fails if any other module
imports an HTTP client for an AI provider.

## Failure behaviour

When NVIDIA is unavailable, times out, rate limits, rejects the key, refuses, or returns an unusable answer, the job fails (or is
retried a bounded number of times for transient codes) with a fixed error code that the UI explains, the failure is written to the
usage ledger and the audit trail, and the status page shows it. Nothing is answered by another model; there is no silent switching.

## Models

`NP_BULK_MODEL` is the default model. `NOVRSOC_NHAI_APPROVED_MODELS` lists every model the platform may use and
`NOVRSOC_NHAI_CAPABILITY_MODELS` (`task=model,...`) routes capabilities to them. A model that is not approved stops the worker at
start and is refused by the gateway per request. The model that answered is recorded on the draft and in `ai_usage_events`.

## Outbound data

Approved by default (`DEFAULT_APPROVED_REF_TYPES`): alerts and their logs, correlations and observables; indicators and threat
intelligence matches, CVE intelligence and actor links; vulnerability findings and remediation tasks; asset metadata (identity,
identifiers, services); posture summaries; chat questions. Not approved by default: case notes and timelines.

Never sent, whatever the settings say: passwords, API keys, device credentials, private keys, tokens and raw secrets. Reference types
for credentials, sessions, identities, API keys and the vault are refused; excerpts are redacted; e-mail addresses, JWTs, cloud and
source-host access tokens and payment card numbers are masked; an excerpt that still carries a secret marker is dropped; excerpts and
item counts are capped. IP addresses, host names and file hashes are kept because they are the evidence an analysis cites.

Controls: the platform switch `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED`; the operator list `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES`;
and per organization (`GET/PUT /api/v1/nhai/org-controls`, `ai_gateway:manage`) AI off, or blocked evidence types. An organization can
only narrow. A job for an organization with AI off is refused at queue time (`ai_disabled_for_org`) and again by the worker.

## Configuration

See `deploy/server2/nhai-worker.env.example` and section 9 of `ENVIRONMENT_CONFIGURATION.md`. The key is read from a file
(`NOVRSOC_NHAI_NIM_API_KEY_FILE`, mode 0400) and never logged or returned.

## Usage and retention

Every request writes one `ai_usage_events` row (provider, model, token counts, latency, outcome) under the organization's context.
There is no token cap; usage is metered. Retention is reported by dry run only (`NOVRSOC_RETENTION_AI_USAGE_DAYS`).

## Credentials stored in the database: the credential vault

Secrets that must be recoverable are encrypted by the credential vault (`apps/api/app/vault.py`, AES-256-GCM). The
key lives in a file outside the database (`NOVRSOC_VAULT_KEY_FILE`, mode 0400). Ciphertext is bound to organization,
row, purpose and version, so a copied ciphertext does not decrypt elsewhere. TOTP MFA secrets use the same vault with
purpose `mfa_totp`.

**Vault rotation:** generate a new 32-byte base64 key, give it a new key id (`NOVRSOC_VAULT_KEY_ID`), keep the old key
file until re-encryption is complete, re-encrypt each row through the CLI, then remove the old key. Never edit ciphertext
by hand. **Recovery:** the vault key file must be backed up separately from the database backups. Without it the
ciphertext cannot be read. This backup is not yet defined (see OPS-1 in the audit register).

**Key identifiers:** every ciphertext row records `key_id` (`NOVRSOC_VAULT_KEY_ID`). A row encrypted under a key this
installation does not hold is refused with an explicit error. It is never decrypted with the wrong key.

**Failure behaviour:** if the key file is missing, unreadable or not 32 bytes, the vault reports itself unconfigured.
Secret-dependent features then fail closed: MFA verification for enrolled accounts returns 503 `mfa_unavailable`, and no
session is issued. Any provider key, once a provider is approved, must be read through this same vault. Nothing falls
back to plain text.

**Backups:** the database backup contains ciphertext only, so it is not sufficient to restore secrets. The key file
must be backed up separately, encrypted, and stored apart from both the server and the backup target. Confirm the
recovery procedure in a restore drill before relying on MFA for administrators.

## Multi-factor authentication (TOTP)

- Algorithm: RFC 6238, HMAC-SHA1, 6 digits, 30-second steps, one step of drift allowed. Implemented in
  `apps/api/app/core/totp.py` (standard library).
- Storage: `users.mfa_secret_ct`, `mfa_secret_nonce`, `mfa_key_id`, `mfa_enabled_at`, `mfa_last_counter`,
  `mfa_recovery_hashes` (migration `0027`). The secret is never stored in plain text. A replayed code is refused by
  comparing against `mfa_last_counter`.
- Recovery codes: 10 single-use codes, shown once. Only SHA-256 digests are stored.
- Settings: `NOVRSOC_MFA_ISSUER`, `NOVRSOC_MFA_REQUIRED_ROLES`.

**Implemented in source (not yet contract-regenerated, tested or deployed):**

- Login: a correct password on an enrolled account returns `mfa_required` and a single-use challenge. No session cookie
  and no success record are created until the second factor is verified (`POST /api/v1/auth/mfa/verify`). Every session
  is created by one helper (`_issue_session`), so no route can skip the second factor.
- Challenge: valid for 300 seconds, bound to the portal it was issued at, and voided after five wrong codes.
- Enrolment: `POST /api/v1/auth/mfa/enrol` returns the secret once and keeps it pending (encrypted). It becomes active
  only at `POST /api/v1/auth/mfa/enrol/confirm` with a valid code. Confirmation returns ten recovery codes, once.
- Recovery codes: regenerate with `POST /api/v1/auth/mfa/recovery-codes` (needs a current code). A recovery code is
  consumed by compare-and-swap, so two concurrent uses cannot both succeed.
- Disable: `POST /api/v1/auth/mfa/disable` needs the password and a current code. Status: `GET /api/v1/auth/mfa`.
- Replay: a TOTP time-step is accepted once (`users.mfa_last_counter`, committed atomically).
- Audit: `MFA_ENROLMENT_STARTED`, `MFA_ENABLED`, `MFA_VERIFIED`, `MFA_FAILED`, `MFA_RECOVERY_CODES_REGENERATED`,
  `MFA_DISABLED`, `MFA_DISABLE_FAILED`, `LOGIN_MFA_CHALLENGED`.
- Rate limits: the `mfa` group (20 per 300 seconds per address) on every MFA route, plus the `login` group.
- Frontend: the sign-in form shows a code step and a recovery-code option when `mfa_required` is returned.

**Enforcement:** `NOVRSOC_MFA_REQUIRED_ROLES` is empty, so no role is required to enrol. For a listed role, a sign-in
without an enrolled factor is refused with `mfa_enrolment_required`. Enrolment itself needs a session, so enabling
enforcement for an account that has no factor locks that account out until an administrator intervenes. That is why
the default is empty. Turn it on only after the policy decision (DEC-7) and a recovery procedure for locked-out
administrators are approved.

**Session revocation:** disabling MFA revokes every session of the account in the same database call that clears the
factor (`auth_mfa_disable`, which also refuses to act for anyone but the signed-in user). The caller's cookies are cleared
and they must sign in again. Operator recovery (`python -m app.cli mfa-reset`) does the same and forces a password change.
See [MFA_RECOVERY.md](MFA_RECOVERY.md).

**Session creation paths (reviewed):** `_issue_session` is the only code that creates a session, and it is reached only
from password sign-in (accounts without an enrolled factor) and `POST /mfa/verify`. Invitation acceptance creates an
account but no session. Password change and administrator reset revoke sessions and leave the factor in place. Client
portal sign-in uses the same two routes.

**Known limits:** the shared secret depends on the vault key (see the vault section below). A role in
`NOVRSOC_MFA_REQUIRED_ROLES` cannot enrol before sign-in, so enforcement stays off (DEC-7).

## Indicator and AI usage retention (dry run only)

`apps/api/app/insights/retention.py` reports what a purge would affect. Nothing is deleted, and the destructive purge is
not implemented: it will be added only after DEC-12 approves the retention periods.

- **Schedule.** The jobs worker runs the dry run per organization at most every `NOVRSOC_RETENTION_DRY_RUN_INTERVAL_HOURS`
  (default 24). A failed run is retried after an hour.
- **Disabled by default.** With both periods at 0 (`NOVRSOC_RETENTION_INDICATORS_DAYS`, `NOVRSOC_RETENTION_AI_USAGE_DAYS`) no
  run happens and nothing is recorded.
- **Report.** Each run writes one row to `novrsoc.retention_dry_runs` (migration `0028`): time, periods in force, eligible
  counts by category (indicators past validity, of which with matches; AI usage rows), duration, and for a failure a fixed
  error code only. `GET /api/v1/insights/retention` and the Threat Insights page show the latest run and history to
  holders of `intel:manage`.
- **Apply.** `NOVRSOC_RETENTION_APPLY_ENABLED` has no effect. `apply()` always raises.

## Status page

Administrators with `ai_gateway:manage` see `/app/nhai/status`: worker heartbeat, backend, queue, usage, the outbound gate and the last
failure code. It is built from records and settings and shows no keys, prompts, completions or evidence.
