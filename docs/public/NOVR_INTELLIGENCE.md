# NHAAI and NOVR INTELLIGENCE

**NHAAI** is NovrSOC's AI-assisted investigation and analysis feature. It drafts explanations and recommendations for
an analyst from evidence the platform has already recorded. Analysts review every draft. It never executes actions.

**NOVR INTELLIGENCE** is Cybernovr's branded AI engine that powers NHAAI. It is not a separate NovrSOC product, and
NHAAI is not renamed to it. In the interface, NHAAI is the feature and NOVR INTELLIGENCE is the engine behind it.

## Inference boundary

The NHAAI worker (`apps/api/app/nhai/worker.py`) calls the model only through the AI gateway
(`apps/api/app/ai_gateway/core.py`), which enforces the lane, the model allow-list, size limits, rate and concurrency
limits, and the timeout. The gateway calls an inference backend that implements the `InferenceBackend` protocol
(`apps/api/app/connectors/inference.py`).

| Backend | Setting | Status |
|---|---|---|
| Ollama (self-hosted, behind mTLS on Server 3) | `NOVRSOC_NHAI_BACKEND=ollama` | Fallback. Kept as the rollback path. |
| Test adapter | `NOVRSOC_NHAI_BACKEND=test_adapter` | Development and test only (validated). |
| External provider | none | **BLOCKED: DEC-1.** No provider is selected or implemented. The setting `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED` stays `false`. |

**Provider-neutral policy** (`apps/api/app/connectors/provider_policy.py`, no network, no secrets). A registry lists the
backends that exist and are approved: `ollama` (local) and `test_adapter` (development only). The worker refuses any
other name, and the test adapter outside development and test. One retry policy (bounded attempts, exponential delay)
and one fallback rule apply to every provider: a request may fall back from an external provider to a local one, never
from a local one to an external one, and never after `refused` or `bad_response` (the same evidence is not offered to
a second provider because the first declined it). Costs are estimated as zero for local inference and as *unknown* for
an external provider until its price is recorded with its adapter. The policy is exercised by unit tests only: no
external adapter exists, so nothing calls it in production yet.

Provider failures map to the codes in `apps/api/app/connectors/inference_errors.py`: `rate_limited`, `timeout`,
`auth_failed`, `unavailable`, `refused`, `bad_response`, `other`. Users see the fixed message for the code only. Provider
text, hostnames and headers are never returned. `rate_limited`, `timeout` and `unavailable` are retried within the job
deadline.

Structured output: the validator in `apps/api/app/nhai/validate.py` is the authority. Model output must parse, match the
schema, and cite evidence in the bundle. Uncited items are dropped. A provider's own JSON mode may be used to improve
the output, but it never replaces this validation.

## Outbound data (evidence minimisation)

Local Ollama receives the same evidence as before. An external provider would receive only what
`apps/api/app/nhai/egress.py` allows.

- **Default deny.** `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` is empty, so nothing is sent. Set it only after DEC-2 is
  approved, as a comma-separated list such as `alert,finding`.
- **Never sent.** Reference types `user`, `credential`, `session`, `secret`, `identity`, `api_key` and `vault` are refused
  even if listed.
- **Redaction.** Each excerpt is redacted. An item is dropped if redaction fails or if a secret marker remains
  (password, private key, bearer token, API key).
- **Identifiers.** After redaction, e-mail addresses, JWTs, cloud and source-host access tokens and Luhn-valid card numbers
  are masked as `[EMAIL]`, `[TOKEN]` and `[CARD]`. IP addresses, host names and file hashes are kept on purpose: an
  analysis cites them. Whether those may leave is part of DEC-2.
- **Limits.** Excerpts are truncated to 1000 characters and the item count is capped at 40.
- **Citations.** Evidence identifiers are unchanged. The report records counts and reference types only, never content.

## Usage accounting and budgets

Every inference request writes one row to `novrsoc.ai_usage_events` (migration `0027_ai_usage_mfa`, row-level security
keyed on the organization). A row holds the provider, model, prompt and completion tokens, latency and outcome. It never
holds prompts, completions or evidence.

`NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY` caps an organization's tokens per UTC day. `0` means unlimited, which is the default
until plan limits are approved (DEC-4). A job fails with `budget_exhausted` before any request is sent when the tokens
already used plus the request's own estimate (the prompt at 3 characters per token plus the longest answer allowed)
would pass the budget; the one repair attempt is a second request and is checked the same way. The sum is taken under
the organization's row-level security, so one organization cannot spend or see another's budget.

Outcomes in the ledger use one vocabulary shared with the provider error codes (`success`, `rate_limited`, `timeout`,
`auth_failed`, `unavailable`, `refused`, `bad_response`, `budget_exhausted`, `other`). The gateway's own words
(`ok`, `rejected`, `backend_error`) are mapped on the way in, so a successful request is recorded as `success`.

**Budget design and its limit.** Enforcement is check, then call, then record, by one worker thread. The overshoot is
therefore bounded by the gap between a request's estimate and what the model really used; it does not grow with
concurrency. Two things are not implemented because they need a schema change, and DEC-4 has not set any number:
(1) atomic reservation across several workers (the worker role may insert ledger rows but not update them, so a
reservation cannot be settled), and (2) one global cap across all organizations (row-level security hides other
tenants' rows from the worker, so a global sum needs a `SECURITY DEFINER` function). The intended design, for a later
migration after DEC-4: a function `novrsoc.ai_budget_reserve(org, estimate, org_limit, global_limit)` that takes
`pg_advisory_xact_lock(hashtext(org::text))`, sums that organization's day and the platform's day, and inserts a
reservation row in the same transaction, returning false when either cap would be passed. Until then run one worker.

## Provider configuration (when approved)

| Variable | Purpose |
|---|---|
| `NOVRSOC_NHAI_BACKEND` | Backend name. `ollama` stays available as fallback. |
| `NOVRSOC_NHAI_MODEL` | Model identifier, pinned by version. Must also be in the gateway allow-list. |
| `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED` | Gate for any external provider. Default `false`. |
| `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` | Outbound allow-list (DEC-2). Default empty. |
| `NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY` | Daily token budget per organization (DEC-4). Default `0`. |

No provider key is defined yet. When DEC-1 is approved, the provider key will be a file that holds only the key, owned by
the worker user with mode 0400, named in an environment variable such as `NOVRSOC_NHAI_PROVIDER_KEY_FILE`. The key
is never stored in the database, never logged, and never placed in a template with a real value.

**Rotation (provider key):** write the new key to a new file, point the variable at it, restart the NHAAI worker
(one job at a time, so the restart is safe), confirm a request succeeds, then delete the old file. Revoke the old key at
the provider. Keep the Ollama path configured until rollback is no longer needed.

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

## Status page (administrators)

Holders of `ai_gateway:manage` (the `super_admin` and `soc_manager` roles) see `/app/nhai/status`, backed by `GET /api/v1/nhai/admin/status`.
It reports, for the active organization: worker state, backend state, model, queue and 24-hour outcomes, last success and
last failure code, the daily token budget and use, seven days of usage, outcomes by code, the external gate, and a
configuration checklist. It never shows keys, prompts, completions, evidence or hostnames.

State words are exact. `healthy` appears only when the worker's own heartbeat is recent and reports ok. The API does not
call the model, so a configured backend with no heartbeat is `unknown`, a stale heartbeat is `unavailable`, an unset
backend is `not configured`, the test adapter is `degraded` (not a real model), and a switched-off item is `disabled`. A
provider that is not selected is never shown as operational.

## Provider onboarding (when DEC-1 is approved)

No provider is selected and no adapter exists. This is the intended order. Nothing below has been done.

1. **Decide** (DEC-1 provider, DEC-2 evidence categories, DEC-4 budgets, DEC-10 licence/terms). Record the decision, the
   data-processing terms and who approved it.
2. **Build the adapter** behind `InferenceBackend`. It must call `prepare_for_external()` before building any request,
   map every failure through `inference_errors.py`, report token counts to the gateway, and keep output validation in
   `validate.py` authoritative. It may not log request bodies.
3. **Store the credential.** Either a mode-0400 file read by the worker (see above) or, for per-organization keys, a
   `credential_vault` entry (purpose `connector`), encrypted by the vault, never returned by any API.
4. **Test on non-production** with synthetic evidence only. Confirm denied reference types never leave, over-limit
   evidence is dropped, secret markers are removed, and a budget stop happens before a request.
5. **Approve outbound types** in `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` (DEC-2) and set the budget (DEC-4). Only then set
   `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=true`, on the worker, as a separate, recorded change.
6. **Monitor** (below) for a week with Ollama still configured as the fallback.

**External approval.** Switching the gate on is a management decision, not an engineering one. The gate has three states
on the status page: `closed` (default), `open without approved types` (nothing can be sent), and `open` (only the approved
types, filtered). Even `open` sends nothing until a provider adapter exists.

**Rollback.** Set `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=false` and `NOVRSOC_NHAI_BACKEND=ollama` on the worker, restart it
(one job at a time, so this is safe), and confirm the status page shows the gate `closed`. Queued jobs complete on Ollama.
Revoke the provider key at the provider, then remove the file or vault entry. Usage rows are kept.

**Monitoring.** Watch the status page: worker heartbeat age, queue age, failure codes (`rate_limited`, `timeout`,
`auth_failed`, `unavailable`, `bad_response`), budget state and the 24-hour outcome counts. A run of `auth_failed` means the
credential is wrong or revoked. `budget_exhausted` means jobs stop until the next UTC day.

## Provider decision register (DEC-1, DEC-2)

| Item | State |
|---|---|
| Confirmed decisions | None. No provider is approved; no evidence category is approved to leave the platform. |
| Existing local inference | Ollama on Server 3 (mutual TLS and a bearer token), model `qwen2.5:1.5b`, used by the NHAAI worker on Server 2. Verified end to end on 2026-11-27 (owner record). It is the only working backend. |
| Proposed candidate | The previous repository's hosted, OpenAI-compatible adapter (`services/ai.ts`, `services/nvidia.ts`). It is a reference for request and response handling, not an approval, and nothing in this repository calls it. |
| Unimplemented | Any external adapter, its credential file, its price record, and the call of `call_with_policy` from the worker. |

**Recommendation (one):** keep Ollama as the only production backend, and ask management to select **one** external provider
only on these terms: a written data-processing agreement with no training on submitted data and a stated retention
period, an OpenAI-compatible chat API (a thin adapter), and a published per-token price. Start DEC-2 with the two
categories the analyst has already reviewed, `alert` and `finding`, redacted, and nothing else.

**Decision needed from management (DEC-1 and DEC-2):** name the provider, attach its data-processing terms, and confirm the
evidence categories allowed to leave. DEC-4 (daily token budget per plan) can follow but must be set before the gate opens.

## NHAAI cutover (not started; Ollama stays)

Nothing below has been done. The worker heartbeat has **not** been verified in this pass; until the worker reports, the
status page shows the backend as `unknown`, which is the honest state.

Prerequisites: DEC-1, DEC-2 and DEC-4 recorded; migrations `0027` and `0028` applied and rehearsed (see DEPLOYMENT.md,
"V2 closeout release"); the external adapter written and unit-tested with a fake transport; the provider key in a
mode-0400 file on the worker host and the vault key backed up apart from the database (DEC-14); an egress rehearsal with
synthetic evidence; a rollback rehearsal.

Sequence: (1) deploy the release with the gate closed and confirm the status page: Ollama healthy by heartbeat, gate
`closed`. (2) Set the budget. (3) On a staging copy, enable the provider and run synthetic jobs: denied types never leave,
a budget stop happens before a request, `auth_failed` is reported when the key is wrong. (4) In production, set the
allow-list to the approved types, then the gate to `true` on the worker, as a separate recorded change, with
`NOVRSOC_NHAI_BACKEND=ollama` still the fallback. (5) Watch the status page for a week. Rollback is the two settings
under "Provider onboarding". Server 3 is not changed at any step.

## Unresolved decisions

| ID | Decision | Effect until decided |
|---|---|---|
| DEC-1 | External AI provider | None selected. Ollama only. |
| DEC-2 | Evidence categories that may leave the platform | Empty allow-list: nothing leaves. |
| DEC-4 | Daily token budgets and plan limits | `0`: unlimited. |
| DEC-7 | MFA enforcement for roles and the recovery policy | Enforcement off. MFA optional. |
| DEC-10 | Feed licences and credentials (abuse.ch, TAXII sources) | Every feed disabled. |
| DEC-12 | Retention periods and destructive purge | Dry run only, disabled at 0. |
| DEC-14 | Off-site backup and vault key custody | Vault key backup is undefined; do not enforce MFA for administrators. |

## Approval and safety invariants (unchanged)

- AI output is a draft. `executes_automatically` is fixed to `false`.
- Consequential recommendations require a human (`requires_human_approval`).
- Live SOAR containment stays disabled.
- Wazuh detection rules stay disabled until approved.
- KEV-to-alert correlation stays deferred (owner decision).
