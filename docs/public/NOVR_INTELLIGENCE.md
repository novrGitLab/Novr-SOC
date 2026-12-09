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
| NVIDIA NIM (hosted, OpenAI-compatible) | `NOVRSOC_NHAI_BACKEND=nim` | **Implemented (`apps/api/app/connectors/nim.py`); selected by the owner under DEC-1; not enabled.** Evidence reaches it only through the egress filter, and the filter refuses while DEC-2 has approved nothing. `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED` stays `false`. Local Ollama remains the fallback. |

**Provider-neutral policy** (`apps/api/app/connectors/provider_policy.py`, no network, no secrets). A registry lists the
backends that exist: `ollama` (local), `nim` (external, DEC-1) and `test_adapter` (development only). The worker refuses any
other name, and the test adapter outside development and test. One retry policy (bounded attempts, exponential delay)
and one fallback rule apply to every provider: a request may fall back from an external provider to a local one, never
from a local one to an external one, and never after `refused` or `bad_response` (the same evidence is not offered to
a second provider because the first declined it). Costs are estimated as zero for local inference and as *unknown* for
an external provider until its price is recorded with its adapter (no NIM price is recorded, so cost stays *unknown*;
token counts are metered, never capped). The worker applies the policy when `NOVRSOC_NHAI_BACKEND=nim`; it is
exercised by unit tests with a fake transport. No call to NVIDIA has been made from this repository.

**NVIDIA NIM adapter.** One OpenAI-compatible chat request per call, no redirects, TLS verified. The base URL is
`NP_LLM_BASE_URL` (else `NIM_BASE_URL`, else the NVIDIA default) and must be https, carry no credentials, query or
fragment, and end in `.nvidia.com` unless its host is listed in `NOVRSOC_NHAI_NIM_ALLOWED_HOSTS`. The model is
`NP_BULK_MODEL`. The key is a file named by `NOVRSOC_NHAI_NIM_API_KEY_FILE` (mode 0400): read when the worker starts, held in
memory, sent only in the Authorization header, and never logged, returned or placed in an error. JSON schema output is
requested, and `validate.py` still decides. Each failure becomes a fixed code; provider text is dropped. Token counts come
from the provider's usage, estimated when it reports none, so a request is never recorded as free. When the gate is closed
(DEC-2) the worker sends nothing to NIM: the job runs on the local fallback, or fails with `external_disabled`.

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

## Usage accounting (no token cap)

Every inference request writes one row to `novrsoc.ai_usage_events` (migration `0027_ai_usage_mfa`, row-level security
keyed on the organization). A row holds the provider, model, prompt and completion tokens, latency and outcome. It never
holds prompts, completions or evidence.

**There is no daily or per-organization token cap** (owner decision, 2026-12-08). The optional cap of the earlier
release (`NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY`, refusal code `budget_exhausted`) was removed from the worker and the
settings; a leftover variable in an env file is ignored. Usage is metered and shown to administrators. Operational
safety stays with the queue (one job at a time per worker), the per-job deadline and inference timeout, the single
bounded repair attempt, the retry policy, and the provider's own rate limits (`rate_limited` is recorded and retried).
A regression test (`test_no_token_cap_exists_anywhere`) fails if a cap path comes back.

Outcomes in the ledger use one vocabulary shared with the provider error codes (`success`, `rate_limited`, `timeout`,
`auth_failed`, `unavailable`, `refused`, `bad_response`, `other`; `budget_exhausted` remains readable for rows written by
the earlier release). The gateway's own words (`ok`, `rejected`, `backend_error`) are mapped on the way in, so a
successful request is recorded as `success`.

## Provider configuration (when approved)

| Variable | Purpose |
|---|---|
| `NOVRSOC_NHAI_BACKEND` | Backend name. `ollama` stays available as fallback. |
| `NOVRSOC_NHAI_MODEL` | Model identifier, pinned by version. Must also be in the gateway allow-list. |
| `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED` | Gate for any external provider. Default `false`. |
| `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` | Outbound allow-list (DEC-2). Default empty. |

The NIM key is a file that holds only the key, owned by the worker user with mode 0400, named by
`NOVRSOC_NHAI_NIM_API_KEY_FILE` (for example `/run/novrsoc-nhaai/nim.key`). The owner has already saved the key; the
repository neither holds nor prints it. The endpoint and model come from `NP_LLM_BASE_URL` (or `NIM_BASE_URL`) and
`NP_BULK_MODEL`; `NOVRSOC_NHAI_NIM_ALLOWED_HOSTS` and `NOVRSOC_NHAI_NIM_TIMEOUT_SECONDS` are optional. The key is never
stored in the database, never logged, and never placed in a template with a real value.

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
last failure code, today's token use (metered, no cap), seven days of usage, outcomes by code, the external gate, and a
configuration checklist. It never shows keys, prompts, completions, evidence or hostnames.

State words are exact. `healthy` appears only when the worker's own heartbeat is recent and reports ok. The API does not
call the model, so a configured backend with no heartbeat is `unknown`, a stale heartbeat is `unavailable`, an unset
backend is `not configured`, the test adapter is `degraded` (not a real model), and a switched-off item is `disabled`. A
provider that is not selected is never shown as operational.

## Provider onboarding (NVIDIA NIM: DEC-1 decided; external inference NOT authorized)

NVIDIA NIM is selected and its adapter exists. This is the order to enable it. Steps 1 to 3 are done in the repository;
nothing from step 4 on has been done.

1. **Decide** (DEC-1 provider, DEC-2 evidence categories, DEC-10 licence/terms) and **separately authorize external
   inference** (owner, 2026-12-08: prepared, but disabled until separately authorized). Record the decision, the
   data-processing terms and who approved it.
2. **Build the adapter** behind `InferenceBackend`. It must call `prepare_for_external()` before building any request,
   map every failure through `inference_errors.py`, report token counts to the gateway, and keep output validation in
   `validate.py` authoritative. It may not log request bodies.
3. **Store the credential.** Either a mode-0400 file read by the worker (see above) or, for per-organization keys, a
   `credential_vault` entry (purpose `connector`), encrypted by the vault, never returned by any API.
4. **Test on non-production** with synthetic evidence only. Confirm denied reference types never leave, over-limit
   evidence is dropped, secret markers are removed, and `auth_failed` is reported for a wrong key.
5. **Approve outbound types** in `NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES` (DEC-2). Only then set
   `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=true`, on the worker, as a separate, recorded change.
6. **Monitor** (below) for a week with Ollama still configured as the fallback.

**External approval.** Switching the gate on is a management decision, not an engineering one. The gate has three states
on the status page: `closed` (default), `open without approved types` (nothing can be sent), and `open` (only the approved
types, filtered). With the gate `closed` or `open without approved types`, nothing is sent to NVIDIA.

**Rollback.** Set `NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED=false` and `NOVRSOC_NHAI_BACKEND=ollama` on the worker, restart it
(one job at a time, so this is safe), and confirm the status page shows the gate `closed`. Queued jobs complete on Ollama.
Revoke the provider key at the provider, then remove the file or vault entry. Usage rows are kept.

**Monitoring.** Watch the status page: worker heartbeat age, queue age, failure codes (`rate_limited`, `timeout`,
`auth_failed`, `unavailable`, `bad_response`), token use and the 24-hour outcome counts. A run of `auth_failed` means the
credential is wrong or revoked; a run of `rate_limited` means the provider is throttling (jobs are retried, then fall back
to Ollama).

## Provider decision register (DEC-1, DEC-2)

| Item | State |
|---|---|
| Confirmed decisions | DEC-1: NVIDIA NIM is the selected hosted provider (owner decision). No evidence category is approved to leave the platform (DEC-2 open), so nothing is sent. |
| Existing local inference | Ollama on Server 3 (mutual TLS and a bearer token), model `qwen2.5:1.5b`, used by the NHAAI worker on Server 2. Verified end to end on 2026-11-27 (owner record). It is the only working backend. |
| Implemented | The NIM adapter (`connectors/nim.py`), the policy wrapper that retries and falls back external to local only, the worker routing, per-provider usage rows, and fake-transport tests. |
| Not done | A call to NVIDIA from this repository; a price record (none supplied); the data-processing terms on file; a production cutover. |

**Recommendation (one):** keep Ollama as the production backend until DEC-2 is decided. Then start DEC-2 with the two
categories the analyst has already reviewed, `alert` and `finding`, redacted, and nothing else, and attach NVIDIA's
data-processing terms (no training on submitted data, a stated retention period) to the DEC-1 record.

**Decision needed from management (DEC-2 and the separate authorization of external inference):** confirm the evidence
categories allowed to leave. No token budget is needed (owner decision: no cap).

## NHAAI cutover (not started; Ollama stays)

Nothing below has been done. The worker heartbeat has **not** been verified in this pass; until the worker reports, the
status page shows the backend as `unknown`, which is the honest state.

Prerequisites: DEC-1 (done), DEC-2 recorded and external inference separately authorized; migrations `0027` and `0028` applied and rehearsed (see DEPLOYMENT.md,
"V2 closeout release"); the external adapter unit-tested with a fake transport (done); the provider key in a
mode-0400 file on the worker host and the vault key backed up apart from the database (DEC-14); an egress rehearsal with
synthetic evidence; a rollback rehearsal; and an approved network change that lets **only the NHAAI worker** open outbound
HTTPS (443) to the NIM host (`*.nvidia.com`). No firewall or routing change was made in this pass, and whether the
worker can already reach that host was not checked.

Sequence: (1) deploy the release with the gate closed and confirm the status page: Ollama healthy by heartbeat, gate
`closed`. (2) Confirm the key file is in place (mode 0400) without reading it. (3) On a staging copy, enable the provider
and run synthetic jobs: denied types never leave, `auth_failed` is reported when the key is wrong. (4) In production, set the
allow-list to the approved types, then the gate to `true` on the worker, as a separate recorded change, with
`NOVRSOC_NHAI_BACKEND=ollama` still the fallback. (5) Watch the status page for a week. Rollback is the two settings
under "Provider onboarding". Server 3 is not changed at any step.

## Unresolved decisions

| ID | Decision | Effect until decided |
|---|---|---|
| DEC-1 | External AI provider | **Decided: NVIDIA NIM.** Adapter implemented; sends nothing while DEC-2 is open. |
| DEC-2 | Evidence categories that may leave the platform | Empty allow-list: nothing leaves. |
| DEC-4 | Daily token budgets and plan limits | **Decided 2026-12-08: no token cap.** Usage is metered only. |
| DEC-7 | MFA enforcement for roles and the recovery policy | Enforcement off. MFA optional. |
| DEC-10 | Feed licences and credentials (abuse.ch, TAXII sources) | Every feed disabled. |
| DEC-12 | Retention periods and destructive purge | Dry run only, disabled at 0. |
| DEC-14 | Off-site backup and vault key custody | Vault key backup is undefined; do not enforce MFA for administrators. |

## Approval and safety invariants (unchanged)

- AI output is a draft. `executes_automatically` is fixed to `false`.
- Consequential recommendations require a human (`requires_human_approval`).
- Live SOAR containment stays disabled.
- Wazuh detection rules stay disabled until approved.
- KEV-to-alert correlation is implemented as evidence only (it opens no alert, case or action) and ships **off**:
  `NOVRSOC_TI_KEV_CORRELATION_MINUTES=0`. Switching it on is a configuration change.
