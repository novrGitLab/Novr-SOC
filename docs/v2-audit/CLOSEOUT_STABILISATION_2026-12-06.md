# NovrSOC V2 closeout: stabilisation notes (Workstreams 2D and 2E)

Date: 6 December 2026. Branch at the start of the pass: `feature/historical-alert-backfill`.

This pass was **source only**. It ran no Git command, test, build, scan, migration, deployment or server change. Where this
document says something works, it says whether that was verified earlier or is unverified now.

## 1. Web image: `npm ci` stall (2D)

**What was reviewed:** `deploy/docker/web.Dockerfile`, `apps/web/package.json`, `apps/web/package-lock.json`, `.dockerignore`,
the CI web job (`.github/workflows/ci.yml`). Nothing was installed, built or changed.

| Finding | Detail |
|---|---|
| Install step | `COPY package.json package-lock.json` then `RUN npm ci --no-audit --no-fund` on `node:22-bookworm-slim`, pinned by digest. Correct layering: the install layer is cached until the lockfile changes. |
| Lockfile | `lockfileVersion` 3, 520 package entries; 519 resolve to `registry.npmjs.org`, one is the root; every entry has an integrity hash; no git, tarball-URL or private-registry dependency. |
| Install scripts | One package only (`core-js`, which prints a banner). Nothing downloads a binary at install time: the platform packages (`@next/swc-*`, `@img/sharp-*`) are ordinary optional dependencies fetched from the registry. |
| npm configuration | No `.npmrc` anywhere. So npm's defaults apply: 2 retries, 60 s maximum retry wait, **5 minute** fetch timeout. |
| Build context | `.dockerignore` excludes `**/node_modules`, `**/.next` and `**/*.tsbuildinfo`, so the Windows `node_modules` on the host is not copied in. |
| Versions | The workstation has Node 24 and npm 11; the image has Node 22 with its own (older) npm. Lockfile v3 is read by both. `package.json` has no `engines` field. Which npm wrote the lockfile is not recorded. |
| CI | The same `npm ci` runs on a GitHub-hosted runner with Node 22 and an npm cache. Whether it passed is not known from this repository. |

**Likely cause (not confirmed): the network path from the build container, not the project files.** Nothing in the
Dockerfile, lockfile or install configuration can make `npm ci` wait without a network read in progress. With no `.npmrc`,
a connection that is accepted but never answers (typical of an IPv6 route that goes nowhere, a DNS or MTU problem under
Docker Desktop/WSL2, or a VPN) is retried with a 5 minute timeout per attempt, which looks like a hang for 15 minutes or
more before it either recovers or fails. A slow or throttled registry would look the same but usually recovers.

**Not changed, on purpose:** the lockfile (no reason to regenerate it), and the Dockerfile (a change cannot be tested in this
pass). Two changes are proposed for after the cause is known; both are safe and reversible:

```dockerfile
# faster failure and more retries instead of a silent wait
RUN npm ci --no-audit --no-fund --fetch-retries=5 --fetch-retry-mintimeout=2000 --fetch-retry-maxtimeout=20000 --fetch-timeout=60000
# optional, with BuildKit: keep npm's download cache between builds
# RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
```

**Exact next verification (run on the workstation, PowerShell; nothing here changes the repository):**

```powershell
# 1. Can a container reach the registry at all, and how fast? (15 s limit, no retries)
docker run --rm node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee `
  sh -c "npm ping --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000 --loglevel=http"

# 2. If that stalls or fails, compare IPv4 only (this is the usual cause under Docker Desktop):
docker run --rm -e NODE_OPTIONS=--dns-result-order=ipv4first node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee `
  sh -c "npm ping --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000 --loglevel=http"

# 3. If step 1 works, rebuild with progress shown and a hard stop, to see which package stalls:
docker build --progress=plain --no-cache -f deploy/docker/web.Dockerfile -t novrsoc-web:verify .
```

If step 1 fails and step 2 works, the fix is the host's Docker network (IPv6 off for the Docker network, or a corrected
DNS), not the repository. If both work and the build still stalls, run step 3 and read the last `http fetch GET` line.

## 2. Migration review (2E): 0025 to 0028

Reviewed from source only. No migration was executed.

| Check | Result |
|---|---|
| Revision chain | `0024_cve_enrichment` → `0025_mssp_operations` → `0026_client_admin_role` → `0027_ai_usage_mfa` → `0028_retention_dry_runs`. One line, one head, no branch label. All revision identifiers are within Alembic's 32-character version column. |
| 0027 upgrade | Adds `ai_usage_events` (row-level security on `app_org()`; the application role gets `SELECT, INSERT`; the NHAAI role gets **column-level** `INSERT`/`SELECT` only); adds ten `mfa_*` columns to `users`; adds nine `SECURITY DEFINER` functions with a pinned `search_path`, `REVOKE ALL … FROM PUBLIC`, and `EXECUTE` for the application role only. Nothing is backfilled. |
| 0028 upgrade | Adds `retention_dry_runs` (row-level security; `SELECT, INSERT` only; check constraints keep a failed row and its error code consistent). |
| Idempotence | Neither is re-runnable (plain `CREATE`); Alembic's version table prevents a second run. A failed run rolls back as a whole (PostgreSQL transactional DDL), so a half-applied state does not occur. |
| Downgrade | Present and ordered correctly (functions, index, columns, table). **Destructive:** downgrading 0027 drops every MFA enrolment and recovery-code set (the users keep their accounts and passwords, and lose their second factor) and the whole AI usage ledger; downgrading 0028 drops the retention dry-run history. |
| Downgrade with the new image running | Breaks sign-in (the API reads the `mfa_*` columns). Roll the **image** back first, then, only if unavoidable, the schema. |
| Production policy | Do not downgrade in production. Prefer leaving the additive schema in place and not enrolling anyone. Restore from the pre-upgrade backup only for data loss. |
| Rehearsal | `apps/api/tests/test_migrations_v2.py` upgrades a database seeded at 0026 to 0028, checks existing rows and privileges, downgrades to 0026 and upgrades again. It passed on a disposable database during the earlier verification phase; it was not run in this pass. |
| Role prerequisite | `novrsoc_nhai` must exist. Migration 0016 already refuses to run without it, so any database at 0026 has it. |
| Database version | The Compose file pins `postgres:16-alpine` by digest. `gen_random_uuid()` is built in from 13; adding columns with constant defaults does not rewrite the table from 11. |
| Locks | `ALTER TABLE users` takes a brief exclusive lock: sign-in pauses for a moment. Apply in a quiet window. The new index is partial and starts empty. |
| Compatibility | Additive, so the previous image should run against the new schema (by reasoning; not tested). The **new** image against the **old** schema fails on sign-in: never start it before `migrate` has finished (Compose orders this). |

**Production prerequisites (before applying 0027 and 0028):** `alembic current` shows `0026_client_admin_role`; a fresh
encrypted backup with a restore drill, copied off the host; the vault key file in place and backed up apart from the
database; the rehearsal above repeated on a copy of the production database; `NOVRSOC_MFA_REQUIRED_ROLES` left empty.

**Not changed here:** the migrations. No source defect was found in them that justified editing a revision that has never
been applied; any change would also have to update the pinned grants test and the rehearsal test.

## 3. What to run yourself (nothing below was run in this pass)

```powershell
# from the repository root, Python 3.12, the disposable test database up (deploy/dev/compose.yaml)
python -m pip install "bandit==1.7.10"
python -m bandit -r apps/api/app services/edge -ll -q            # expect no findings; see docs/v2-audit/BANDIT_REVIEW.md
python -m pytest -q apps/api/tests                                # includes the new tests/test_provider_policy.py
python -m pytest -q packages/contracts/tests
python -m unittest discover -s services/edge/forwarder/tests
python -m unittest discover -s services/edge/threat_intel/tests -v
python scripts/contracts/export.py --check                        # expect clean: no contract model changed in this pass
python scripts/contracts/compat.py
python scripts/release/publication.py                             # REGENERATES the allowlist and manifest (stale after the IP scrub)
python scripts/release/preflight.py --no-gitleaks                 # expect 8 of 8 once the manifest is regenerated
```

Run `publication.py` **last**, after every other edit, because the manifest holds file hashes.

## 4. Logical commit groups

Nothing was committed. The working tree holds several finished pieces of work; they are grouped so that each commit has one
reason. Where one file belongs to two groups (for example `apps/api/app/modules/insights/__init__.py` holds both the
retention work and Bandit comments) it goes with the larger piece; use `git add -p` if you want them split.

| # | Commit | Contents |
|---|---|---|
| 1 | `feat(db): ai usage ledger, MFA state and retention dry-run history (0027, 0028)` | `packages/db/migrations/versions/0027_ai_usage_mfa.py`, `0028_retention_dry_runs.py`, `apps/api/tests/test_migrations_v2.py` |
| 2 | `feat(contracts): login challenge, NHAAI admin status, retention and usage contracts` | `packages/contracts/**`, `apps/web/src/foundation/api/schema.gen.ts`, `contracts.gen.ts` |
| 3 | `feat(auth): TOTP multi-factor sign-in, recovery codes, production guards` | `apps/api/app/auth/mfa.py`, `core/totp.py`, `routers/auth.py`, `core/ratelimit.py`, `core/config.py`, `cli.py`, `apps/api/tests/test_mfa.py`, `conftest.py`, `apps/web/src/app/login/**`, `foundation/api/client.ts`, `docs/public/MFA_RECOVERY.md`, `docs/public/SECURITY_HARDENING.md` |
| 4 | `feat(nhai): provider-neutral policy, usage budgets, outbound masking, admin status` | `apps/api/app/nhai/**`, `connectors/inference_errors.py`, `connectors/provider_policy.py`, `modules/nhai/**`, `jobs.py`, `apps/web/src/app/(app)/app/nhai/**`, `tests/test_provider_policy.py`, `tests/test_v2_closeout.py`, `tests/modules/nhai/**`, `docs/public/NOVR_INTELLIGENCE.md` |
| 5 | `feat(insights): non-destructive retention dry run, TAXII boundary` | `apps/api/app/insights/**`, `modules/insights/**`, `apps/web/src/app/(app)/app/insights/**`, `services/edge/threat_intel/**`, `tests/modules/insights/**` |
| 6 | `fix(security): resolve static-analysis findings individually` | the remaining `apps/api/app/modules/*`, `assets/reconcile.py`, `routers/tenant.py`, `protection/engine.py`, `services/edge/forwarder/**`, `services/edge/response_bridge/**`, `docs/v2-audit/BANDIT_REVIEW.md` |
| 7 | `chore(release): placeholders for server addresses, preflight, deployment docs` | `deploy/**`, `ENVIRONMENT_CONFIGURATION.md`, `README.md`, `docs/public/DEPLOYMENT.md`, `docs/public/ARCHITECTURE.md`, `scripts/release/**`, `.github/workflows/ci.yml`, `.gitignore`, `docs/v2-audit/CLOSEOUT_STABILISATION_2026-12-06.md`, and last, `release/PUBLIC_MANIFEST.tsv` and the allowlist after `publication.py` |

## 5. Git commands for you to run (PowerShell)

Inspect first, change nothing:

```powershell
git branch --show-current
git status --short --branch
git log --oneline -8
git diff --stat
git diff --check                      # whitespace and conflict-marker problems
git ls-files --others --exclude-standard   # new files that are not tracked yet
git stash list                        # make sure nothing is parked
```

Review each group before staging it (example for group 3):

```powershell
git diff -- apps/api/app/core/config.py apps/api/app/routers/auth.py
git diff --stat -- apps/web/src/app/login apps/web/src/foundation/api/client.ts
```

Stage and commit one group at a time. Check the staged set before every commit, and stop if it holds a file you did not expect:

```powershell
git add -- packages/db/migrations/versions/0027_ai_usage_mfa.py packages/db/migrations/versions/0028_retention_dry_runs.py apps/api/tests/test_migrations_v2.py
git diff --cached --stat
git commit -m "feat(db): ai usage ledger, MFA state and retention dry-run history (0027, 0028)" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"

git add -- packages/contracts apps/web/src/foundation/api/schema.gen.ts apps/web/src/foundation/api/contracts.gen.ts
git diff --cached --stat
git commit -m "feat(contracts): login challenge, NHAAI admin status, retention and usage contracts" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"

git add -- apps/api/app/auth apps/api/app/core/totp.py apps/api/app/routers/auth.py apps/api/app/core/ratelimit.py apps/api/app/core/config.py apps/api/app/cli.py apps/api/tests/test_mfa.py apps/api/tests/conftest.py apps/web/src/app/login apps/web/src/foundation/api/client.ts docs/public/MFA_RECOVERY.md docs/public/SECURITY_HARDENING.md
git diff --cached --stat
git commit -m "feat(auth): TOTP multi-factor sign-in, recovery codes, production guards" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"

git add -- apps/api/app/nhai apps/api/app/connectors/inference_errors.py apps/api/app/connectors/provider_policy.py apps/api/app/modules/nhai apps/api/app/jobs.py "apps/web/src/app/(app)/app/nhai" apps/api/tests/test_provider_policy.py apps/api/tests/test_v2_closeout.py apps/api/tests/modules/nhai docs/public/NOVR_INTELLIGENCE.md
git diff --cached --stat
git commit -m "feat(nhai): provider-neutral policy, usage budgets, outbound masking, admin status" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"

git add -- apps/api/app/insights apps/api/app/modules/insights "apps/web/src/app/(app)/app/insights" services/edge/threat_intel apps/api/tests/modules/insights
git diff --cached --stat
git commit -m "feat(insights): non-destructive retention dry run, TAXII boundary" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"

git add -- apps/api/app/modules apps/api/app/assets apps/api/app/routers/tenant.py apps/api/app/protection apps/api/app/nhai/posture.py services/edge/forwarder services/edge/response_bridge docs/v2-audit/BANDIT_REVIEW.md
git diff --cached --stat
git commit -m "fix(security): resolve static-analysis findings individually" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

Then regenerate the manifest (section 3) and commit group 7:

```powershell
python scripts/release/publication.py
python scripts/release/preflight.py --no-gitleaks
git add -- deploy ENVIRONMENT_CONFIGURATION.md README.md docs/public/DEPLOYMENT.md docs/public/ARCHITECTURE.md scripts/release .github/workflows/ci.yml .gitignore docs/v2-audit release
git diff --cached --stat
git commit -m "chore(release): placeholders for server addresses, preflight, deployment docs" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
git status --short                    # expect nothing left, or only files you chose to leave
```

Group 6 stages whole directories that group 4 and 5 already took; Git stages only what is still modified, so run the
groups in this order. If `git diff --cached --stat` shows a file under the wrong group, `git restore --staged <path>` and
stage it again. Nothing here pushes; pushing is a separate step for you.
