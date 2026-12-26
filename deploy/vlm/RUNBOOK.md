# VLM, reporting and account-security rollout runbook (migrations 0042 and 0043)

Nothing here has been run. Every step needs the owner's explicit approval at the time. The jobs worker and the migrate one-shot are the
only things that write; no step below scans, opens a firewall rule or changes a production setting by itself.

## 1. Before deployment

1. Take a database backup with the existing backup timer, and record the current image tags (for the rollback in section 6).
2. Review the migration source: `packages/db/migrations/versions/0042_vlm_core.py` and `0043_backend_completion.py`.
   0043 adds tables (`report_schedules`, `report_recipients`, `report_deliveries`, `user_notification_prefs`, `posture_snapshots`,
   `vlm_risk_runs`, `vlm_risk_history`), SECURITY DEFINER functions (`org_members`, `notification_pref`, `my_sessions`,
   `revoke_my_session`, `revoke_my_other_sessions`) and four indexes. It changes no existing rows. Index creation on `alerts`, `cases`,
   `soar_runs` and `report_requests` takes a short lock on each table: apply outside peak hours.
3. Build and tag the API, jobs and web images from the approved commit.

## 2. Apply the migrations (when approved)

The `migrate` one-shot in `deploy/server2/compose.yaml` runs `alembic upgrade head` before the API starts. Both revisions apply in order.
Downgrade is available (`0043` then `0042`) and drops the new objects only.

## 3. Discovery engines image

Flags default on in code, but a discovery engine only runs when its worker is started, and that is a separate approval.

    scripts/vlm/build_engines.sh                   # reads deploy/docker/vlm-engines.checksums; fails if a download differs from its SHA-256
    export NOVRSOC_VLM_IMAGE_TAG=<tag it printed>
    export VLM_ALLOWED_NETWORKS=<comma CIDRs the worker may probe>

The pinned hashes were copied from each ProjectDiscovery release's own checksum file. Nmap comes from the signed Debian archive.
Starting the worker (`docker compose -f compose.yaml -f compose.vlm-engines.yaml --profile vlm up -d vlm-engines`) needs the owner's approval and
a host firewall decision for the `vlm-egress` network. Scans stay inside each organization's declared scope.

## 4. Risk formula 2.0 for existing findings

Existing findings keep their stored score until a person runs a controlled migration. The background refresh only explains; it never
rewrites stored scores. Needs `vms:scope`. All calls are under `/api/v1/vlm/risk/runs`.

1. Dry run. `POST /risk/runs {"mode":"dry_run","batch_size":500,"note":"..."}`. It reads findings in batches by cursor and writes nothing
   to them. The jobs worker advances one batch per cycle; a person can also `POST /risk/runs/{id}/step`.
2. Review. `GET /risk/runs/{id}` returns the before and after counts per priority, the largest movers, and the share that would change.
   Stop here if the picture is wrong: `POST /risk/runs/{id}/cancel`.
3. Apply. `POST /risk/runs {"mode":"apply","confirm":true}`. It is refused unless a completed dry run of the same formula exists.
   Each finding's old score and priority are written to `vlm_risk_history` before it changes, so a retried batch cannot double-apply.
   Only one run per organization can be running.
4. Restore, if needed. `POST /risk/runs/{id}/restore` puts back the old values, but only for findings still at the values the run applied
   (a finding rescored since is left alone and counted as skipped). History rows are kept.

Recommended: run one organization first, compare, then the rest. About 22,000 open findings is 44 batches of 500.

## 5. Reporting and account security

Schedules, recipients and delivery run from the existing jobs worker (`maintain_reporting`). Email delivery sends a link, never report content,
and only works when the email provider is configured; otherwise a delivery is recorded as failed with that reason and can be retried.
The daily posture snapshot starts recording on the first jobs cycle after deployment, so posture history begins then and is not reconstructed.
Session listing shows when a session started and expires; device and address are not recorded and are not shown.

## 6. Rollback

1. Previous images by the tags recorded in section 1.
2. `alembic downgrade 0042_vlm_core` removes the 0043 objects (this deletes report schedules, deliveries, preferences, posture snapshots and
   risk history). Restore Risk 2.0 values first (section 4, step 4) if you still need them.
