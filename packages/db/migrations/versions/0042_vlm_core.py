"""Vulnerability Lifecycle Management (VLM) core domain on top of the existing VMS tables (NOT APPLIED).

Nothing here replaces the VMS: scopes, scan jobs, findings, remediation tasks and the credential vault stay the canonical tables.

* `vlm_scan_runs`: one guided scan request (profile A-F). Its `plan` is the ordered stages the profile resolved to, with the
  reason any stage was skipped. A run needs its own row because a profile may create several scan jobs (discovery, then
  Greenbone) or none (endpoint intelligence).
* `vms_scan_jobs`: `vlm_run_id` and `vlm_stage` tie a job to the run stage it executes; `credential_id` stays the Greenbone
  task's credential.
* `vms_findings`: `exploitability` (a class derived from CISA KEV, a public-exploit signal or neither, never invented),
  `risk_factors` (the explanation of the risk score: each factor, its weight and its source), `authenticated_confirmation`.
* `vms_remediation_tasks`: an owner, an approval state and the verification that closed it.
* `vlm_discovered_hosts`: hosts a discovery engine saw. A host is registered as an asset ONLY when it lies inside an approved
  scope and outside the protected networks; every other host stays here as a candidate with the reason. Discovery never
  creates authorization.
* `vlm_finding_evidence`: what each scanner reported for a finding, kept per source so a correlated finding keeps every
  source's evidence (the finding row is the ONE exposure; this table is its proof).
* `vlm_risk_acceptances`: the approval workflow for accepting a risk (request, approval by a different person, expiry).
* `vlm_remediation_events`: the append-only timeline of a finding's remediation (assignment, approval, fix, retest, closure).
* `vlm_credential_bindings`: which scope a vault credential may be used against, and the last connectivity test outcome (a
  test result, never a secret).
* `vlm_engine_reports`: the layers a scan worker has itself verified for an engine (installed, reachable, authenticated,
  functional), one row per organization, engine and layer. The `vms_worker_heartbeats` row is one per worker identity and
  several workers share it, so per-engine evidence cannot live there. The end-to-end layer is never stored: it is derived
  from completed scan jobs.
* `credential_vault`: envelope encryption columns (a per-credential data key wrapped by the installation key) and the SNMP
  version kinds. Existing credentials stay readable (envelope = false) and are re-wrapped when they are next rotated.

Downgrade drops the new tables and columns. Rows in the new tables are derived or workflow data; the findings, scans and
credentials they refer to are untouched.

Revision ID: 0042_vlm_core
Revises: 0041_ti_enrichment
"""
from alembic import op

revision = "0042_vlm_core"
down_revision = "0041_ti_enrichment"
branch_labels = None
depends_on = None

KINDS_NEW = "'ssh_password', 'ssh_key', 'smb', 'esxi', 'snmp', 'snmp_v3', 'api_key', 'oauth_client'"
KINDS_OLD = "'ssh_password', 'ssh_key', 'smb', 'esxi', 'snmp', 'api_key', 'oauth_client'"
TENANT_TABLES = ("vlm_scan_runs", "vlm_discovered_hosts", "vlm_finding_evidence", "vlm_risk_acceptances", "vlm_remediation_events",
                 "vlm_credential_bindings", "vlm_engine_reports")


def upgrade() -> None:
    op.execute(f"""
    CREATE TABLE novrsoc.vlm_scan_runs (
      id               uuid PRIMARY KEY,
      org_id           uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      idempotency_key  text NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
      profile          text NOT NULL CHECK (profile IN ('quick_discovery', 'network_assessment', 'authenticated_assessment',
                                                        'deep_assessment', 'endpoint_intelligence', 'full_assessment')),
      scope_id         uuid NOT NULL,
      targets          text[] NOT NULL,
      credential_ids   uuid[] NOT NULL DEFAULT '{{}}',
      plan             jsonb NOT NULL CHECK (jsonb_typeof(plan) = 'array'),
      requested_by     uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      requested_label  text NOT NULL DEFAULT '',
      created_at       timestamptz NOT NULL DEFAULT now(),
      finished_at      timestamptz,
      UNIQUE (org_id, idempotency_key), UNIQUE (id, org_id),
      FOREIGN KEY (scope_id, org_id) REFERENCES novrsoc.vms_scopes (id, org_id));
    CREATE INDEX vlm_scan_runs_recent ON novrsoc.vlm_scan_runs (org_id, created_at DESC);

    ALTER TABLE novrsoc.vms_scan_jobs
      ADD COLUMN vlm_run_id uuid,
      ADD COLUMN vlm_stage text CHECK (vlm_stage IS NULL OR length(vlm_stage) <= 40),
      ADD CONSTRAINT vms_scan_jobs_vlm_run FOREIGN KEY (vlm_run_id, org_id) REFERENCES novrsoc.vlm_scan_runs (id, org_id);
    CREATE INDEX vms_scan_jobs_vlm_run ON novrsoc.vms_scan_jobs (vlm_run_id) WHERE vlm_run_id IS NOT NULL;

    ALTER TABLE novrsoc.vms_findings
      ADD COLUMN exploitability text NOT NULL DEFAULT 'unknown'
        CHECK (exploitability IN ('exploited_in_the_wild', 'public_exploit', 'no_known_exploit', 'unknown')),
      ADD COLUMN risk_factors jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(risk_factors) = 'object'),
      ADD COLUMN authenticated_confirmation boolean NOT NULL DEFAULT false;

    ALTER TABLE novrsoc.vms_remediation_tasks
      ADD COLUMN owner_label text NOT NULL DEFAULT '' CHECK (length(owner_label) <= 200),
      ADD COLUMN approval_state text NOT NULL DEFAULT 'not_required'
        CHECK (approval_state IN ('not_required', 'requested', 'approved', 'rejected')),
      ADD COLUMN approved_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      ADD COLUMN approved_at timestamptz,
      ADD COLUMN completed_at timestamptz;

    ALTER TABLE novrsoc.credential_vault
      ADD COLUMN envelope boolean NOT NULL DEFAULT false,
      ADD COLUMN wrapped_dek bytea,
      ADD COLUMN dek_nonce bytea,
      ADD CONSTRAINT credential_vault_envelope CHECK (NOT envelope OR (wrapped_dek IS NOT NULL AND dek_nonce IS NOT NULL));
    ALTER TABLE novrsoc.credential_vault DROP CONSTRAINT credential_vault_kind_check;
    ALTER TABLE novrsoc.credential_vault ADD CONSTRAINT credential_vault_kind_check CHECK (kind IN ({KINDS_NEW}));

    CREATE TABLE novrsoc.vlm_discovered_hosts (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id         uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      host           text NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
      addresses      text[] NOT NULL DEFAULT '{{}}',
      source         text NOT NULL CHECK (source IN ('nmap', 'subfinder', 'dnsx', 'httpx', 'greenbone', 'wazuh')),
      decision       text NOT NULL CHECK (decision IN ('registered', 'pending_authorization', 'protected_network', 'shared_address')),
      reason         text NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
      scope_id       uuid,
      asset_id       uuid,
      job_id         uuid,
      attributes     jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(attributes) = 'object'),
      first_seen_at  timestamptz NOT NULL DEFAULT now(),
      last_seen_at   timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, host),
      FOREIGN KEY (scope_id, org_id) REFERENCES novrsoc.vms_scopes (id, org_id) ON DELETE SET NULL (scope_id),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE SET NULL (asset_id),
      FOREIGN KEY (job_id, org_id) REFERENCES novrsoc.vms_scan_jobs (id, org_id) ON DELETE SET NULL (job_id));
    CREATE INDEX vlm_discovered_hosts_decision ON novrsoc.vlm_discovered_hosts (org_id, decision, last_seen_at DESC);

    CREATE TABLE novrsoc.vlm_finding_evidence (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id         uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      finding_id     uuid NOT NULL,
      source         text NOT NULL CHECK (length(source) BETWEEN 2 AND 40),
      engine         text NOT NULL DEFAULT '' CHECK (length(engine) <= 40),
      authenticated  boolean NOT NULL DEFAULT false,
      summary        text NOT NULL DEFAULT '' CHECK (length(summary) <= 2000),
      detail         text NOT NULL DEFAULT '' CHECK (length(detail) <= 4000),
      solution       text NOT NULL DEFAULT '' CHECK (length(solution) <= 2000),
      qod            integer CHECK (qod IS NULL OR qod BETWEEN 0 AND 100),
      evidence_hash  text NOT NULL CHECK (length(evidence_hash) = 64),
      job_id         uuid,
      observed_at    timestamptz NOT NULL DEFAULT now(),
      UNIQUE (finding_id, source, evidence_hash),
      FOREIGN KEY (finding_id, org_id) REFERENCES novrsoc.vms_findings (id, org_id) ON DELETE CASCADE);
    CREATE INDEX vlm_finding_evidence_finding ON novrsoc.vlm_finding_evidence (finding_id, observed_at DESC);

    CREATE TABLE novrsoc.vlm_risk_acceptances (
      id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id                 uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      finding_id             uuid NOT NULL,
      state                  text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'rejected', 'expired', 'revoked')),
      justification          text NOT NULL CHECK (length(justification) BETWEEN 10 AND 2000),
      compensating_controls  text NOT NULL DEFAULT '' CHECK (length(compensating_controls) <= 2000),
      requested_by           uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      requested_label        text NOT NULL DEFAULT '',
      requested_at           timestamptz NOT NULL DEFAULT now(),
      expires_at             timestamptz NOT NULL,
      decided_by             uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      decided_label          text NOT NULL DEFAULT '',
      decided_at             timestamptz,
      decision_note          text NOT NULL DEFAULT '' CHECK (length(decision_note) <= 1000),
      CHECK (state <> 'approved' OR (decided_at IS NOT NULL AND decided_by IS NOT NULL)),
      CHECK (decided_by IS NULL OR requested_by IS NULL OR decided_by <> requested_by),
      FOREIGN KEY (finding_id, org_id) REFERENCES novrsoc.vms_findings (id, org_id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX vlm_risk_acceptances_open ON novrsoc.vlm_risk_acceptances (finding_id) WHERE state IN ('pending', 'approved');

    CREATE TABLE novrsoc.vlm_remediation_events (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      finding_id  uuid NOT NULL,
      kind        text NOT NULL CHECK (kind IN ('assigned', 'approval_requested', 'approved', 'rejected', 'fix_reported', 'retest_requested',
                                                'verified', 'reopened', 'risk_acceptance_requested', 'risk_accepted', 'risk_acceptance_rejected',
                                                'risk_acceptance_expired', 'note')),
      actor_id    uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      actor_label text NOT NULL DEFAULT '',
      detail      text NOT NULL DEFAULT '' CHECK (length(detail) <= 1000),
      at          timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (finding_id, org_id) REFERENCES novrsoc.vms_findings (id, org_id) ON DELETE CASCADE);
    CREATE INDEX vlm_remediation_events_finding ON novrsoc.vlm_remediation_events (finding_id, at DESC);

    CREATE TABLE novrsoc.vlm_credential_bindings (
      id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id           uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      credential_id    uuid NOT NULL,
      scope_id         uuid NOT NULL,
      last_test_state  text NOT NULL DEFAULT 'untested' CHECK (last_test_state IN ('untested', 'succeeded', 'failed')),
      last_test_detail text NOT NULL DEFAULT '' CHECK (length(last_test_detail) <= 300),
      last_tested_at   timestamptz,
      created_by       uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_at       timestamptz NOT NULL DEFAULT now(),
      UNIQUE (credential_id, scope_id),
      FOREIGN KEY (credential_id, org_id) REFERENCES novrsoc.credential_vault (id, org_id) ON DELETE CASCADE,
      FOREIGN KEY (scope_id, org_id) REFERENCES novrsoc.vms_scopes (id, org_id) ON DELETE CASCADE);

    CREATE TABLE novrsoc.vlm_engine_reports (
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      engine       text NOT NULL CHECK (engine IN ('nmap', 'subfinder', 'dnsx', 'httpx', 'greenbone', 'nuclei')),
      layer        text NOT NULL CHECK (layer IN ('installed', 'reachable', 'authenticated', 'functional')),
      state        text NOT NULL CHECK (state IN ('ok', 'degraded', 'fail')),
      detail       text NOT NULL DEFAULT '' CHECK (length(detail) <= 300),
      version      text NOT NULL DEFAULT '' CHECK (length(version) <= 80),
      reported_by  uuid REFERENCES novrsoc.service_identities(id) ON DELETE SET NULL,
      reported_at  timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (org_id, engine, layer));
    """)
    for t in TENANT_TABLES:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
        GRANT SELECT, INSERT, UPDATE ON novrsoc.{t} TO novrsoc_app;""")
    # Remediation events are an append-only timeline.
    op.execute("REVOKE UPDATE ON novrsoc.vlm_remediation_events FROM novrsoc_app;")


def downgrade() -> None:
    op.execute(f"""
    DROP TABLE IF EXISTS novrsoc.vlm_engine_reports;
    DROP TABLE IF EXISTS novrsoc.vlm_credential_bindings;
    DROP TABLE IF EXISTS novrsoc.vlm_remediation_events;
    DROP TABLE IF EXISTS novrsoc.vlm_risk_acceptances;
    DROP TABLE IF EXISTS novrsoc.vlm_finding_evidence;
    DROP TABLE IF EXISTS novrsoc.vlm_discovered_hosts;
    DELETE FROM novrsoc.credential_vault WHERE kind = 'snmp_v3';
    ALTER TABLE novrsoc.credential_vault DROP CONSTRAINT credential_vault_kind_check;
    ALTER TABLE novrsoc.credential_vault ADD CONSTRAINT credential_vault_kind_check CHECK (kind IN ({KINDS_OLD}));
    ALTER TABLE novrsoc.credential_vault DROP CONSTRAINT credential_vault_envelope,
      DROP COLUMN dek_nonce, DROP COLUMN wrapped_dek, DROP COLUMN envelope;
    ALTER TABLE novrsoc.vms_remediation_tasks DROP COLUMN completed_at, DROP COLUMN approved_at, DROP COLUMN approved_by,
      DROP COLUMN approval_state, DROP COLUMN owner_label;
    ALTER TABLE novrsoc.vms_findings DROP COLUMN authenticated_confirmation, DROP COLUMN risk_factors, DROP COLUMN exploitability;
    ALTER TABLE novrsoc.vms_scan_jobs DROP CONSTRAINT vms_scan_jobs_vlm_run, DROP COLUMN vlm_stage, DROP COLUMN vlm_run_id;
    DROP TABLE IF EXISTS novrsoc.vlm_scan_runs;
    """)
