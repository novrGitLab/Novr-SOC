"""NovrVMS: endpoint package inventory, vulnerability intelligence, package findings, agent commands and remediation (NOT APPLIED).

Additive. Package findings live in their own tables: the existing host/port `vms_findings` (network scanner results) are untouched, and
the two never overwrite each other. Everything is tenant-scoped with row level security.

  asset_components.component   also accepts 'novrvms' (an independent component of the same canonical asset)
  novrvms_assessments          one submission by an agent: idempotent per (org, assessment_id), with its own processing state
                               (queued, processing, processed, failed, rejected) so "received" is never reported as "processed"
  asset_packages               current normalised package inventory per asset (first/last seen, last assessment)
  vuln_advisories              vulnerability intelligence per organization (distribution advisories, upstream ranges)
  asset_vulnerabilities        one finding per (asset, CVE, package): lifecycle status, severity, SEPARATE remediation priority,
                               confidence, every detection source, guidance
  asset_vulnerability_events   append-only history (detected, updated, status changes, verification) with evidence
  agent_commands               narrowly scoped commands an agent may fetch: 'assess' or 'remediate' (a typed operation, never a shell)
  remediation_actions          approval-gated remediation of one finding: preview, approval, schedule, execution result, verification

Downgrade drops these tables (history is lost) and restores the component check, which FAILS while novrvms components exist.

Revision ID: 0032_novrvms
Revises: 0031_novragent_components
"""
from alembic import op

revision = "0032_novrvms"
down_revision = "0031_novragent_components"
branch_labels = None
depends_on = None

TENANT = ["novrvms_assessments", "asset_packages", "vuln_advisories", "asset_vulnerabilities", "asset_vulnerability_events",
          "agent_commands", "remediation_actions"]
STATUSES = ("'open', 'confirmed', 'prioritised', 'remediation_recommended', 'awaiting_approval', 'approved', 'scheduled', 'in_progress', "
            "'failed', 'verification_pending', 'remediated', 'accepted_risk', 'false_positive', 'reopened'")


def upgrade() -> None:
    op.execute(f"""
    ALTER TABLE novrsoc.asset_components DROP CONSTRAINT asset_components_component_check;
    ALTER TABLE novrsoc.asset_components ADD CONSTRAINT asset_components_component_check
      CHECK (component IN ('novragent', 'wazuh', 'greenbone_agent', 'novrvms'));

    CREATE TABLE novrsoc.novrvms_assessments (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      component_id uuid,
      assessment_id text NOT NULL CHECK (assessment_id ~ '^[A-Za-z0-9._-]{{8,80}}$'),
      kind text NOT NULL CHECK (kind IN ('full', 'incremental')),
      state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'processing', 'processed', 'failed', 'rejected')),
      agent_version text NOT NULL DEFAULT '' CHECK (length(agent_version) <= 80),
      os jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      package_count integer NOT NULL CHECK (package_count BETWEEN 0 AND 100000),
      payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{{64}}$'),
      inventory jsonb,
      requested_by_command uuid,
      collected_at timestamptz NOT NULL,
      received_at timestamptz NOT NULL DEFAULT now(),
      processed_at timestamptz,
      new_findings integer NOT NULL DEFAULT 0,
      updated_findings integer NOT NULL DEFAULT 0,
      resolved_findings integer NOT NULL DEFAULT 0,
      uncertain_matches integer NOT NULL DEFAULT 0,
      unsupported_packages integer NOT NULL DEFAULT 0,
      error text NOT NULL DEFAULT '' CHECK (length(error) <= 500),
      UNIQUE (org_id, assessment_id), UNIQUE (id, org_id),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE);
    CREATE INDEX novrvms_assessments_asset ON novrsoc.novrvms_assessments (asset_id, received_at DESC);
    CREATE INDEX novrvms_assessments_queue ON novrsoc.novrvms_assessments (received_at) WHERE state IN ('queued', 'processing');

    CREATE TABLE novrsoc.asset_packages (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      ecosystem text NOT NULL CHECK (ecosystem IN ('dpkg', 'rpm', 'apk', 'windows', 'generic')),
      name text NOT NULL CHECK (length(name) BETWEEN 1 AND 300),
      version text NOT NULL CHECK (length(version) BETWEEN 1 AND 200),
      arch text NOT NULL DEFAULT '' CHECK (length(arch) <= 40),
      source_name text NOT NULL DEFAULT '' CHECK (length(source_name) <= 300),
      publisher text NOT NULL DEFAULT '' CHECK (length(publisher) <= 300),
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at timestamptz NOT NULL DEFAULT now(),
      last_assessment uuid,
      present boolean NOT NULL DEFAULT true,
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX asset_packages_key ON novrsoc.asset_packages (org_id, asset_id, ecosystem, name, arch);
    CREATE INDEX asset_packages_name ON novrsoc.asset_packages (org_id, ecosystem, lower(name)) WHERE present;

    CREATE TABLE novrsoc.vuln_advisories (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      cve_id text NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{{4}}-[0-9]{{4,7}}$'),
      ecosystem text NOT NULL CHECK (ecosystem IN ('dpkg', 'rpm', 'generic')),
      package_name text NOT NULL CHECK (length(package_name) BETWEEN 1 AND 300),
      distro text NOT NULL DEFAULT '' CHECK (length(distro) <= 80),
      status text NOT NULL DEFAULT 'fixed' CHECK (status IN ('fixed', 'affected', 'not_affected')),
      introduced text CHECK (length(introduced) <= 200),
      fixed_version text CHECK (length(fixed_version) <= 200),
      last_affected text CHECK (length(last_affected) <= 200),
      severity text NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
      cvss numeric(3,1) CHECK (cvss BETWEEN 0 AND 10),
      source text NOT NULL CHECK (length(source) BETWEEN 2 AND 80),
      reference text NOT NULL DEFAULT '' CHECK (length(reference) <= 500),
      summary text NOT NULL DEFAULT '' CHECK (length(summary) <= 1000),
      imported_at timestamptz NOT NULL DEFAULT now(),
      imported_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      CHECK (status <> 'fixed' OR fixed_version IS NOT NULL));
    CREATE UNIQUE INDEX vuln_advisories_key ON novrsoc.vuln_advisories (org_id, cve_id, ecosystem, lower(package_name), distro, source);
    CREATE INDEX vuln_advisories_lookup ON novrsoc.vuln_advisories (org_id, ecosystem, lower(package_name));

    CREATE TABLE novrsoc.asset_vulnerabilities (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      component_id uuid,
      cve_id text NOT NULL,
      ecosystem text NOT NULL,
      package_name text NOT NULL,
      installed_version text NOT NULL,
      affected_range text NOT NULL DEFAULT '',
      fixed_version text,
      severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
      cvss numeric(3,1),
      epss numeric(6,5),
      kev boolean NOT NULL DEFAULT false,
      priority text NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
      priority_score integer NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
      priority_factors jsonb NOT NULL DEFAULT '[]'::jsonb,
      confidence text NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
      match_reason text NOT NULL DEFAULT '',
      status text NOT NULL DEFAULT 'open' CHECK (status IN ({STATUSES})),
      detection_sources text[] NOT NULL DEFAULT '{{}}',
      guidance jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      first_detected_at timestamptz NOT NULL DEFAULT now(),
      last_observed_at timestamptz NOT NULL DEFAULT now(),
      last_assessment uuid,
      closed_at timestamptz,
      closed_by_label text NOT NULL DEFAULT '' CHECK (length(closed_by_label) <= 200),
      justification text NOT NULL DEFAULT '' CHECK (length(justification) <= 2000),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (id, org_id),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE,
      CHECK (status NOT IN ('accepted_risk', 'false_positive') OR length(justification) >= 10));
    CREATE UNIQUE INDEX asset_vulnerabilities_key ON novrsoc.asset_vulnerabilities (org_id, asset_id, cve_id, ecosystem, package_name);
    CREATE INDEX asset_vulnerabilities_list ON novrsoc.asset_vulnerabilities (org_id, status, priority_score DESC);

    CREATE TABLE novrsoc.asset_vulnerability_events (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      vulnerability_id uuid NOT NULL,
      occurred_at timestamptz NOT NULL DEFAULT now(),
      kind text NOT NULL CHECK (kind IN ('detected', 'updated', 'status', 'not_observed', 'reappeared', 'verified', 'verification_failed',
                                         'remediation', 'note')),
      from_status text NOT NULL DEFAULT '',
      to_status text NOT NULL DEFAULT '',
      actor_label text NOT NULL DEFAULT '' CHECK (length(actor_label) <= 200),
      assessment_id uuid,
      details jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      FOREIGN KEY (vulnerability_id, org_id) REFERENCES novrsoc.asset_vulnerabilities (id, org_id) ON DELETE CASCADE);
    CREATE INDEX asset_vulnerability_events_v ON novrsoc.asset_vulnerability_events (vulnerability_id, occurred_at DESC);

    CREATE TABLE novrsoc.remediation_actions (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      vulnerability_id uuid NOT NULL,
      asset_id uuid NOT NULL,
      operation text NOT NULL CHECK (operation IN ('package_upgrade')),
      params jsonb NOT NULL,
      preview text NOT NULL CHECK (length(preview) <= 1000),
      state text NOT NULL DEFAULT 'awaiting_approval' CHECK (state IN ('awaiting_approval', 'approved', 'scheduled', 'dispatched', 'running',
                  'verification_pending', 'verified', 'failed', 'verification_failed', 'rejected', 'cancelled', 'expired')),
      requested_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      requested_label text NOT NULL DEFAULT '' CHECK (length(requested_label) <= 200),
      decided_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      decided_label text NOT NULL DEFAULT '' CHECK (length(decided_label) <= 200),
      decided_at timestamptz,
      decision_note text NOT NULL DEFAULT '' CHECK (length(decision_note) <= 1000),
      scheduled_for timestamptz,
      timeout_seconds integer NOT NULL DEFAULT 900 CHECK (timeout_seconds BETWEEN 30 AND 3600),
      attempts integer NOT NULL DEFAULT 0,
      max_attempts integer NOT NULL DEFAULT 2 CHECK (max_attempts BETWEEN 1 AND 5),
      started_at timestamptz,
      finished_at timestamptz,
      exit_code integer,
      result jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      error_code text NOT NULL DEFAULT '' CHECK (length(error_code) <= 60),
      verification_assessment uuid,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (id, org_id),
      FOREIGN KEY (vulnerability_id, org_id) REFERENCES novrsoc.asset_vulnerabilities (id, org_id) ON DELETE CASCADE,
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX remediation_actions_one_open ON novrsoc.remediation_actions (vulnerability_id)
      WHERE state IN ('awaiting_approval', 'approved', 'scheduled', 'dispatched', 'running', 'verification_pending');

    CREATE TABLE novrsoc.agent_commands (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      kind text NOT NULL CHECK (kind IN ('assess', 'remediate')),
      remediation_id uuid,
      params jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'delivered', 'completed', 'failed', 'expired', 'cancelled')),
      not_before timestamptz NOT NULL DEFAULT now(),
      expires_at timestamptz NOT NULL,
      delivered_at timestamptz,
      finished_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE,
      FOREIGN KEY (remediation_id, org_id) REFERENCES novrsoc.remediation_actions (id, org_id) ON DELETE CASCADE);
    CREATE INDEX agent_commands_pending ON novrsoc.agent_commands (asset_id, not_before) WHERE state IN ('pending', 'delivered');
    """)
    for t in TENANT:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());""")
    op.execute("""
    GRANT SELECT, INSERT, UPDATE ON novrsoc.novrvms_assessments, novrsoc.asset_packages, novrsoc.vuln_advisories, novrsoc.asset_vulnerabilities,
                                    novrsoc.remediation_actions, novrsoc.agent_commands TO novrsoc_app;
    GRANT SELECT, INSERT ON novrsoc.asset_vulnerability_events TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""
    DROP TABLE IF EXISTS novrsoc.agent_commands, novrsoc.remediation_actions, novrsoc.asset_vulnerability_events,
      novrsoc.asset_vulnerabilities, novrsoc.vuln_advisories, novrsoc.asset_packages, novrsoc.novrvms_assessments;
    ALTER TABLE novrsoc.asset_components DROP CONSTRAINT asset_components_component_check;
    ALTER TABLE novrsoc.asset_components ADD CONSTRAINT asset_components_component_check
      CHECK (component IN ('novragent', 'wazuh', 'greenbone_agent'));
    """)
