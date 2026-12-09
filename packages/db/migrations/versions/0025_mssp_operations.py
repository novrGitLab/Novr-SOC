"""MSSP operations: verified rule catalogue, incident correlation, the built-in standard playbook, tenant guards,
the shared threat actor catalogue and the credential vault.

  * alert_rule_policies (platform catalogue, no tenant): the NovrSOC-operated Wazuh rules that may open or update a
    case. class A (immediate), B (threshold), C (alert only). Only rows with verified = true AND enabled = true are
    ever used, and a verified row needs a verification reference (where the rule definition was read). EMPTY after
    the upgrade: nothing is pre-loaded and no case is opened automatically until operators load verified rules.
  * alert_suppressions (tenant): an operator's time-bounded suppression of a rule / agent / source address / account.
    A suppressed alert is still stored and searchable (alerts.suppression_id); it only opens no case.
  * alerts.user_name: the account named in the alert (normalised at ingest; used for correlation and response targets).
    alerts.source also accepts 'microsoft_graph' (API connector alerts).
  * cases: correlation_key, incident_group, rule_id, last_alert_at (sliding correlation window), reopened_count,
    related_case_id (an incident that recurs after its case was closed links to the earlier case).
  * case_events kinds 'reopened' and 'soar_report'.
  * soar_playbooks.builtin: the platform's standard playbook, installed in each organization as an approved version
    with no human approver ('NovrSOC platform release'). Its consequential steps can NEVER be pre-authorized: each one
    still waits for an independent person (enforced in the engine).
  * soar_steps state 'skipped_not_applicable'; soar_automation_events decisions for suppression, thresholds, reopen,
    escalation and duplicate runs; soar_policies.managed_cases (on by default: rule-driven cases need verified rules).
  * nhai_jobs.requested_by may be NULL for a job the automation queued (label 'NovrSOAR automation').
  * Tenant guards: a user whose HOME organization is a client may hold no membership in any other organization
    (trigger). Existing violations are removed, and client-home staff roles (soc_manager, analyst) become executive;
    every change is logged in membership_migration_log so the downgrade restores it exactly.
  * ti_threat_actors.shared: actors of the PLATFORM organization marked shared are readable (never writable) by every
    organization.
  * credential_vault (tenant): AES-256-GCM ciphertext only (key outside the database); purpose vms_scan or connector.
    vms_scan_jobs.credential_id references a vault entry for authenticated scans.
  * integration_connectors (tenant): API connector accounts (Microsoft Graph, ...) and their collection state.

Revision ID: 0025_mssp_operations
Revises: 0024_cve_enrichment
"""
from alembic import op

revision = "0025_mssp_operations"
down_revision = "0024_cve_enrichment"
branch_labels = None
depends_on = None

CASE_KINDS = ("'created', 'note', 'status_changed', 'alert_linked', 'assigned', 'remediation', 'evidence', 'sla_escalated', "
              "'closure', 'severity_changed'")
STEP_STATES = ("'pending', 'awaiting_approval', 'rejected', 'expired', 'dispatched', 'succeeded', 'failed', 'dry_run', "
               "'skipped_not_configured', 'refused_by_policy'")
DECISIONS = "'case_created', 'case_joined', 'run_started', 'skipped_emergency_stop', 'skipped_limit', 'skipped_severity', 'failed'"
NEW_DECISIONS = "'suppressed', 'threshold_pending', 'case_reopened', 'case_escalated', 'run_duplicate'"


def upgrade() -> None:
    op.execute(f"""
    CREATE TABLE novrsoc.alert_rule_policies (
      rule_id                     text PRIMARY KEY CHECK (rule_id ~ '^[0-9]{{1,10}}$'),
      title                       text NOT NULL CHECK (length(title) BETWEEN 3 AND 300),
      classification              text NOT NULL CHECK (classification IN ('A', 'B', 'C')),
      incident_group              text NOT NULL CHECK (incident_group ~ '^[a-z0-9][a-z0-9_-]{{1,59}}$'),
      entity                      text NOT NULL DEFAULT 'endpoint'
                                  CHECK (entity IN ('endpoint', 'endpoint_source_ip', 'endpoint_user', 'source_ip', 'user')),
      threshold_count             integer CHECK (threshold_count IS NULL OR threshold_count BETWEEN 2 AND 10000),
      threshold_window_minutes    integer CHECK (threshold_window_minutes IS NULL OR threshold_window_minutes BETWEEN 1 AND 10080),
      correlation_window_minutes  integer NOT NULL DEFAULT 1440 CHECK (correlation_window_minutes BETWEEN 5 AND 20160),
      reopen_window_minutes       integer NOT NULL DEFAULT 4320 CHECK (reopen_window_minutes BETWEEN 0 AND 43200),
      case_severity               text CHECK (case_severity IS NULL OR case_severity IN ('low', 'medium', 'high', 'critical')),
      enabled                     boolean NOT NULL DEFAULT false,
      verified                    boolean NOT NULL DEFAULT false,
      verification_reference      text NOT NULL DEFAULT '' CHECK (length(verification_reference) <= 500),
      notes                       text NOT NULL DEFAULT '' CHECK (length(notes) <= 2000),
      updated_by                  uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      updated_label               text NOT NULL DEFAULT '',
      updated_at                  timestamptz NOT NULL DEFAULT now(),
      CHECK (classification <> 'B' OR (threshold_count IS NOT NULL AND threshold_window_minutes IS NOT NULL)),
      CHECK (NOT verified OR length(verification_reference) >= 5));
    GRANT SELECT, INSERT, UPDATE, DELETE ON novrsoc.alert_rule_policies TO novrsoc_app;

    CREATE TABLE novrsoc.alert_suppressions (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      rule_id     text NOT NULL DEFAULT '' CHECK (length(rule_id) <= 20),
      agent_id    text NOT NULL DEFAULT '' CHECK (length(agent_id) <= 20),
      src_cidr    cidr,
      user_name   text NOT NULL DEFAULT '' CHECK (length(user_name) <= 128),
      reason      text NOT NULL CHECK (length(reason) BETWEEN 10 AND 1000),
      created_by  uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at  timestamptz NOT NULL DEFAULT now(),
      expires_at  timestamptz NOT NULL,
      revoked_at  timestamptz,
      revoked_label text,
      hits        integer NOT NULL DEFAULT 0,
      UNIQUE (id, org_id),
      CHECK (rule_id <> '' OR agent_id <> '' OR src_cidr IS NOT NULL OR user_name <> ''),
      CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'));
    ALTER TABLE novrsoc.alert_suppressions ENABLE ROW LEVEL SECURITY;
    CREATE POLICY alert_suppressions_tenant ON novrsoc.alert_suppressions FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.alert_suppressions TO novrsoc_app;

    ALTER TABLE novrsoc.alerts
      ADD COLUMN user_name text NOT NULL DEFAULT '' CHECK (length(user_name) <= 128),
      ADD COLUMN suppression_id uuid;
    ALTER TABLE novrsoc.alerts DROP CONSTRAINT alerts_source_check;
    ALTER TABLE novrsoc.alerts ADD CONSTRAINT alerts_source_check CHECK (source IN ('wazuh', 'local_fixture', 'microsoft_graph'));
    CREATE INDEX alerts_rule_entity ON novrsoc.alerts (org_id, rule_id, observed_at DESC);

    ALTER TABLE novrsoc.cases
      ADD COLUMN correlation_key text CHECK (correlation_key IS NULL OR length(correlation_key) <= 300),
      ADD COLUMN incident_group text,
      ADD COLUMN rule_id text,
      ADD COLUMN last_alert_at timestamptz,
      ADD COLUMN reopened_count integer NOT NULL DEFAULT 0,
      ADD COLUMN related_case_id uuid;
    CREATE INDEX cases_correlation ON novrsoc.cases (org_id, correlation_key, created_at DESC) WHERE correlation_key IS NOT NULL;
    ALTER TABLE novrsoc.case_events DROP CONSTRAINT case_events_kind_check;
    ALTER TABLE novrsoc.case_events ADD CONSTRAINT case_events_kind_check
      CHECK (kind IN ({CASE_KINDS}, 'reopened', 'soar_report'));

    ALTER TABLE novrsoc.soar_playbooks ADD COLUMN builtin boolean NOT NULL DEFAULT false;
    ALTER TABLE novrsoc.soar_playbooks DROP CONSTRAINT soar_playbooks_approved_has_approver;
    ALTER TABLE novrsoc.soar_playbooks ADD CONSTRAINT soar_playbooks_approved_has_approver
      CHECK (status <> 'approved' OR approved_by IS NOT NULL OR (builtin AND approved_label = 'NovrSOC platform release'));
    ALTER TABLE novrsoc.soar_steps DROP CONSTRAINT soar_steps_state_check;
    ALTER TABLE novrsoc.soar_steps ADD CONSTRAINT soar_steps_state_check CHECK (state IN ({STEP_STATES}, 'skipped_not_applicable'));
    ALTER TABLE novrsoc.soar_automation_events DROP CONSTRAINT soar_automation_events_decision_check;
    ALTER TABLE novrsoc.soar_automation_events ADD CONSTRAINT soar_automation_events_decision_check
      CHECK (decision IN ({DECISIONS}, {NEW_DECISIONS}));
    ALTER TABLE novrsoc.soar_policies ADD COLUMN managed_cases boolean NOT NULL DEFAULT true;
    -- never act on history: a policy that never had automation on starts now
    UPDATE novrsoc.soar_policies SET automation_since = now(), automation_cursor_at = now(),
      automation_cursor_id = '00000000-0000-0000-0000-000000000000' WHERE automation_since IS NULL;

    ALTER TABLE novrsoc.nhai_jobs ALTER COLUMN requested_by DROP NOT NULL;
    ALTER TABLE novrsoc.nhai_jobs ADD CONSTRAINT nhai_jobs_requester
      CHECK (requested_by IS NOT NULL OR requested_label = 'NovrSOAR automation');

    -- ---- organization portal: read-only reporting permissions for portal users (catalogue: app/authz/catalog.py)
    INSERT INTO novrsoc.role_permissions (role_key, permission_key)
      SELECT 'portal_user', p FROM unnest(ARRAY['reports:read', 'vms:read', 'assets:read', 'endpoints:read', 'protection:read']) p
      ON CONFLICT DO NOTHING;

    -- ---- tenant guards on memberships
    CREATE TABLE novrsoc.membership_migration_log (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      membership_id uuid NOT NULL, user_id uuid NOT NULL, org_id uuid NOT NULL,
      old_role text NOT NULL, old_scope text NOT NULL, action text NOT NULL CHECK (action IN ('removed', 'role_changed')),
      new_role text, logged_at timestamptz NOT NULL DEFAULT now());
    REVOKE ALL ON novrsoc.membership_migration_log FROM PUBLIC;   -- schema owner only (audit of this migration)
    INSERT INTO novrsoc.membership_migration_log (membership_id, user_id, org_id, old_role, old_scope, action)
      SELECT m.id, m.user_id, m.org_id, m.role_key, m.access_scope, 'removed' FROM novrsoc.memberships m
      WHERE m.access_scope <> 'home' AND EXISTS (SELECT 1 FROM novrsoc.memberships h JOIN novrsoc.organizations o ON o.id = h.org_id
                                                 WHERE h.user_id = m.user_id AND h.access_scope = 'home' AND o.kind = 'client');
    DELETE FROM novrsoc.memberships m WHERE m.id IN (SELECT membership_id FROM novrsoc.membership_migration_log WHERE action = 'removed');
    INSERT INTO novrsoc.membership_migration_log (membership_id, user_id, org_id, old_role, old_scope, action, new_role)
      SELECT m.id, m.user_id, m.org_id, m.role_key, m.access_scope, 'role_changed', 'executive' FROM novrsoc.memberships m
      JOIN novrsoc.organizations o ON o.id = m.org_id
      WHERE m.access_scope = 'home' AND o.kind = 'client' AND m.role_key IN ('soc_manager', 'analyst', 'super_admin');
    UPDATE novrsoc.memberships SET role_key = 'executive'
      WHERE id IN (SELECT membership_id FROM novrsoc.membership_migration_log WHERE action = 'role_changed');

    CREATE FUNCTION novrsoc.memberships_tenant_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
      SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF NEW.access_scope <> 'home' AND EXISTS (
           SELECT 1 FROM novrsoc.memberships h JOIN novrsoc.organizations o ON o.id = h.org_id
           WHERE h.user_id = NEW.user_id AND h.access_scope = 'home' AND o.kind = 'client') THEN
        RAISE EXCEPTION 'a user of a client organization cannot be assigned to another organization'
          USING ERRCODE = 'check_violation';
      END IF;
      IF NEW.access_scope = 'home' AND NEW.role_key = 'super_admin'
         AND (SELECT kind FROM novrsoc.organizations WHERE id = NEW.org_id) <> 'platform' THEN
        RAISE EXCEPTION 'super_admin exists only in the platform organization' USING ERRCODE = 'check_violation';
      END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER memberships_tenant_guard BEFORE INSERT OR UPDATE ON novrsoc.memberships
      FOR EACH ROW EXECUTE FUNCTION novrsoc.memberships_tenant_guard();
    REVOKE ALL ON FUNCTION novrsoc.memberships_tenant_guard() FROM PUBLIC;

    -- ---- shared threat actor catalogue (platform organization, read-only to tenants)
    CREATE FUNCTION novrsoc.platform_org_id() RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER
      SET search_path = novrsoc, pg_temp AS $$ SELECT id FROM novrsoc.organizations WHERE kind = 'platform' $$;
    REVOKE ALL ON FUNCTION novrsoc.platform_org_id() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.platform_org_id() TO novrsoc_app;
    ALTER TABLE novrsoc.ti_threat_actors ADD COLUMN shared boolean NOT NULL DEFAULT false;
    CREATE POLICY ti_threat_actors_shared_read ON novrsoc.ti_threat_actors FOR SELECT
      USING (shared AND org_id = novrsoc.platform_org_id());

    -- ---- credential vault (ciphertext only)
    CREATE TABLE novrsoc.credential_vault (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      purpose       text NOT NULL CHECK (purpose IN ('vms_scan', 'connector')),
      kind          text NOT NULL CHECK (kind IN ('ssh_password', 'ssh_key', 'smb', 'esxi', 'snmp', 'api_key', 'oauth_client')),
      name          text NOT NULL CHECK (length(name) BETWEEN 3 AND 120),
      username      text NOT NULL DEFAULT '' CHECK (length(username) <= 128),
      key_id        text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 64),
      nonce         bytea NOT NULL,
      ciphertext    bytea NOT NULL,
      fingerprint   text NOT NULL CHECK (length(fingerprint) = 16),
      version       integer NOT NULL DEFAULT 1,
      created_by    uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at    timestamptz NOT NULL DEFAULT now(),
      rotated_at    timestamptz,
      last_used_at  timestamptz,
      use_count     integer NOT NULL DEFAULT 0,
      revoked_at    timestamptz,
      UNIQUE (org_id, purpose, name), UNIQUE (id, org_id));
    ALTER TABLE novrsoc.credential_vault ENABLE ROW LEVEL SECURITY;
    CREATE POLICY credential_vault_tenant ON novrsoc.credential_vault FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.credential_vault TO novrsoc_app;
    ALTER TABLE novrsoc.vms_scan_jobs ADD COLUMN credential_id uuid,
      ADD CONSTRAINT vms_scan_jobs_credential FOREIGN KEY (credential_id, org_id) REFERENCES novrsoc.credential_vault (id, org_id);

    -- ---- API connector accounts
    CREATE TABLE novrsoc.integration_connectors (
      id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id             uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      provider           text NOT NULL CHECK (provider IN ('microsoft_graph', 'google_workspace', 'cisco_umbrella', 'cisco_duo',
                                                           'cisco_meraki', 'cisco_secure_endpoint')),
      display_name       text NOT NULL CHECK (length(display_name) BETWEEN 3 AND 120),
      external_tenant_id text NOT NULL DEFAULT '' CHECK (length(external_tenant_id) <= 200),
      credential_id      uuid,
      status             text NOT NULL DEFAULT 'pending_consent'
                         CHECK (status IN ('pending_consent', 'connected', 'error', 'disconnected', 'not_supported')),
      auth_state         text NOT NULL DEFAULT 'not_authenticated'
                         CHECK (auth_state IN ('not_authenticated', 'authenticated', 'refused', 'revoked')),
      last_attempt_at    timestamptz,
      last_success_at    timestamptz,
      last_error         text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
      records_received   bigint NOT NULL DEFAULT 0,
      cursor             jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      created_by         uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label      text NOT NULL DEFAULT '',
      created_at         timestamptz NOT NULL DEFAULT now(),
      disconnected_at    timestamptz,
      UNIQUE (org_id, provider, external_tenant_id), UNIQUE (id, org_id),
      FOREIGN KEY (credential_id, org_id) REFERENCES novrsoc.credential_vault (id, org_id));
    ALTER TABLE novrsoc.integration_connectors ENABLE ROW LEVEL SECURITY;
    CREATE POLICY integration_connectors_tenant ON novrsoc.integration_connectors FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.integration_connectors TO novrsoc_app;

    -- ---- Email Security: provider message events (metadata only) and domain authentication posture
    CREATE TABLE novrsoc.email_events (
      id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id            uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      connector_id      uuid,
      provider          text NOT NULL CHECK (provider IN ('microsoft_graph', 'google_workspace')),
      provider_event_id text NOT NULL CHECK (length(provider_event_id) BETWEEN 1 AND 400),
      message_id        text NOT NULL DEFAULT '' CHECK (length(message_id) <= 998),
      sender            text NOT NULL DEFAULT '' CHECK (length(sender) <= 320),
      sender_domain     text NOT NULL DEFAULT '' CHECK (length(sender_domain) <= 253),
      recipient         text NOT NULL DEFAULT '' CHECK (length(recipient) <= 320),
      subject           text NOT NULL DEFAULT '' CHECK (length(subject) <= 1000),
      received_at       timestamptz NOT NULL,
      source_ip         inet,
      spf               text NOT NULL DEFAULT '' CHECK (length(spf) <= 30),
      dkim              text NOT NULL DEFAULT '' CHECK (length(dkim) <= 30),
      dmarc             text NOT NULL DEFAULT '' CHECK (length(dmarc) <= 30),
      urls              jsonb NOT NULL DEFAULT '[]'::jsonb,
      categories        text[] NOT NULL DEFAULT '{{}}',
      action            text NOT NULL CHECK (action IN ('allow', 'flag', 'quarantine', 'block')),
      action_by         text NOT NULL DEFAULT '' CHECK (length(action_by) <= 200),
      risk              text NOT NULL CHECK (risk IN ('informational', 'low', 'medium', 'high', 'critical')),
      risk_signals      jsonb NOT NULL DEFAULT '[]'::jsonb,
      status            text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'confirmed', 'dismissed')),
      case_id           uuid,
      created_at        timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, provider, provider_event_id), UNIQUE (id, org_id),
      FOREIGN KEY (connector_id, org_id) REFERENCES novrsoc.integration_connectors (id, org_id) ON DELETE SET NULL (connector_id));
    CREATE INDEX email_events_recent ON novrsoc.email_events (org_id, received_at DESC);
    ALTER TABLE novrsoc.email_events ENABLE ROW LEVEL SECURITY;
    CREATE POLICY email_events_tenant ON novrsoc.email_events FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.email_events TO novrsoc_app;
    ALTER TABLE novrsoc.email_domains ADD COLUMN auth_check jsonb, ADD COLUMN auth_checked_at timestamptz,
      ADD COLUMN auth_score integer CHECK (auth_score IS NULL OR auth_score BETWEEN 0 AND 100);
    """)


def downgrade() -> None:
    op.execute(f"""
    ALTER TABLE novrsoc.email_domains DROP COLUMN IF EXISTS auth_score, DROP COLUMN IF EXISTS auth_checked_at,
      DROP COLUMN IF EXISTS auth_check;
    DROP TABLE IF EXISTS novrsoc.email_events;
    DROP TABLE IF EXISTS novrsoc.integration_connectors;
    ALTER TABLE novrsoc.vms_scan_jobs DROP CONSTRAINT IF EXISTS vms_scan_jobs_credential, DROP COLUMN IF EXISTS credential_id;
    DROP TABLE IF EXISTS novrsoc.credential_vault;
    DROP POLICY IF EXISTS ti_threat_actors_shared_read ON novrsoc.ti_threat_actors;
    ALTER TABLE novrsoc.ti_threat_actors DROP COLUMN IF EXISTS shared;
    DROP FUNCTION IF EXISTS novrsoc.platform_org_id();

    DELETE FROM novrsoc.role_permissions WHERE role_key = 'portal_user'
      AND permission_key IN ('reports:read', 'vms:read', 'assets:read', 'endpoints:read', 'protection:read');
    DROP TRIGGER IF EXISTS memberships_tenant_guard ON novrsoc.memberships;
    DROP FUNCTION IF EXISTS novrsoc.memberships_tenant_guard();
    UPDATE novrsoc.memberships m SET role_key = l.old_role FROM novrsoc.membership_migration_log l
      WHERE l.action = 'role_changed' AND l.membership_id = m.id;
    INSERT INTO novrsoc.memberships (id, user_id, org_id, role_key, access_scope)
      SELECT l.membership_id, l.user_id, l.org_id, l.old_role, l.old_scope FROM novrsoc.membership_migration_log l
      WHERE l.action = 'removed' ON CONFLICT DO NOTHING;
    DROP TABLE IF EXISTS novrsoc.membership_migration_log;

    DELETE FROM novrsoc.nhai_jobs WHERE requested_by IS NULL;
    ALTER TABLE novrsoc.nhai_jobs DROP CONSTRAINT IF EXISTS nhai_jobs_requester, ALTER COLUMN requested_by SET NOT NULL;

    ALTER TABLE novrsoc.soar_policies DROP COLUMN IF EXISTS managed_cases;
    DELETE FROM novrsoc.soar_automation_events WHERE decision IN ({NEW_DECISIONS});
    ALTER TABLE novrsoc.soar_automation_events DROP CONSTRAINT soar_automation_events_decision_check;
    ALTER TABLE novrsoc.soar_automation_events ADD CONSTRAINT soar_automation_events_decision_check CHECK (decision IN ({DECISIONS}));
    UPDATE novrsoc.soar_steps SET state = 'skipped_not_configured' WHERE state = 'skipped_not_applicable';
    ALTER TABLE novrsoc.soar_steps DROP CONSTRAINT soar_steps_state_check;
    ALTER TABLE novrsoc.soar_steps ADD CONSTRAINT soar_steps_state_check CHECK (state IN ({STEP_STATES}));
    UPDATE novrsoc.soar_playbooks SET status = 'retired', retired_at = now() WHERE builtin AND status = 'approved';
    ALTER TABLE novrsoc.soar_playbooks DROP CONSTRAINT soar_playbooks_approved_has_approver;
    ALTER TABLE novrsoc.soar_playbooks ADD CONSTRAINT soar_playbooks_approved_has_approver CHECK (status <> 'approved' OR approved_by IS NOT NULL);
    ALTER TABLE novrsoc.soar_playbooks DROP COLUMN IF EXISTS builtin;

    UPDATE novrsoc.case_events SET kind = 'note' WHERE kind IN ('reopened', 'soar_report');
    ALTER TABLE novrsoc.case_events DROP CONSTRAINT case_events_kind_check;
    ALTER TABLE novrsoc.case_events ADD CONSTRAINT case_events_kind_check CHECK (kind IN ({CASE_KINDS}));
    DROP INDEX IF EXISTS novrsoc.cases_correlation;
    ALTER TABLE novrsoc.cases DROP COLUMN IF EXISTS related_case_id, DROP COLUMN IF EXISTS reopened_count,
      DROP COLUMN IF EXISTS last_alert_at, DROP COLUMN IF EXISTS rule_id, DROP COLUMN IF EXISTS incident_group,
      DROP COLUMN IF EXISTS correlation_key;

    DROP INDEX IF EXISTS novrsoc.alerts_rule_entity;
    DELETE FROM novrsoc.alerts WHERE source = 'microsoft_graph';
    ALTER TABLE novrsoc.alerts DROP CONSTRAINT alerts_source_check;
    ALTER TABLE novrsoc.alerts ADD CONSTRAINT alerts_source_check CHECK (source IN ('wazuh', 'local_fixture'));
    ALTER TABLE novrsoc.alerts DROP COLUMN IF EXISTS suppression_id, DROP COLUMN IF EXISTS user_name;
    DROP TABLE IF EXISTS novrsoc.alert_suppressions;
    DROP TABLE IF EXISTS novrsoc.alert_rule_policies;
    """)
