"""CTI milestone 2: tenant exposure (findings, cases, evidence, threat matches, import batches), advisories, watchlists and the inbox.

Tenant tables (org_id, row level security, composite keys): cti_findings (ONE case per tenant + asset reference + CVE, so a recurring finding reopens
the existing case), cti_finding_evidence (one row per tool result, unique per tenant + source + external id), cti_finding_log (immutable: no update, no
delete grant), cti_import_batches (idempotent per tenant + connector + external batch id), cti_threat_matches, cti_watches, cti_notifications
(unique per watch + change + channel, so a retry cannot duplicate an inbox entry), cti_advisory_acks.
Global tables: cti_advisories (one draft per subject and material revision; a draft is never customer-visible) and cti_advisory_versions.
Additive. Reversible.

Revision ID: 0050_cti_exposure
Revises: 0049_cti_foundation
"""
from alembic import op

revision = "0050_cti_exposure"
down_revision = "0049_cti_foundation"
branch_labels = None
depends_on = None

TENANT = ["cti_findings", "cti_finding_evidence", "cti_finding_log", "cti_import_batches", "cti_threat_matches", "cti_watches", "cti_notifications", "cti_advisory_acks"]


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.cti_findings (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id     uuid,
      asset_ref    text NOT NULL CHECK (length(asset_ref) BETWEEN 1 AND 200),
      cve_id       text NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
      installation text NOT NULL DEFAULT '' CHECK (length(installation) <= 200),
      confidence   text NOT NULL DEFAULT 'confirmed' CHECK (confidence IN ('confirmed', 'candidate')),
      status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'triage', 'in_progress', 'pending_verification', 'resolved', 'false_positive', 'accepted_risk')),
      priority     text NOT NULL DEFAULT 'review' CHECK (priority IN ('P1', 'P2', 'P3', 'review')),
      priority_rule text NOT NULL DEFAULT '' CHECK (length(priority_rule) <= 300),
      owner_id     uuid,
      owner_label  text NOT NULL DEFAULT '' CHECK (length(owner_label) <= 200),
      due_at       timestamptz,
      accepted_until timestamptz,
      reason       text NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
      verification_ref text NOT NULL DEFAULT '' CHECK (length(verification_ref) <= 500),
      first_observed_at timestamptz NOT NULL,
      last_observed_at  timestamptz NOT NULL,
      resolved_at  timestamptz,
      revision     integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
      created_at   timestamptz NOT NULL DEFAULT now(),
      updated_at   timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, asset_ref, cve_id), UNIQUE (id, org_id));
    CREATE INDEX cti_findings_open ON novrsoc.cti_findings (org_id, status, priority);

    CREATE TABLE novrsoc.cti_finding_evidence (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      finding_id   uuid NOT NULL,
      source       text NOT NULL CHECK (source IN ('greenbone', 'wazuh', 'csv')),
      external_ref text NOT NULL CHECK (length(external_ref) BETWEEN 1 AND 200),
      kind         text NOT NULL DEFAULT 'detected' CHECK (kind IN ('detected', 'recheck_clear')),
      observed_at  timestamptz NOT NULL,
      batch_id     uuid,
      UNIQUE (org_id, source, external_ref),
      FOREIGN KEY (finding_id, org_id) REFERENCES novrsoc.cti_findings (id, org_id) ON DELETE CASCADE);

    CREATE TABLE novrsoc.cti_finding_log (
      id           bigserial PRIMARY KEY,
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      finding_id   uuid NOT NULL,
      at           timestamptz NOT NULL DEFAULT now(),
      actor        text NOT NULL DEFAULT 'system' CHECK (length(actor) <= 200),
      from_status  text NOT NULL DEFAULT '',
      to_status    text NOT NULL,
      reason       text NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
      FOREIGN KEY (finding_id, org_id) REFERENCES novrsoc.cti_findings (id, org_id) ON DELETE CASCADE);

    CREATE TABLE novrsoc.cti_import_batches (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      connector    text NOT NULL CHECK (connector IN ('csv', 'greenbone', 'events')),
      external_batch_id text NOT NULL CHECK (length(external_batch_id) BETWEEN 1 AND 120),
      status       text NOT NULL DEFAULT 'complete' CHECK (status IN ('queued', 'running', 'complete', 'failed')),
      accepted     integer NOT NULL DEFAULT 0, rejected integer NOT NULL DEFAULT 0,
      errors       jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(errors) = 'array'),
      created_by   text NOT NULL DEFAULT '' CHECK (length(created_by) <= 200),
      created_at   timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, connector, external_batch_id));

    CREATE TABLE novrsoc.cti_threat_matches (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      indicator_type text NOT NULL CHECK (indicator_type IN ('ip', 'domain', 'hash', 'url')),
      indicator_value text NOT NULL CHECK (length(indicator_value) BETWEEN 1 AND 2000),
      event_ref    text NOT NULL CHECK (length(event_ref) BETWEEN 1 AND 200),
      asset_ref    text NOT NULL DEFAULT '' CHECK (length(asset_ref) <= 200),
      observed_at  timestamptz NOT NULL,
      state        text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'investigating', 'dismissed')),
      reason       text NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
      created_at   timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, event_ref, indicator_type, indicator_value));

    CREATE TABLE novrsoc.cti_advisories (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      subject_type text NOT NULL CHECK (subject_type IN ('cve')),
      subject_id   text NOT NULL CHECK (length(subject_id) BETWEEN 1 AND 100),
      revision     integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
      status       text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'retracted')),
      title        text NOT NULL DEFAULT '' CHECK (length(title) <= 300),
      impact       text NOT NULL DEFAULT '' CHECK (length(impact) <= 5000),
      action       text NOT NULL DEFAULT '' CHECK (length(action) <= 5000),
      mitigation   text NOT NULL DEFAULT '' CHECK (length(mitigation) <= 3000),
      recommended_owner text NOT NULL DEFAULT '' CHECK (length(recommended_owner) <= 200),
      urgency      text NOT NULL DEFAULT 'normal' CHECK (urgency IN ('critical', 'high', 'normal')),
      urgency_reason text NOT NULL DEFAULT '' CHECK (length(urgency_reason) <= 1000),
      evidence_strength text NOT NULL DEFAULT 'public_record' CHECK (evidence_strength IN ('public_record', 'multiple_sources', 'analyst_confirmed')),
      evidence_ids uuid[] NOT NULL DEFAULT '{}',
      created_by   uuid, created_label text NOT NULL DEFAULT 'system',
      reviewed_by  uuid, reviewed_label text NOT NULL DEFAULT '',
      published_at timestamptz, retracted_at timestamptz,
      retraction_reason text NOT NULL DEFAULT '' CHECK (length(retraction_reason) <= 1000),
      created_at   timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (subject_type, subject_id, revision));
    CREATE INDEX cti_advisories_pub ON novrsoc.cti_advisories (status, published_at DESC);

    CREATE TABLE novrsoc.cti_advisory_versions (
      id           bigserial PRIMARY KEY,
      advisory_id  uuid NOT NULL REFERENCES novrsoc.cti_advisories(id) ON DELETE CASCADE,
      at           timestamptz NOT NULL DEFAULT now(),
      actor        text NOT NULL DEFAULT 'system',
      event        text NOT NULL CHECK (event IN ('drafted', 'edited', 'published', 'retracted')),
      snapshot     jsonb NOT NULL);

    CREATE TABLE novrsoc.cti_advisory_acks (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      advisory_id  uuid NOT NULL REFERENCES novrsoc.cti_advisories(id) ON DELETE CASCADE,
      acknowledged_by text NOT NULL DEFAULT '' CHECK (length(acknowledged_by) <= 200),
      acknowledged_at timestamptz,
      assignee_id  uuid, assignee_label text NOT NULL DEFAULT '' CHECK (length(assignee_label) <= 200),
      due_at       timestamptz,
      flagged_retracted boolean NOT NULL DEFAULT false,
      UNIQUE (org_id, advisory_id));

    CREATE TABLE novrsoc.cti_watches (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      user_id      uuid NOT NULL,
      entity_type  text NOT NULL CHECK (entity_type IN ('cve', 'vendor', 'product', 'actor', 'campaign', 'malware', 'technique', 'indicator')),
      entity_id    text NOT NULL CHECK (length(entity_id) BETWEEN 1 AND 300),
      events       text[] NOT NULL DEFAULT '{kev_added,modified,rejected,new}',
      min_priority text NOT NULL DEFAULT 'any' CHECK (min_priority IN ('any', 'medium', 'high', 'critical')),
      frequency    text NOT NULL DEFAULT 'instant' CHECK (frequency IN ('instant', 'daily')),
      paused       boolean NOT NULL DEFAULT false,
      created_at   timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, user_id, entity_type, entity_id), UNIQUE (id, org_id));

    CREATE TABLE novrsoc.cti_notifications (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      user_id      uuid NOT NULL,
      watch_id     uuid NOT NULL,
      change_id    bigint NOT NULL REFERENCES novrsoc.cti_changes(id) ON DELETE CASCADE,
      channel      text NOT NULL DEFAULT 'inbox' CHECK (channel IN ('inbox')),
      summary      text NOT NULL CHECK (length(summary) <= 500),
      deliver_after timestamptz NOT NULL DEFAULT now(),
      delivery     text NOT NULL DEFAULT 'delivered' CHECK (delivery IN ('delivered', 'failed')),
      acknowledged_at timestamptz, muted boolean NOT NULL DEFAULT false,
      created_at   timestamptz NOT NULL DEFAULT now(),
      UNIQUE (watch_id, change_id, channel),
      FOREIGN KEY (watch_id, org_id) REFERENCES novrsoc.cti_watches (id, org_id) ON DELETE CASCADE);
    """)
    for t in TENANT:
        op.execute(f"""ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());""")
    op.execute("""
    GRANT SELECT, INSERT, UPDATE ON novrsoc.cti_findings, novrsoc.cti_finding_evidence, novrsoc.cti_import_batches, novrsoc.cti_threat_matches,
          novrsoc.cti_advisories, novrsoc.cti_advisory_acks, novrsoc.cti_notifications TO novrsoc_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON novrsoc.cti_watches TO novrsoc_app;
    GRANT SELECT, INSERT ON novrsoc.cti_finding_log, novrsoc.cti_advisory_versions TO novrsoc_app;
    GRANT USAGE ON SEQUENCE novrsoc.cti_finding_log_id_seq, novrsoc.cti_advisory_versions_id_seq TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""DROP TABLE novrsoc.cti_notifications, novrsoc.cti_watches, novrsoc.cti_advisory_acks, novrsoc.cti_advisory_versions, novrsoc.cti_advisories,
        novrsoc.cti_threat_matches, novrsoc.cti_import_batches, novrsoc.cti_finding_log, novrsoc.cti_finding_evidence, novrsoc.cti_findings;""")
