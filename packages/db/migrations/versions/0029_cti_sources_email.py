"""CTI source catalogue, threat advisories, intelligence revision history, email-event-to-alert linkage (NOT APPLIED).

Prepared for the separately approved rehearsal that also covers 0027 and 0028. Additive only.

  * ti_sources (tenant): the organization's intelligence source catalogue. Name (the `source` already written on
    ti_feed_runs / ti_indicators), provider, kind, runner (edge feeder, jobs worker, manual), enabled (default false),
    the AUTHENTICATION REFERENCE only (the name of a credential file or vault entry, never a value), licence note,
    polling interval, non-secret configuration, cursor, last attempt / success, a fixed error code and a sanitized error.
  * ti_feed_runs: outcome (succeeded / failed / refused) and error_code, so failed attempts are history too. Existing
    rows are successes (DEFAULT 'succeeded').
  * ti_advisories (tenant; rows of the PLATFORM organization marked shared are readable, never writable, by every
    organization, like ti_threat_actors.shared). A shared advisory must be TLP clear or green.
  * ti_advisory_links (tenant): advisory -> indicator / threat actor associations with a rationale. Actor links of a
    shared platform advisory are readable with it.
  * ti_revisions (tenant, append-only for the application): content snapshots with SHA-256 of every actor and
    advisory change (created, updated, linked, unlinked, imported).
  * email_events.alert_id (+ promotion_attempts, promotion_error): the canonical alert created from a qualifying event
    (risk high/critical, status new), so promotion is idempotent and visible.
  * alerts.source also accepts 'google_workspace' (Google Workspace email events promoted to alerts).

Downgrade: drops the new tables and columns (their history is lost) and restores the alerts source check; the
check restore FAILS while Google Workspace alerts exist, which is intended (nothing is deleted silently).

Revision ID: 0029_cti_sources_email
Revises: 0028_retention_dry_runs
"""
from alembic import op

revision = "0029_cti_sources_email"
down_revision = "0028_retention_dry_runs"
branch_labels = None
depends_on = None

TLP = "('clear', 'green', 'amber', 'amber_strict', 'red')"


def upgrade() -> None:
    op.execute(f"""
    CREATE TABLE novrsoc.ti_sources (
      id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id               uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      name                 text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_.-]{{1,59}}$'),
      title                text NOT NULL DEFAULT '' CHECK (length(title) <= 200),
      provider             text NOT NULL CHECK (provider IN ('cisa_kev', 'first_epss', 'cisa_kev_epss', 'abusech_feodo',
                             'abusech_threatfox', 'abusech_urlhaus', 'nvd', 'taxii', 'misp', 'stix_upload', 'manual', 'other')),
      kind                 text NOT NULL CHECK (kind IN ('indicators', 'cves', 'advisories', 'stix', 'mixed')),
      runner               text NOT NULL CHECK (runner IN ('edge_feeder', 'jobs_worker', 'manual')),
      enabled              boolean NOT NULL DEFAULT false,
      auth_mode            text NOT NULL DEFAULT 'none' CHECK (auth_mode IN ('none', 'api_key_file', 'basic_file', 'vault')),
      auth_ref             text NOT NULL DEFAULT '' CHECK (length(auth_ref) <= 200),
      licence_note         text NOT NULL DEFAULT '' CHECK (length(licence_note) <= 1000),
      poll_interval_minutes integer NOT NULL DEFAULT 0 CHECK (poll_interval_minutes BETWEEN 0 AND 10080),
      config               jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(config) = 'object'),
      cursor               jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(cursor) = 'object'),
      retry_requested_at   timestamptz,
      last_attempt_at      timestamptz,
      last_success_at      timestamptz,
      last_error_code      text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z0-9_]{{2,40}}$'),
      last_error           text NOT NULL DEFAULT '' CHECK (length(last_error) <= 300),
      consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
      registered_by        text NOT NULL DEFAULT '' CHECK (length(registered_by) <= 200),
      created_at           timestamptz NOT NULL DEFAULT now(),
      updated_at           timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, name), UNIQUE (id, org_id),
      CHECK ((auth_mode = 'none') = (auth_ref = '')));
    ALTER TABLE novrsoc.ti_sources ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ti_sources_tenant ON novrsoc.ti_sources FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.ti_sources TO novrsoc_app;

    ALTER TABLE novrsoc.ti_feed_runs
      ADD COLUMN outcome text NOT NULL DEFAULT 'succeeded' CHECK (outcome IN ('succeeded', 'failed', 'refused')),
      ADD COLUMN error_code text CHECK (error_code IS NULL OR error_code ~ '^[a-z0-9_]{{2,40}}$');

    CREATE TABLE novrsoc.ti_advisories (
      id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id              uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      reference           text NOT NULL CHECK (length(reference) BETWEEN 1 AND 200),
      title               text NOT NULL CHECK (length(title) BETWEEN 3 AND 300),
      publisher           text NOT NULL CHECK (length(publisher) BETWEEN 2 AND 200),
      source              text NOT NULL CHECK (length(source) BETWEEN 2 AND 80),
      source_ref          text NOT NULL DEFAULT '' CHECK (length(source_ref) <= 300),
      published_at        timestamptz,
      modified_at         timestamptz,
      severity            text CHECK (severity IS NULL OR severity IN ('low', 'medium', 'high', 'critical')),
      confidence          integer CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 100),
      cves                text[] NOT NULL DEFAULT '{{}}',
      affected_products   text[] NOT NULL DEFAULT '{{}}',
      description         text NOT NULL DEFAULT '' CHECK (length(description) <= 20000),
      analyst_notes       text NOT NULL DEFAULT '' CHECK (length(analyst_notes) <= 8000),
      external_references jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(external_references) = 'array'),
      tlp                 text NOT NULL DEFAULT 'amber' CHECK (tlp IN {TLP}),
      stix_id             text CHECK (stix_id IS NULL OR stix_id ~ '^report--[0-9a-f-]{{36}}$'),
      status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'withdrawn')),
      shared              boolean NOT NULL DEFAULT false,
      revision            integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
      created_by          uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label       text NOT NULL DEFAULT '',
      created_at          timestamptz NOT NULL DEFAULT now(),
      updated_at          timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, publisher, reference), UNIQUE (id, org_id),
      CHECK (NOT shared OR tlp IN ('clear', 'green')));
    CREATE INDEX ti_advisories_recent ON novrsoc.ti_advisories (org_id, coalesce(modified_at, published_at, created_at) DESC);
    CREATE INDEX ti_advisories_cves ON novrsoc.ti_advisories USING gin (cves);
    ALTER TABLE novrsoc.ti_advisories ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ti_advisories_tenant ON novrsoc.ti_advisories FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    CREATE POLICY ti_advisories_shared_read ON novrsoc.ti_advisories FOR SELECT
      USING (shared AND org_id = novrsoc.platform_org_id());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.ti_advisories TO novrsoc_app;

    CREATE TABLE novrsoc.ti_advisory_links (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      advisory_id   uuid NOT NULL,
      link_type     text NOT NULL CHECK (link_type IN ('indicator', 'actor')),
      ref_id        uuid NOT NULL,
      rationale     text NOT NULL CHECK (length(rationale) BETWEEN 3 AND 2000),
      created_by    uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at    timestamptz NOT NULL DEFAULT now(),
      UNIQUE (advisory_id, link_type, ref_id),
      FOREIGN KEY (advisory_id, org_id) REFERENCES novrsoc.ti_advisories (id, org_id) ON DELETE CASCADE);
    ALTER TABLE novrsoc.ti_advisory_links ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ti_advisory_links_tenant ON novrsoc.ti_advisory_links FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    CREATE POLICY ti_advisory_links_shared_read ON novrsoc.ti_advisory_links FOR SELECT
      USING (link_type = 'actor' AND org_id = novrsoc.platform_org_id()
             AND EXISTS (SELECT 1 FROM novrsoc.ti_advisories a WHERE a.id = advisory_id AND a.shared));
    GRANT SELECT, INSERT, DELETE ON novrsoc.ti_advisory_links TO novrsoc_app;
    GRANT UPDATE (rationale) ON novrsoc.ti_advisory_links TO novrsoc_app;

    CREATE TABLE novrsoc.ti_revisions (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      object_type   text NOT NULL CHECK (object_type IN ('actor', 'advisory')),
      object_id     uuid NOT NULL,
      action        text NOT NULL CHECK (action IN ('created', 'updated', 'linked', 'unlinked', 'imported')),
      content       jsonb NOT NULL,
      sha256        text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{{64}}$'),
      changed_by    uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      changed_label text NOT NULL DEFAULT '',
      changed_at    timestamptz NOT NULL DEFAULT now());
    CREATE INDEX ti_revisions_object ON novrsoc.ti_revisions (org_id, object_type, object_id, changed_at DESC);
    ALTER TABLE novrsoc.ti_revisions ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ti_revisions_tenant ON novrsoc.ti_revisions FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT ON novrsoc.ti_revisions TO novrsoc_app;

    ALTER TABLE novrsoc.email_events
      ADD COLUMN alert_id uuid,
      ADD COLUMN promotion_attempts integer NOT NULL DEFAULT 0 CHECK (promotion_attempts >= 0),
      ADD COLUMN promotion_error text NOT NULL DEFAULT '' CHECK (length(promotion_error) <= 300),
      ADD CONSTRAINT email_events_alert_fk FOREIGN KEY (alert_id, org_id)
        REFERENCES novrsoc.alerts (id, org_id) ON DELETE SET NULL (alert_id);
    CREATE INDEX email_events_promotable ON novrsoc.email_events (org_id, received_at)
      WHERE alert_id IS NULL AND status = 'new' AND risk IN ('high', 'critical');

    ALTER TABLE novrsoc.alerts DROP CONSTRAINT alerts_source_check;
    ALTER TABLE novrsoc.alerts ADD CONSTRAINT alerts_source_check
      CHECK (source IN ('wazuh', 'local_fixture', 'microsoft_graph', 'google_workspace'));
    """)


def downgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.alerts DROP CONSTRAINT alerts_source_check;
    ALTER TABLE novrsoc.alerts ADD CONSTRAINT alerts_source_check CHECK (source IN ('wazuh', 'local_fixture', 'microsoft_graph'));
    DROP INDEX IF EXISTS novrsoc.email_events_promotable;
    ALTER TABLE novrsoc.email_events DROP CONSTRAINT IF EXISTS email_events_alert_fk,
      DROP COLUMN IF EXISTS promotion_error, DROP COLUMN IF EXISTS promotion_attempts, DROP COLUMN IF EXISTS alert_id;
    DROP TABLE IF EXISTS novrsoc.ti_revisions, novrsoc.ti_advisory_links, novrsoc.ti_advisories;
    ALTER TABLE novrsoc.ti_feed_runs DROP COLUMN IF EXISTS error_code, DROP COLUMN IF EXISTS outcome;
    DROP TABLE IF EXISTS novrsoc.ti_sources;
    """)
