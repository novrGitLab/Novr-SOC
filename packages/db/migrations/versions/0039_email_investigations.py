"""Email Security: cross-message investigations with per-message, per-recipient evidence (NOT APPLIED).

An investigation groups related phishing messages by a STRONG shared key (a tracked phishing domain, a suspicious DMARC
source, or a URL domain reported to two or more recipients). It never replaces the message: each email_events row (one per
recipient) keeps its own evidence and links to the investigation. Every table is organization-scoped with RLS; the member
link and the timeline carry the organization in a composite foreign key so a row can never point across organizations.
A correlation lookup records its OUTCOME (confirmed / no_result / timeout / unavailable), so "no hit" and "the check did not
run" are never confused.

Downgrade drops the new tables and columns (the messages themselves are untouched).

Revision ID: 0039_email_investigations
Revises: 0038_ai_org_controls
"""
from alembic import op

revision = "0039_email_investigations"
down_revision = "0038_ai_org_controls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.email_investigations (
      id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id          uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      correlation_key text NOT NULL CHECK (length(correlation_key) BETWEEN 3 AND 300),
      kind            text NOT NULL CHECK (kind IN ('phishing_domain', 'dmarc_source', 'shared_url_domain')),
      title           text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
      status          text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'confirmed', 'dismissed', 'closed')),
      case_id         uuid REFERENCES novrsoc.cases(id) ON DELETE SET NULL,
      first_seen_at   timestamptz NOT NULL,
      last_seen_at    timestamptz NOT NULL,
      created_at      timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, correlation_key), UNIQUE (id, org_id));
    CREATE INDEX email_investigations_recent ON novrsoc.email_investigations (org_id, last_seen_at DESC);

    ALTER TABLE novrsoc.email_events
      ADD COLUMN investigation_id uuid,
      ADD COLUMN correlated_at timestamptz,
      ADD FOREIGN KEY (investigation_id, org_id) REFERENCES novrsoc.email_investigations (id, org_id) ON DELETE SET NULL (investigation_id);
    CREATE INDEX email_events_uncorrelated ON novrsoc.email_events (org_id, received_at) WHERE correlated_at IS NULL;
    CREATE INDEX email_events_investigation ON novrsoc.email_events (org_id, investigation_id) WHERE investigation_id IS NOT NULL;

    CREATE TABLE novrsoc.email_investigation_timeline (
      id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id           uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      investigation_id uuid NOT NULL,
      event_id         uuid,
      kind             text NOT NULL CHECK (kind IN ('opened', 'message_added', 'case_linked', 'status_changed', 'note')),
      detail           jsonb NOT NULL DEFAULT '{}'::jsonb,
      actor_label      text NOT NULL DEFAULT 'system' CHECK (length(actor_label) <= 320),
      occurred_at      timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (investigation_id, org_id) REFERENCES novrsoc.email_investigations (id, org_id) ON DELETE CASCADE,
      FOREIGN KEY (event_id, org_id) REFERENCES novrsoc.email_events (id, org_id) ON DELETE SET NULL (event_id));
    -- a replayed event adds its timeline row once
    CREATE UNIQUE INDEX email_timeline_message_once ON novrsoc.email_investigation_timeline (investigation_id, event_id) WHERE kind = 'message_added';
    CREATE INDEX email_timeline_inv ON novrsoc.email_investigation_timeline (org_id, investigation_id, occurred_at);

    CREATE TABLE novrsoc.email_lookups (
      id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id     uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      event_id   uuid NOT NULL,
      kind       text NOT NULL CHECK (kind IN ('phishing_domain', 'dmarc_source', 'shared_url_domain')),
      subject    text NOT NULL CHECK (length(subject) <= 300),
      outcome    text NOT NULL CHECK (outcome IN ('confirmed', 'no_result', 'timeout', 'unavailable')),
      detail     text NOT NULL DEFAULT '' CHECK (length(detail) <= 300),
      checked_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (event_id, org_id) REFERENCES novrsoc.email_events (id, org_id) ON DELETE CASCADE,
      UNIQUE (org_id, event_id, kind, subject));

    ALTER TABLE novrsoc.email_investigations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE novrsoc.email_investigation_timeline ENABLE ROW LEVEL SECURITY;
    ALTER TABLE novrsoc.email_lookups ENABLE ROW LEVEL SECURITY;
    CREATE POLICY email_investigations_tenant ON novrsoc.email_investigations FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    CREATE POLICY email_investigation_timeline_tenant ON novrsoc.email_investigation_timeline FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    CREATE POLICY email_lookups_tenant ON novrsoc.email_lookups FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.email_investigations TO novrsoc_app;
    GRANT SELECT, INSERT ON novrsoc.email_investigation_timeline TO novrsoc_app;
    GRANT SELECT, INSERT, UPDATE ON novrsoc.email_lookups TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""
    DROP TABLE novrsoc.email_lookups;
    DROP TABLE novrsoc.email_investigation_timeline;
    DROP INDEX IF EXISTS novrsoc.email_events_investigation;
    DROP INDEX IF EXISTS novrsoc.email_events_uncorrelated;
    ALTER TABLE novrsoc.email_events DROP COLUMN investigation_id, DROP COLUMN correlated_at;
    DROP TABLE novrsoc.email_investigations;
    """)
