"""Brand Protection: subject ownership and lifecycle, finding classification, per-source run results (NOT APPLIED).

Subjects are already persistent and organization-owned (legacy watchlists lived in process memory and were shared across
tenants; none of that state is recoverable or migrated). This revision gives every subject an owner, a lifecycle
(active / paused / retired, kept consistent with the existing `active` flag the monitoring job reads), an optional platform
(social network or app store), a named watchlist and notes. A finding gains a CLASSIFICATION: a similar name is a `lead`
until an analyst records evidence and classifies it `confirmed_impersonation` (or `not_impersonation`); a search hit is never
treated as confirmed. A run records the outcome of each source separately, and its overall outcome can now be `partial`,
`timeout` or `source_unavailable`.

Downgrade restores the narrower run outcomes (new outcomes map to `failed`) and drops the new columns.

Revision ID: 0040_brand_protection_lifecycle
Revises: 0039_email_investigations
"""
from alembic import op

revision = "0040_brand_protection_lifecycle"
down_revision = "0039_email_investigations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.brand_watch_subjects
      ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'retired')),
      ADD COLUMN owner_id uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      ADD COLUMN owner_label text NOT NULL DEFAULT '' CHECK (length(owner_label) <= 320),
      ADD COLUMN platform text NOT NULL DEFAULT '' CHECK (length(platform) <= 40),
      ADD COLUMN watchlist text NOT NULL DEFAULT '' CHECK (length(watchlist) <= 80),
      ADD COLUMN notes text NOT NULL DEFAULT '' CHECK (length(notes) <= 1000),
      ADD COLUMN retired_at timestamptz;
    UPDATE novrsoc.brand_watch_subjects SET status = CASE WHEN active THEN 'active' ELSE 'paused' END;
    ALTER TABLE novrsoc.brand_watch_subjects ADD CONSTRAINT brand_subject_status_active CHECK (active = (status = 'active'));

    ALTER TABLE novrsoc.brand_findings
      ADD COLUMN classification text NOT NULL DEFAULT 'lead'
        CHECK (classification IN ('lead', 'confirmed_impersonation', 'not_impersonation')),
      ADD COLUMN classification_note text NOT NULL DEFAULT '' CHECK (length(classification_note) <= 2000),
      ADD COLUMN classified_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      ADD COLUMN classified_at timestamptz,
      ADD COLUMN first_observed_at timestamptz NOT NULL DEFAULT now(),
      ADD CONSTRAINT brand_finding_classified CHECK (classification = 'lead' OR (classified_at IS NOT NULL AND length(classification_note) >= 3));
    UPDATE novrsoc.brand_findings SET first_observed_at = observed_at;

    ALTER TABLE novrsoc.brand_monitoring_runs DROP CONSTRAINT IF EXISTS brand_monitoring_runs_outcome_check;
    ALTER TABLE novrsoc.brand_monitoring_runs ADD CONSTRAINT brand_monitoring_runs_outcome_check
      CHECK (outcome IN ('completed', 'partial', 'source_unconfigured', 'rate_limited', 'timeout', 'source_unavailable', 'failed'));
    ALTER TABLE novrsoc.brand_monitoring_runs ADD COLUMN source_results jsonb NOT NULL DEFAULT '[]'::jsonb;
    """)


def downgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.brand_monitoring_runs DROP COLUMN source_results;
    UPDATE novrsoc.brand_monitoring_runs SET outcome = 'failed' WHERE outcome IN ('partial', 'timeout', 'source_unavailable');
    ALTER TABLE novrsoc.brand_monitoring_runs DROP CONSTRAINT brand_monitoring_runs_outcome_check;
    ALTER TABLE novrsoc.brand_monitoring_runs ADD CONSTRAINT brand_monitoring_runs_outcome_check
      CHECK (outcome IN ('completed', 'source_unconfigured', 'rate_limited', 'failed'));
    ALTER TABLE novrsoc.brand_findings DROP CONSTRAINT brand_finding_classified,
      DROP COLUMN first_observed_at, DROP COLUMN classified_at, DROP COLUMN classified_by,
      DROP COLUMN classification_note, DROP COLUMN classification;
    ALTER TABLE novrsoc.brand_watch_subjects DROP CONSTRAINT brand_subject_status_active,
      DROP COLUMN retired_at, DROP COLUMN notes, DROP COLUMN watchlist, DROP COLUMN platform,
      DROP COLUMN owner_label, DROP COLUMN owner_id, DROP COLUMN status;
    """)
