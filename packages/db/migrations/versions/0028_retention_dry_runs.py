"""Retention dry-run history (NOT APPLIED: prepared for the testing phase).

  * retention_dry_runs: one row per scheduled, NON-DESTRUCTIVE retention dry run per organization (tenant table, RLS keyed on
    novrsoc.app_org()). It records when the run happened, the retention periods in force, how many threat-intelligence
    indicators and AI usage rows WOULD be eligible, how long it took, and, for a failed run, a fixed error code. It
    never holds record contents.
  * Append-only for the application role (SELECT, INSERT). Nothing is deleted by retention: the destructive path does
    not exist (DEC-12).

Revision ID: 0028_retention_dry_runs
Revises: 0027_ai_usage_mfa
"""
from alembic import op

revision = "0028_retention_dry_runs"
down_revision = "0027_ai_usage_mfa"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.retention_dry_runs (
      id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id                 uuid NOT NULL REFERENCES novrsoc.organizations (id),
      ran_at                 timestamptz NOT NULL DEFAULT now(),
      status                 text NOT NULL CHECK (status IN ('succeeded', 'failed')),
      indicators_days        integer NOT NULL DEFAULT 0 CHECK (indicators_days >= 0),
      ai_usage_days          integer NOT NULL DEFAULT 0 CHECK (ai_usage_days >= 0),
      indicator_candidates   integer NOT NULL DEFAULT 0 CHECK (indicator_candidates >= 0),
      indicator_with_matches integer NOT NULL DEFAULT 0 CHECK (indicator_with_matches >= 0),
      ai_usage_candidates    integer NOT NULL DEFAULT 0 CHECK (ai_usage_candidates >= 0),
      duration_ms            integer CHECK (duration_ms IS NULL OR duration_ms >= 0),
      error_code             text CHECK (error_code IS NULL OR error_code ~ '^[a-z_]{2,40}$'),
      CHECK ((status = 'failed') = (error_code IS NOT NULL)),
      CHECK (indicator_with_matches <= indicator_candidates)
    );
    CREATE INDEX retention_dry_runs_org_time ON novrsoc.retention_dry_runs (org_id, ran_at DESC);
    ALTER TABLE novrsoc.retention_dry_runs ENABLE ROW LEVEL SECURITY;
    CREATE POLICY retention_dry_runs_tenant ON novrsoc.retention_dry_runs FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT ON novrsoc.retention_dry_runs TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS novrsoc.retention_dry_runs;")
