"""CTI milestone 4: intelligence briefs, reports, exports and report schedules (tenant scoped, row level security).

A report or export FREEZES what it will render when it is requested (`frozen`: the revision ids, the UTC half-open interval and the exact rows), so
regenerating it later gives identical counts even though the public data moved on. Output expires (reports 7 days; exports 7 days) and the stored content
is dropped on expiry. Downloads re-check permission and expiry on every request. Scheduled delivery is an in-app link only (no external email).
Also sets export_allowed = false on every source (rights review). Reversible.

Revision ID: 0052_cti_reporting
Revises: 0051_cti_investigation
"""
from alembic import op

revision = "0052_cti_reporting"
down_revision = "0051_cti_investigation"
branch_labels = None
depends_on = None

TABLES = ["cti_reports", "cti_exports", "cti_report_schedules"]


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.cti_reports (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      kind         text NOT NULL CHECK (kind IN ('brief', 'report')),
      title        text NOT NULL DEFAULT '' CHECK (length(title) <= 200),
      status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'complete', 'failed', 'expired')),
      period_start timestamptz NOT NULL,
      period_end   timestamptz NOT NULL,
      frozen       jsonb NOT NULL DEFAULT '{}'::jsonb,
      body         jsonb,
      counts       jsonb NOT NULL DEFAULT '{}'::jsonb,
      credits      text[] NOT NULL DEFAULT '{}',
      requested_by text NOT NULL DEFAULT '' CHECK (length(requested_by) <= 200),
      schedule_id  uuid,
      error        text NOT NULL DEFAULT '' CHECK (length(error) <= 300),
      downloads    integer NOT NULL DEFAULT 0,
      created_at   timestamptz NOT NULL DEFAULT now(),
      finished_at  timestamptz,
      expires_at   timestamptz NOT NULL DEFAULT now() + interval '7 days',
      CHECK (period_end > period_start));
    CREATE INDEX cti_reports_org_idx ON novrsoc.cti_reports (org_id, created_at DESC);

    CREATE TABLE novrsoc.cti_exports (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      dataset      text NOT NULL CHECK (dataset IN ('findings', 'watches', 'threat_matches')),
      status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'complete', 'failed', 'expired')),
      frozen       jsonb NOT NULL DEFAULT '{}'::jsonb,
      content      text,
      row_count    integer NOT NULL DEFAULT 0,
      credits      text[] NOT NULL DEFAULT '{}',
      requested_by text NOT NULL DEFAULT '' CHECK (length(requested_by) <= 200),
      error        text NOT NULL DEFAULT '' CHECK (length(error) <= 300),
      downloads    integer NOT NULL DEFAULT 0,
      created_at   timestamptz NOT NULL DEFAULT now(),
      finished_at  timestamptz,
      expires_at   timestamptz NOT NULL DEFAULT now() + interval '7 days');
    CREATE INDEX cti_exports_org_idx ON novrsoc.cti_exports (org_id, created_at DESC);

    CREATE TABLE novrsoc.cti_report_schedules (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      user_id     uuid NOT NULL,
      kind        text NOT NULL CHECK (kind IN ('brief', 'report')),
      cadence     text NOT NULL CHECK (cadence IN ('daily', 'weekly', 'monthly')),
      paused      boolean NOT NULL DEFAULT false,
      next_run_at timestamptz NOT NULL,
      created_at  timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, user_id, kind, cadence));
    """)
    for t in TABLES:
        op.execute(f"""ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());""")
    # Rights review: the foundation seeded export as allowed for the two permitted sources. That was an assumption, not a verified term, so exports of public
    # source data stay OFF until an operator records that the terms allow it (display and attribution are unchanged).
    op.execute("UPDATE novrsoc.cti_sources SET export_allowed = false")
    op.execute("""GRANT SELECT, INSERT, UPDATE ON novrsoc.cti_reports, novrsoc.cti_exports TO novrsoc_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON novrsoc.cti_report_schedules TO novrsoc_app;""")


def downgrade() -> None:
    op.execute("UPDATE novrsoc.cti_sources SET export_allowed = true WHERE rights = 'permitted'")
    op.execute("DROP TABLE novrsoc.cti_report_schedules, novrsoc.cti_exports, novrsoc.cti_reports;")
