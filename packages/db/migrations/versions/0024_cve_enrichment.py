"""CVE enrichment from CISA KEV and FIRST EPSS (scheduled, keyless): additive columns on ti_cve_records.

  * epss_percentile, epss_date: FIRST EPSS percentile and the score's date (EPSS is a probability of exploitation in
    the next 30 days, never a complete risk score);
  * kev_due_date, kev_required_action: the CISA KEV catalog's due date and required action for a listed CVE.
All nullable; existing rows are unchanged. Downgrade drops the four columns (their values are re-fetched by the next sync).

Revision ID: 0024_cve_enrichment
Revises: 0023_vms_platform_concurrency
"""
from alembic import op

revision = "0024_cve_enrichment"
down_revision = "0023_vms_platform_concurrency"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.ti_cve_records
      ADD COLUMN epss_percentile numeric(6,5) CHECK (epss_percentile IS NULL OR epss_percentile BETWEEN 0 AND 1),
      ADD COLUMN epss_date date,
      ADD COLUMN kev_due_date date,
      ADD COLUMN kev_required_action text CHECK (kev_required_action IS NULL OR length(kev_required_action) <= 1000);
    """)


def downgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.ti_cve_records DROP COLUMN IF EXISTS kev_required_action, DROP COLUMN IF EXISTS kev_due_date,
      DROP COLUMN IF EXISTS epss_date, DROP COLUMN IF EXISTS epss_percentile;
    """)
