"""One standing scanning authorization per organization (NOT APPLIED).

Until now every scan needed a hand-approved scope with its own expiry, so a lapsed scope silently stopped scanning (all four production
scopes were expired and half the assets sat in `outside_scope`). The organization now gives ONE explicit, audited authorization:

  vms_scan_policies.standing_authorized_at / _by / _valid_until / _note   who attested ownership, until when, the reference
  vms_scopes.origin                                                       manual (approved by hand) | standing (maintained by the platform)

While the authorization is valid the platform maintains standing scopes (/24 networks, private addresses only) for the assets it knows,
so enrollment and scans need no per-scan approval. Unchanged and still enforced on every scan: protected networks, rate and target
limits, scan windows, the audit trail, and manual scopes for public addresses. Revoking expires every standing scope at once.

Downgrade removes the columns; standing scopes are deleted (manual scopes are untouched).

Revision ID: 0036_standing_authorization
Revises: 0035_unified_findings
"""
from alembic import op

revision = "0036_standing_authorization"
down_revision = "0035_unified_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.vms_scan_policies
      ADD COLUMN standing_authorized_at timestamptz,
      ADD COLUMN standing_authorized_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      ADD COLUMN standing_valid_until timestamptz,
      ADD COLUMN standing_note text NOT NULL DEFAULT '' CHECK (length(standing_note) <= 300);
    ALTER TABLE novrsoc.vms_scopes
      ADD COLUMN origin text NOT NULL DEFAULT 'manual' CHECK (origin IN ('manual', 'standing'));
    """)


def downgrade() -> None:
    op.execute("""
    DELETE FROM novrsoc.vms_scopes WHERE origin = 'standing' AND NOT EXISTS (SELECT 1 FROM novrsoc.vms_scan_jobs j WHERE j.scope_id = vms_scopes.id);
    UPDATE novrsoc.vms_scopes SET valid_until = now() WHERE origin = 'standing';
    ALTER TABLE novrsoc.vms_scopes DROP COLUMN origin;
    ALTER TABLE novrsoc.vms_scan_policies DROP COLUMN standing_note, DROP COLUMN standing_valid_until,
      DROP COLUMN standing_authorized_by, DROP COLUMN standing_authorized_at;
    """)
