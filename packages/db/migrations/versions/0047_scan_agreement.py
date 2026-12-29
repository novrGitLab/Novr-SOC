"""Organization scanning agreement (one acceptance per organization).

* `scan_agreements`: one row per acceptance: who accepted (full name, email, the signed-in user), which agreement version, when, and
  whether it is still in force (`accepted`) or was withdrawn. At most ONE accepted row per organization (partial unique index).
  Rows are never deleted; withdrawing sets `status`, `withdrawn_at` and `withdrawn_by`. It is an agreement record, not an access policy:
  routes, reachability and the technical scan safeguards are unchanged.
Tenant table under row level security. Additive: nothing existing changes.

Revision ID: 0047_scan_agreement
Revises: 0046_network_discovery
"""
from alembic import op

revision = "0047_scan_agreement"
down_revision = "0046_network_discovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.scan_agreements (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      version       text NOT NULL CHECK (length(version) BETWEEN 1 AND 40),
      full_name     text NOT NULL CHECK (length(btrim(full_name)) BETWEEN 2 AND 200),
      email         text NOT NULL CHECK (length(email) BETWEEN 3 AND 320),
      accepted_by   uuid,
      accepted_at   timestamptz NOT NULL DEFAULT now(),
      status        text NOT NULL DEFAULT 'accepted' CHECK (status IN ('accepted', 'withdrawn')),
      withdrawn_at  timestamptz,
      withdrawn_by  uuid);
    CREATE UNIQUE INDEX scan_agreements_one_accepted ON novrsoc.scan_agreements (org_id) WHERE status = 'accepted';
    CREATE INDEX scan_agreements_org ON novrsoc.scan_agreements (org_id, accepted_at DESC);
    ALTER TABLE novrsoc.scan_agreements ENABLE ROW LEVEL SECURITY;
    CREATE POLICY scan_agreements_tenant ON novrsoc.scan_agreements FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.scan_agreements TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS novrsoc.scan_agreements;")
