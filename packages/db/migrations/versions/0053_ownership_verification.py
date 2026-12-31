"""Ownership / control verification for organization-owned public scan targets.

An organization proves it controls a public domain or IP address (a DNS TXT record or a well-known file carrying a per-organization token). A verified claim
is reusable (it can back many scopes, and covers subdomains of a verified domain), bound to the organization and the exact value, time-limited
(`valid_until`), and invalidatable: invalidating it, or failing a re-check, expires every scope derived from it at once. Third-party and unverified public
targets keep the explicit authorization path. Tenant scoped (row level security). Additive. Reversible.

Revision ID: 0053_ownership_verification
Revises: 0052_cti_reporting
"""
from alembic import op

revision = "0053_ownership_verification"
down_revision = "0052_cti_reporting"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.vms_ownership (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      kind        text NOT NULL CHECK (kind IN ('domain', 'ip')),
      value       text NOT NULL CHECK (length(value) BETWEEN 1 AND 253),
      method      text NOT NULL CHECK (method IN ('dns_txt', 'http_file')),
      token       text NOT NULL CHECK (token ~ '^[0-9a-f]{32}$'),
      status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'failed', 'invalidated')),
      created_by  uuid,
      created_at  timestamptz NOT NULL DEFAULT now(),
      verified_at timestamptz,
      valid_until timestamptz,
      last_checked_at timestamptz,
      last_failure text NOT NULL DEFAULT '' CHECK (length(last_failure) <= 300),
      invalidated_at timestamptz,
      invalidated_reason text NOT NULL DEFAULT '' CHECK (length(invalidated_reason) <= 300),
      UNIQUE (org_id, kind, value),
      CHECK (kind <> 'ip' OR method = 'http_file'));
    ALTER TABLE novrsoc.vms_ownership ENABLE ROW LEVEL SECURITY;
    CREATE POLICY vms_ownership_tenant ON novrsoc.vms_ownership FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.vms_ownership TO novrsoc_app;
    ALTER TABLE novrsoc.vms_scopes ADD COLUMN ownership_id uuid REFERENCES novrsoc.vms_ownership(id) ON DELETE SET NULL;
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE novrsoc.vms_scopes DROP COLUMN ownership_id; DROP TABLE novrsoc.vms_ownership;")
