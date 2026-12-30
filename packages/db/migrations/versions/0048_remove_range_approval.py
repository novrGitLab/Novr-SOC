"""Remove the per-network range approval permission.

The organization scanning agreement (0047) is the single authorization. Registering a range now stores it as approved, so
`networks:approve` has no endpoint left. Existing range rows are not changed (a range that was still `pending` stays pending and
can be deleted and registered again). Reversible.

Revision ID: 0048_remove_range_approval
Revises: 0047_scan_agreement
"""
from alembic import op

revision = "0048_remove_range_approval"
down_revision = "0047_scan_agreement"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    DELETE FROM novrsoc.role_permissions WHERE permission_key = 'networks:approve';
    DELETE FROM novrsoc.permissions WHERE key = 'networks:approve';
    """)


def downgrade() -> None:
    op.execute("""
    INSERT INTO novrsoc.permissions (key, description) VALUES
      ('networks:approve', 'Approve or reject the address ranges a customer registered (platform)') ON CONFLICT DO NOTHING;
    INSERT INTO novrsoc.role_permissions (role_key, permission_key)
      SELECT r, 'networks:approve' FROM unnest(ARRAY['super_admin', 'soc_manager']) AS r
       WHERE EXISTS (SELECT 1 FROM novrsoc.roles WHERE key = r) ON CONFLICT DO NOTHING;
    """)
