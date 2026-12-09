"""Client organization administrator role (data only; no table change).

  * client_admin: a CLIENT organization's own administrator in the reporting portal. Read-only: its organization's
    dashboard, alerts and cases (no triage, no case changes, no SOAR), reports, assets and endpoints, vulnerability
    posture, email and brand protection results, threat intelligence. Not a staff role: it can never switch
    organization, and the 0025 membership guard keeps it inside its home organization.
    Catalogue source of truth: apps/api/app/authz/catalog.py.

Downgrade: client_admin memberships become executive (logged in membership_migration_log), then the role is removed.

Revision ID: 0026_client_admin_role
Revises: 0025_mssp_operations
"""
from alembic import op

revision = "0026_client_admin_role"
down_revision = "0025_mssp_operations"
branch_labels = None
depends_on = None

PERMS = ("org:read", "sites:read", "alerts:read", "cases:read", "reports:read", "vms:read", "vms:client", "secops:client",
         "assets:read", "endpoints:read", "protection:read", "intel:read")


def upgrade() -> None:
    values = ", ".join(f"('client_admin', '{p}')" for p in PERMS)
    op.execute(f"""
    INSERT INTO novrsoc.roles (key, is_staff, description)
      VALUES ('client_admin', false, 'Client organization administrator: read-only reporting, alerts and cases of its own organization')
      ON CONFLICT (key) DO NOTHING;
    INSERT INTO novrsoc.role_permissions (role_key, permission_key) VALUES {values} ON CONFLICT DO NOTHING;
    ALTER TABLE novrsoc.user_invitations DROP CONSTRAINT user_invitations_role_key_check;
    ALTER TABLE novrsoc.user_invitations ADD CONSTRAINT user_invitations_role_key_check
      CHECK (role_key IN ('soc_manager', 'analyst', 'executive', 'portal_user', 'client_admin'));
    """)


def downgrade() -> None:
    op.execute("""
    INSERT INTO novrsoc.membership_migration_log (membership_id, user_id, org_id, old_role, old_scope, action, new_role)
      SELECT id, user_id, org_id, role_key, access_scope, 'role_changed', 'executive' FROM novrsoc.memberships
      WHERE role_key = 'client_admin';
    UPDATE novrsoc.memberships SET role_key = 'executive' WHERE role_key = 'client_admin';
    UPDATE novrsoc.user_invitations SET role_key = 'executive' WHERE role_key = 'client_admin';
    ALTER TABLE novrsoc.user_invitations DROP CONSTRAINT user_invitations_role_key_check;
    ALTER TABLE novrsoc.user_invitations ADD CONSTRAINT user_invitations_role_key_check
      CHECK (role_key IN ('soc_manager', 'analyst', 'executive', 'portal_user'));
    DELETE FROM novrsoc.role_permissions WHERE role_key = 'client_admin';
    DELETE FROM novrsoc.roles WHERE key = 'client_admin';
    """)
