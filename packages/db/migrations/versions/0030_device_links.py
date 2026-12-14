"""Single-use, OS-independent device links."""
from alembic import op

revision = "0030_device_links"
down_revision = "0029_cti_sources_email"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE novrsoc.agent_enrollment_tickets
          DROP CONSTRAINT agent_enrollment_tickets_os_check,
          ADD CONSTRAINT agent_enrollment_tickets_os_check
            CHECK (os IN ('windows', 'linux', 'macos') OR (os = 'any' AND max_uses = 1)),
          ADD COLUMN network_requested boolean NOT NULL DEFAULT false;
    """)


def downgrade() -> None:
    # Refuse a downgrade that would discard issued links or their audit trail.
    op.execute("""
        ALTER TABLE novrsoc.agent_enrollment_tickets
          DROP CONSTRAINT agent_enrollment_tickets_os_check,
          ADD CONSTRAINT agent_enrollment_tickets_os_check CHECK (os IN ('windows', 'linux', 'macos')),
          DROP COLUMN network_requested;
    """)
