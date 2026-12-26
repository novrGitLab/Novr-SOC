"""Per-organization AI controls for the NVIDIA-only NHAAI (NOT APPLIED).

NVIDIA is the only inference provider and every AI request goes through the NHAAI worker. An organization can only NARROW what is
sent: turn AI off for the organization, or block evidence types (alert, finding, asset, ...). No row means "AI on, platform
defaults". Tenant table with RLS; the NHAAI worker role may read it (least privilege) to apply the control to the stored bundle.

Historical `ai_usage_events.provider = 'ollama'` rows are kept as history.

Downgrade drops the table (the controls are lost; inference falls back to platform defaults).

Revision ID: 0038_ai_org_controls
Revises: 0037_retire_agents
"""
from alembic import op

revision = "0038_ai_org_controls"
down_revision = "0037_retire_agents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.ai_org_controls (
      org_id uuid PRIMARY KEY REFERENCES novrsoc.organizations (id) ON DELETE CASCADE,
      ai_enabled boolean NOT NULL DEFAULT true,
      blocked_ref_types text[] NOT NULL DEFAULT '{}',
      updated_by uuid,
      updated_at timestamptz NOT NULL DEFAULT now(),
      CHECK (cardinality(blocked_ref_types) <= 64));
    ALTER TABLE novrsoc.ai_org_controls ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ai_org_controls_tenant ON novrsoc.ai_org_controls FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.ai_org_controls TO novrsoc_app;
    GRANT SELECT (org_id, ai_enabled, blocked_ref_types) ON novrsoc.ai_org_controls TO novrsoc_nhai;
    """)


def downgrade() -> None:
    op.execute("DROP TABLE novrsoc.ai_org_controls")
