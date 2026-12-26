"""Retire the NovrAgent / Greenbone-agent components and the non-Greenbone scan activities (NOT APPLIED).

Wazuh is the only endpoint agent; Greenbone performs network discovery, service identification and assessment. This migration
makes the data match:

  * asset_components rows for `novragent` and `greenbone_agent` become status 'removed' (their credential hashes are cleared and
    revoked_at set). The rows and their event history stay. `wazuh` components are untouched, so no endpoint loses its Wazuh record.
  * greenbone_controllers is kept as read-only history (no code reads or writes it any more).
  * queued scan jobs of a retired activity (discovery, ports, vuln_nuclei) are cancelled; running ones finish; schedules with a
    retired activity are disabled; scan policies' enroll_activity becomes vuln_openvas (and the column default follows).
  * historical NovrVMS agent tables (novrvms_*) are kept as read-only history for reports.

Irreversible: cleared device credential hashes (by design: those credentials must never work again). Downgrade restores nothing of
the credentials; it only restores the column default.

Revision ID: 0037_retire_agents
Revises: 0036_standing_authorization
"""
from alembic import op

revision = "0037_retire_agents"
down_revision = "0036_standing_authorization"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    UPDATE novrsoc.asset_components
       SET status = 'removed', credential_hash = NULL, revoked_at = COALESCE(revoked_at, now()), updated_at = now()
     WHERE component IN ('novragent', 'greenbone_agent') AND status <> 'removed'
    """)
    op.execute("""
    UPDATE novrsoc.vms_scan_jobs
       SET state = 'cancelled', error = 'Retired scan activity: Greenbone performs discovery and assessment', finished_at = now()
     WHERE state = 'queued' AND activity IN ('discovery', 'ports', 'vuln_nuclei')
    """)
    op.execute("UPDATE novrsoc.vms_scan_schedules SET enabled = false WHERE activity IN ('discovery', 'ports', 'vuln_nuclei') AND enabled")
    op.execute("UPDATE novrsoc.vms_scan_policies SET enroll_activity = 'vuln_openvas' WHERE enroll_activity <> 'vuln_openvas'")
    op.execute("ALTER TABLE novrsoc.vms_scan_policies ALTER COLUMN enroll_activity SET DEFAULT 'vuln_openvas'")


def downgrade() -> None:
    op.execute("ALTER TABLE novrsoc.vms_scan_policies ALTER COLUMN enroll_activity SET DEFAULT 'ports'")
