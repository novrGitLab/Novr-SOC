"""Identifier conflicts as de-duplicated records with a resolution state (NOT APPLIED).

Until now every sync appended a new `identifier_conflict` asset event for every identifier already bound to another asset, so one
shared address produced hundreds of events and the analyst's list was event spam with no way to close an item.

  asset_identifier_conflicts   ONE row per (identifier, claiming asset, owning asset): first_seen, last_seen, occurrences,
                               status open | resolved | dismissed, resolution note, who resolved it.
  conflict_class               strong  = durable identity evidence that disagrees (open until an analyst decides)
                               shared_weak = a private IP or generic hostname seen on several assets; this is NOT an identity,
                               so it is recorded for context and starts dismissed (never blocks matching or findings).

Existing history is preserved: the asset events stay untouched, and the new table is back-filled from them (counts and first/last
seen), so the open list shrinks from thousands of events to the distinct conflicts. No identifier, asset, finding or Wazuh binding is
changed or removed.

Also adds a SECURITY DEFINER lookup that tells the Wazuh sync whether a Wazuh agent id is already bound by ANOTHER organization,
without exposing that organization's data (it returns only a boolean).

Downgrade drops the new table and function (the original events remain, so nothing is lost).

Revision ID: 0034_identifier_conflicts
Revises: 0033_novrvms_reports
"""
from alembic import op

revision = "0034_identifier_conflicts"
down_revision = "0033_novrvms_reports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.asset_identifier_conflicts (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      bound_asset_id uuid NOT NULL,
      identifier_kind text NOT NULL CHECK (length(identifier_kind) <= 30),
      identifier_value text NOT NULL CHECK (length(identifier_value) <= 300),
      site_key text NOT NULL DEFAULT '' CHECK (length(site_key) <= 60),
      conflict_class text NOT NULL CHECK (conflict_class IN ('strong', 'shared_weak')),
      source text NOT NULL DEFAULT '' CHECK (length(source) <= 40),
      status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'dismissed')),
      resolution_note text NOT NULL DEFAULT '' CHECK (length(resolution_note) <= 500),
      resolved_by text NOT NULL DEFAULT '' CHECK (length(resolved_by) <= 200),
      resolved_at timestamptz,
      occurrences integer NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE,
      FOREIGN KEY (bound_asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX asset_identifier_conflicts_key ON novrsoc.asset_identifier_conflicts
      (org_id, identifier_kind, identifier_value, site_key, asset_id, bound_asset_id);
    CREATE INDEX asset_identifier_conflicts_open ON novrsoc.asset_identifier_conflicts (org_id, last_seen_at DESC) WHERE status = 'open';
    ALTER TABLE novrsoc.asset_identifier_conflicts ENABLE ROW LEVEL SECURITY;
    CREATE POLICY asset_identifier_conflicts_tenant ON novrsoc.asset_identifier_conflicts FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.asset_identifier_conflicts TO novrsoc_app;

    INSERT INTO novrsoc.asset_identifier_conflicts
      (org_id, asset_id, bound_asset_id, identifier_kind, identifier_value, site_key, conflict_class, source, status,
       resolution_note, occurrences, first_seen_at, last_seen_at)
    SELECT e.org_id, e.asset_id, CAST(e.details->>'bound_to' AS uuid), e.details->>'identifier_kind', e.details->>'identifier_value',
           coalesce(e.details->>'site_key', ''),
           CASE WHEN e.details->>'identifier_kind' IN ('ip', 'hostname') THEN 'shared_weak' ELSE 'strong' END,
           coalesce(min(e.source), ''),
           CASE WHEN e.details->>'identifier_kind' IN ('ip', 'hostname') THEN 'dismissed' ELSE 'open' END,
           CASE WHEN e.details->>'identifier_kind' IN ('ip', 'hostname')
                THEN 'Shared address or hostname: not an identity. Recorded for context (back-filled from sync events).' ELSE '' END,
           count(*), min(e.occurred_at), max(e.occurred_at)
    FROM novrsoc.asset_events e
    WHERE e.kind = 'identifier_conflict'
      AND e.details ? 'identifier_kind' AND e.details ? 'identifier_value' AND e.details ? 'bound_to'
      AND e.details->>'bound_to' ~ '^[0-9a-fA-F-]{36}$'
      AND EXISTS (SELECT 1 FROM novrsoc.assets b WHERE b.id = CAST(e.details->>'bound_to' AS uuid) AND b.org_id = e.org_id)
      AND CAST(e.details->>'bound_to' AS uuid) <> e.asset_id
    GROUP BY e.org_id, e.asset_id, CAST(e.details->>'bound_to' AS uuid), e.details->>'identifier_kind', e.details->>'identifier_value',
             coalesce(e.details->>'site_key', '')
    ON CONFLICT DO NOTHING;

    -- One boolean, nothing else: is this Wazuh agent id already bound by a DIFFERENT organization?
    CREATE FUNCTION novrsoc.wazuh_agent_bound_elsewhere(p_org uuid, p_agent text) RETURNS boolean
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
        SELECT EXISTS (SELECT 1 FROM novrsoc.asset_identifiers i JOIN novrsoc.assets a ON a.id = i.asset_id
                        WHERE i.kind = 'wazuh_agent' AND i.value = p_agent AND i.org_id <> p_org AND a.status <> 'retired') $$;
    REVOKE ALL ON FUNCTION novrsoc.wazuh_agent_bound_elsewhere(uuid, text) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.wazuh_agent_bound_elsewhere(uuid, text) TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""
    DROP FUNCTION IF EXISTS novrsoc.wazuh_agent_bound_elsewhere(uuid, text);
    DROP TABLE IF EXISTS novrsoc.asset_identifier_conflicts;
    """)
