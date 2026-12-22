"""NovrAgent: durable device identity kinds, time-aware IP observations, independent vendor-agent components, identity conflicts,
Greenbone Agent Controller registry (NOT APPLIED).

Additive. Reuses the canonical asset (novrsoc.assets) and its identifiers; no second inventory.

  * asset_identifiers.kind also accepts hardware_uuid, novragent_device and greenbone_agent.
  * asset_ip_observations (tenant): every address an asset was seen with: family, interface, optional MAC, site, network, source,
    first and last seen, active. An address is an observation, never an identity.
  * asset_components (tenant): one row per installation of novragent, wazuh or greenbone_agent on an asset: the vendor agent id,
    the manager or controller it belongs to, lifecycle status, version, last heartbeat, a fixed error code. Component ids are not
    hardware identities.
  * asset_component_events (tenant, append-only for the application): lifecycle and health history.
  * identity_conflicts (tenant): strong evidence that disagrees (two assets, a cloned image, a changed durable value). Nothing is
    merged or created automatically while one is open.
  * greenbone_controllers (tenant): the Greenbone Agent Controller (OPENVAS SCAN Enterprise) an organization's agents report to:
    https endpoint, pinned certificate fingerprint, and the NAME of the GMP credential (never a value).

Downgrade drops the new tables (their history is lost) and restores the identifier check, which FAILS while identifiers of the new
kinds exist: nothing is deleted silently.

Revision ID: 0031_novragent_components
Revises: 0030_device_links
"""
from alembic import op

revision = "0031_novragent_components"
down_revision = "0030_device_links"
branch_labels = None
depends_on = None

TENANT = ["asset_ip_observations", "asset_components", "asset_component_events", "identity_conflicts", "greenbone_controllers"]
OLD_KINDS = "'wazuh_agent', 'hostname', 'fqdn', 'ip', 'mac', 'domain', 'url', 'cloud_id', 'serial'"
NEW_KINDS = OLD_KINDS + ", 'hardware_uuid', 'novragent_device', 'greenbone_agent'"


def upgrade() -> None:
    op.execute(f"""
    ALTER TABLE novrsoc.asset_identifiers DROP CONSTRAINT asset_identifiers_kind_check;
    ALTER TABLE novrsoc.asset_identifiers ADD CONSTRAINT asset_identifiers_kind_check CHECK (kind IN ({NEW_KINDS}));

    CREATE TABLE novrsoc.greenbone_controllers (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
      endpoint_url text NOT NULL CHECK (endpoint_url ~ '^https://[^/@?# ]+(:[0-9]{{1,5}})?(/.*)?$'),
      cert_sha256 text CHECK (cert_sha256 ~ '^[0-9a-f]{{64}}$'),
      gmp_credential_ref text NOT NULL DEFAULT '' CHECK (length(gmp_credential_ref) <= 200),
      product_version text NOT NULL DEFAULT '' CHECK (length(product_version) <= 80),
      enabled boolean NOT NULL DEFAULT false,
      last_checked_at timestamptz,
      last_state text NOT NULL DEFAULT 'unchecked' CHECK (last_state IN ('unchecked', 'reachable', 'unreachable', 'auth_failed', 'error')),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, name), UNIQUE (id, org_id));

    CREATE TABLE novrsoc.asset_ip_observations (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      address inet NOT NULL,
      family smallint NOT NULL GENERATED ALWAYS AS (family(address)) STORED,
      interface_name text NOT NULL DEFAULT '' CHECK (length(interface_name) <= 80),
      mac macaddr,
      site_id uuid,
      network text NOT NULL DEFAULT '' CHECK (length(network) <= 120),
      source text NOT NULL CHECK (source IN ('wazuh', 'greenbone', 'novragent', 'network_scan', 'manual', 'cloud')),
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at timestamptz NOT NULL DEFAULT now(),
      active boolean NOT NULL DEFAULT true,
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX asset_ip_observations_key ON novrsoc.asset_ip_observations
      (org_id, asset_id, address, interface_name, source);
    CREATE INDEX asset_ip_observations_lookup ON novrsoc.asset_ip_observations (org_id, address) WHERE active;

    CREATE TABLE novrsoc.asset_components (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      asset_id uuid NOT NULL,
      component text NOT NULL CHECK (component IN ('novragent', 'wazuh', 'greenbone_agent')),
      external_id text CHECK (external_id IS NULL OR length(external_id) BETWEEN 1 AND 200),
      manager_ref text NOT NULL DEFAULT '' CHECK (length(manager_ref) <= 200),
      controller_id uuid,
      status text NOT NULL DEFAULT 'install_pending' CHECK (status IN ('install_pending', 'enrollment_pending', 'awaiting_authorization',
                  'enrolled', 'disconnected', 'failed', 'unsupported', 'revoked', 'removed')),
      version text NOT NULL DEFAULT '' CHECK (length(version) <= 80),
      platform text NOT NULL DEFAULT '' CHECK (length(platform) <= 80),
      architecture text NOT NULL DEFAULT '' CHECK (length(architecture) <= 40),
      last_seen_at timestamptz,
      last_report_at timestamptz,
      last_error_code text NOT NULL DEFAULT '' CHECK (length(last_error_code) <= 60),
      credential_hash bytea,
      revoked_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE,
      FOREIGN KEY (controller_id, org_id) REFERENCES novrsoc.greenbone_controllers (id, org_id),
      CHECK (status <> 'revoked' OR revoked_at IS NOT NULL));
    CREATE UNIQUE INDEX asset_components_agent ON novrsoc.asset_components (org_id, component, manager_ref, external_id)
      WHERE external_id IS NOT NULL AND status NOT IN ('removed', 'revoked');
    CREATE UNIQUE INDEX asset_components_one_active ON novrsoc.asset_components (org_id, asset_id, component, manager_ref)
      WHERE status NOT IN ('removed', 'revoked');
    CREATE INDEX asset_components_asset ON novrsoc.asset_components (asset_id);
    CREATE UNIQUE INDEX asset_components_credential ON novrsoc.asset_components (credential_hash) WHERE credential_hash IS NOT NULL;
    -- The only thing an unauthenticated NovrAgent supervisor may learn from its device credential: its organization, while valid.
    CREATE FUNCTION novrsoc.novragent_device_org(p_credential_hash bytea) RETURNS uuid
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
        SELECT c.org_id FROM novrsoc.asset_components c
         WHERE c.credential_hash = p_credential_hash AND c.component = 'novragent' AND c.status NOT IN ('revoked', 'removed') $$;
    REVOKE ALL ON FUNCTION novrsoc.novragent_device_org(bytea) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.novragent_device_org(bytea) TO novrsoc_app;

    CREATE TABLE novrsoc.asset_component_events (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      component_id uuid NOT NULL,
      asset_id uuid NOT NULL,
      occurred_at timestamptz NOT NULL DEFAULT now(),
      kind text NOT NULL CHECK (kind IN ('installed', 'enrollment_requested', 'registered', 'authorized', 'heartbeat', 'health_changed',
                  'report_received', 'report_failed', 'upgraded', 'repaired', 'revoked', 'removed', 'error')),
      status text NOT NULL DEFAULT '',
      error_code text NOT NULL DEFAULT '' CHECK (length(error_code) <= 60),
      actor_label text NOT NULL DEFAULT '' CHECK (length(actor_label) <= 200),
      details jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE CASCADE);
    CREATE INDEX asset_component_events_asset ON novrsoc.asset_component_events (asset_id, occurred_at DESC);

    CREATE TABLE novrsoc.identity_conflicts (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 300),
      source text NOT NULL CHECK (length(source) <= 40),
      candidate_asset_ids uuid[] NOT NULL DEFAULT '{{}}',
      evidence jsonb NOT NULL DEFAULT '{{}}'::jsonb,
      status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'dismissed')),
      resolution_note text NOT NULL DEFAULT '' CHECK (length(resolution_note) <= 500),
      resolved_by uuid,
      resolved_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now());
    CREATE INDEX identity_conflicts_open ON novrsoc.identity_conflicts (org_id) WHERE status = 'open';
    """)
    for t in TENANT:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());""")
    op.execute("""
    GRANT SELECT, INSERT, UPDATE ON novrsoc.asset_ip_observations, novrsoc.asset_components, novrsoc.identity_conflicts,
                                    novrsoc.greenbone_controllers TO novrsoc_app;
    GRANT SELECT, INSERT ON novrsoc.asset_component_events TO novrsoc_app;
    """)


def downgrade() -> None:
    # Refuse (the check below fails) while identifiers of the new kinds exist: nothing is discarded silently.
    op.execute(f"""
    DROP FUNCTION IF EXISTS novrsoc.novragent_device_org(bytea);
    DROP TABLE IF EXISTS novrsoc.identity_conflicts, novrsoc.asset_component_events, novrsoc.asset_components,
      novrsoc.asset_ip_observations, novrsoc.greenbone_controllers;
    ALTER TABLE novrsoc.asset_identifiers DROP CONSTRAINT asset_identifiers_kind_check;
    ALTER TABLE novrsoc.asset_identifiers ADD CONSTRAINT asset_identifiers_kind_check CHECK (kind IN ({OLD_KINDS}));
    """)
