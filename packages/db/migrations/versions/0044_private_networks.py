"""Private networks and customer connectors (NOT APPLIED).

A customer registers a private network, declares the address ranges (CIDRs) it owns, and installs one or more Linux connectors
inside it. Registering a network authorizes nothing: a range is `pending` until a platform administrator approves it, routes and
access policies exist only for approved ranges, and scanning authorization (the VLM standing authorization and scopes) stays a
separate, explicit decision.

* `private_networks`, `network_cidrs`, `network_connectors`, `connector_enrollment_tickets`, `network_events` (append-only
  activity timeline), all tenant tables under row level security.
* A range must be private IPv4 (RFC 1918), between /16 and /32, and may not overlap ANY other organization's pending or approved
  range: a trigger checks across organizations (SECURITY DEFINER; the refusal does not name the other organization).
* A connector authenticates with a machine identity (`service_identities`, new kind `network_connector`, scope
  `network:connector`), so it is revoked, expired and audited by the same mechanism as every other service credential.
* An enrollment ticket is single use (`used_at`), expiring and revocable; only its SHA-256 is stored.
* Permissions: `networks:read`, `networks:manage`, `networks:approve` (range approval is a platform decision).

Revision ID: 0044_private_networks
Revises: 0043_backend_completion
"""
from alembic import op

revision = "0044_private_networks"
down_revision = "0043_backend_completion"
branch_labels = None
depends_on = None

TENANT = ["private_networks", "network_cidrs", "network_connectors", "connector_enrollment_tickets", "network_events"]
PERMS = [("networks:read", "Read the organization's private networks, connectors and their activity"),
         ("networks:manage", "Register private networks and ranges, issue connector enrollment tickets, revoke connectors"),
         ("networks:approve", "Approve or reject the address ranges a customer registered (platform)")]
GRANTS = {"networks:read": ["super_admin", "soc_manager", "analyst", "executive", "client_admin", "portal_user"],
          "networks:manage": ["super_admin", "soc_manager", "client_admin"],
          "networks:approve": ["super_admin", "soc_manager"]}
KINDS_NEW = "'collector', 'vms_worker', 'forwarder', 'email_gateway', 'backup_agent', 'ti_feeder', 'network_connector'"
KINDS_OLD = "'collector', 'vms_worker', 'forwarder', 'email_gateway', 'backup_agent', 'ti_feeder'"


def _q(s):
    return "'" + s.replace("'", "''") + "'"


def upgrade() -> None:
    op.execute("INSERT INTO novrsoc.permissions(key, description) VALUES " + ", ".join(f"({_q(k)}, {_q(d)})" for k, d in PERMS))
    op.execute("INSERT INTO novrsoc.role_permissions(role_key, permission_key) VALUES " +
               ", ".join(f"({_q(r)}, {_q(p)})" for p, rs in GRANTS.items() for r in rs))
    op.execute(f"""
    ALTER TABLE novrsoc.service_identities DROP CONSTRAINT service_identities_kind_check;
    ALTER TABLE novrsoc.service_identities ADD CONSTRAINT service_identities_kind_check CHECK (kind IN ({KINDS_NEW}));

    CREATE TABLE novrsoc.private_networks (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id         uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      name           text NOT NULL CHECK (length(btrim(name)) BETWEEN 3 AND 120),
      description    text NOT NULL DEFAULT '' CHECK (length(description) <= 500),
      environment    text NOT NULL CHECK (environment IN ('office', 'data_centre', 'cloud_vpc', 'laboratory', 'other')),
      status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
      netbird_group_id text NOT NULL DEFAULT '' CHECK (length(netbird_group_id) <= 80),
      netbird_policy_id text NOT NULL DEFAULT '' CHECK (length(netbird_policy_id) <= 80),
      created_by     uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label  text NOT NULL DEFAULT '',
      created_at     timestamptz NOT NULL DEFAULT now(),
      updated_at     timestamptz NOT NULL DEFAULT now(),
      UNIQUE (id, org_id));
    CREATE UNIQUE INDEX private_networks_name ON novrsoc.private_networks (org_id, lower(btrim(name)));

    CREATE TABLE novrsoc.network_cidrs (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id   uuid NOT NULL,
      cidr         cidr NOT NULL,
      status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
      note         text NOT NULL DEFAULT '' CHECK (length(note) <= 300),
      netbird_route_id text NOT NULL DEFAULT '' CHECK (length(netbird_route_id) <= 80),
      requested_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      decided_by   uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      decided_label text NOT NULL DEFAULT '',
      decided_at   timestamptz,
      created_at   timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (network_id, org_id) REFERENCES novrsoc.private_networks (id, org_id) ON DELETE CASCADE,
      UNIQUE (network_id, cidr),
      CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 16 AND 32),
      CHECK (cidr <<= '10.0.0.0/8'::cidr OR cidr <<= '172.16.0.0/12'::cidr OR cidr <<= '192.168.0.0/16'::cidr),
      CHECK (status = 'pending' OR decided_at IS NOT NULL));
    CREATE INDEX network_cidrs_gist ON novrsoc.network_cidrs USING gist (cidr inet_ops) WHERE status <> 'rejected';

    -- No two organizations (and no two networks) may hold overlapping pending or approved ranges. Runs across organizations
    -- (SECURITY DEFINER), so it sees rows row level security hides; the message never names the other holder.
    CREATE FUNCTION novrsoc.network_cidr_no_overlap() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
      SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF NEW.status <> 'rejected' AND EXISTS (SELECT 1 FROM novrsoc.network_cidrs c
                                               WHERE c.id <> NEW.id AND c.status <> 'rejected' AND c.cidr && NEW.cidr) THEN
        RAISE EXCEPTION 'address range overlaps a range that is already registered' USING ERRCODE = '23P01';
      END IF;
      RETURN NEW;
    END $$;
    REVOKE ALL ON FUNCTION novrsoc.network_cidr_no_overlap() FROM PUBLIC;
    CREATE TRIGGER network_cidrs_no_overlap BEFORE INSERT OR UPDATE OF cidr, status ON novrsoc.network_cidrs
      FOR EACH ROW EXECUTE FUNCTION novrsoc.network_cidr_no_overlap();

    CREATE TABLE novrsoc.network_connectors (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id    uuid NOT NULL,
      name          text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
      status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'enrolled', 'revoked')),
      service_identity_id uuid REFERENCES novrsoc.service_identities(id) ON DELETE SET NULL,
      netbird_peer_id text NOT NULL DEFAULT '' CHECK (length(netbird_peer_id) <= 80),
      netbird_setup_key_id text NOT NULL DEFAULT '' CHECK (length(netbird_setup_key_id) <= 80),
      overlay_cleaned boolean NOT NULL DEFAULT true,
      hostname      text NOT NULL DEFAULT '' CHECK (length(hostname) <= 64),
      os            text NOT NULL DEFAULT '' CHECK (length(os) <= 80),
      version       text NOT NULL DEFAULT '' CHECK (length(version) <= 40),
      last_seen_at  timestamptz,
      last_sequence bigint NOT NULL DEFAULT 0,
      last_state    text NOT NULL DEFAULT '' CHECK (length(last_state) <= 40),
      advertised_routes text[] NOT NULL DEFAULT '{{}}',
      enrolled_at   timestamptz,
      revoked_at    timestamptz,
      revoked_label text NOT NULL DEFAULT '',
      created_by    uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at    timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (network_id, org_id) REFERENCES novrsoc.private_networks (id, org_id) ON DELETE CASCADE,
      UNIQUE (id, org_id));
    CREATE INDEX network_connectors_network ON novrsoc.network_connectors (network_id);

    CREATE TABLE novrsoc.connector_enrollment_tickets (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id   uuid NOT NULL,
      connector_id uuid NOT NULL,
      token_hash   bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
      expires_at   timestamptz NOT NULL,
      used_at      timestamptz,
      revoked_at   timestamptz,
      created_by   uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at   timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (connector_id, org_id) REFERENCES novrsoc.network_connectors (id, org_id) ON DELETE CASCADE,
      CHECK (expires_at > created_at));

    -- The only thing an unauthenticated installer may learn from a ticket: its organization, while the ticket is valid.
    CREATE FUNCTION novrsoc.connector_ticket_org(p_token_hash bytea) RETURNS uuid
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
        SELECT t.org_id FROM novrsoc.connector_enrollment_tickets t
         WHERE t.token_hash = p_token_hash AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now() $$;
    REVOKE ALL ON FUNCTION novrsoc.connector_ticket_org(bytea) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.connector_ticket_org(bytea) TO novrsoc_app;

    CREATE TABLE novrsoc.network_events (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id       uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id   uuid NOT NULL,
      connector_id uuid,
      kind         text NOT NULL CHECK (kind ~ '^[a-z_]{{3,48}}$'),
      actor_label  text NOT NULL DEFAULT '' CHECK (length(actor_label) <= 200),
      detail       text NOT NULL DEFAULT '' CHECK (length(detail) <= 300),
      created_at   timestamptz NOT NULL DEFAULT now());
    CREATE INDEX network_events_network ON novrsoc.network_events (network_id, created_at DESC);
    """)
    for t in TENANT:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
        GRANT SELECT, INSERT, UPDATE ON novrsoc.{t} TO novrsoc_app;""")
    op.execute("GRANT DELETE ON novrsoc.private_networks, novrsoc.network_cidrs TO novrsoc_app;")
    op.execute("REVOKE UPDATE ON novrsoc.network_events FROM novrsoc_app;")  # an append-only timeline


def downgrade() -> None:
    op.execute(f"""
    DROP TABLE IF EXISTS novrsoc.network_events, novrsoc.connector_enrollment_tickets, novrsoc.network_connectors,
      novrsoc.network_cidrs, novrsoc.private_networks;
    DROP FUNCTION IF EXISTS novrsoc.connector_ticket_org(bytea), novrsoc.network_cidr_no_overlap();
    DELETE FROM novrsoc.service_identities WHERE kind = 'network_connector';
    ALTER TABLE novrsoc.service_identities DROP CONSTRAINT service_identities_kind_check;
    ALTER TABLE novrsoc.service_identities ADD CONSTRAINT service_identities_kind_check CHECK (kind IN ({KINDS_OLD}));
    DELETE FROM novrsoc.role_permissions WHERE permission_key IN ('networks:read', 'networks:manage', 'networks:approve');
    DELETE FROM novrsoc.permissions WHERE key IN ('networks:read', 'networks:manage', 'networks:approve');
    """)
