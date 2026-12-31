"""Private network discovery (NOT APPLIED): runs, discovered hosts, their services and the change history.

Discovery is performed by the customer's own connector from INSIDE the approved range (the only vantage point that can see MAC addresses
and local names); it never uses the scanner and needs no scanner egress change. It is a separate, user-started operation that is bounded
to approved ranges; it does not authorize vulnerability scanning.

* `network_discovery_runs`: one row per user-started run (queued, running, completed, partial, failed, cancelled). At most ONE active run
  per network (partial unique index).
* `network_hosts`: one row per (network, address), updated by every run (no duplicates across runs); `asset_id` links the host to the
  organization's asset inventory once someone adds it there. A host that a completed run no longer sees becomes `not_seen`, never deleted.
* `network_services`: one row per (host, port, protocol) with the evidence and confidence of the identification.
* `network_host_events`: append-only history (appeared, returned, not_seen, mac_changed, hostname_changed, service_opened, service_closed).
All four are tenant tables under row level security. Additive: nothing in 0044/0045 changes.

Revision ID: 0046_network_discovery
Revises: 0045_private_network_routing
"""
from alembic import op

revision = "0046_network_discovery"
down_revision = "0045_private_network_routing"
branch_labels = None
depends_on = None

TENANT = ["network_discovery_runs", "network_hosts", "network_services", "network_host_events"]


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.network_discovery_runs (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id         uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id     uuid NOT NULL REFERENCES novrsoc.private_networks(id) ON DELETE CASCADE,
      connector_id   uuid,
      status         text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
      profile        text NOT NULL DEFAULT 'common' CHECK (profile IN ('hosts', 'common', 'web', 'extended')),
      cidrs          text[] NOT NULL CHECK (cardinality(cidrs) BETWEEN 1 AND 16),
      requested_by   uuid,
      requested_label text NOT NULL DEFAULT '' CHECK (length(requested_label) <= 200),
      created_at     timestamptz NOT NULL DEFAULT now(),
      started_at     timestamptz,
      finished_at    timestamptz,
      last_progress_at timestamptz,
      addresses_total integer NOT NULL DEFAULT 0,
      addresses_probed integer NOT NULL DEFAULT 0,
      hosts_up       integer NOT NULL DEFAULT 0,
      services_open  integer NOT NULL DEFAULT 0,
      last_batch     integer NOT NULL DEFAULT 0,
      detail         text NOT NULL DEFAULT '' CHECK (length(detail) <= 300));
    CREATE UNIQUE INDEX network_discovery_one_active ON novrsoc.network_discovery_runs (network_id) WHERE status IN ('queued', 'running');
    CREATE INDEX network_discovery_runs_network ON novrsoc.network_discovery_runs (network_id, created_at DESC);

    CREATE TABLE novrsoc.network_hosts (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id    uuid NOT NULL REFERENCES novrsoc.private_networks(id) ON DELETE CASCADE,
      address       inet NOT NULL,
      hostname      text NOT NULL DEFAULT '' CHECK (length(hostname) <= 253),
      mac_address   macaddr,
      os_guess      text NOT NULL DEFAULT '' CHECK (length(os_guess) <= 120),
      os_confidence text NOT NULL DEFAULT 'none' CHECK (os_confidence IN ('none', 'low', 'medium', 'high')),
      status        text NOT NULL DEFAULT 'up' CHECK (status IN ('up', 'not_seen')),
      ttl           integer,
      rtt_ms        numeric(8,2),
      asset_id      uuid,
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at  timestamptz NOT NULL DEFAULT now(),
      last_run_id   uuid,
      UNIQUE (network_id, address),
      FOREIGN KEY (asset_id, org_id) REFERENCES novrsoc.assets (id, org_id) ON DELETE SET NULL (asset_id));
    CREATE INDEX network_hosts_org_addr ON novrsoc.network_hosts (org_id, address);

    CREATE TABLE novrsoc.network_services (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      host_id       uuid NOT NULL REFERENCES novrsoc.network_hosts(id) ON DELETE CASCADE,
      port          integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
      protocol      text NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('tcp', 'udp')),
      state         text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
      service       text NOT NULL DEFAULT '' CHECK (length(service) <= 60),
      product       text NOT NULL DEFAULT '' CHECK (length(product) <= 120),
      version       text NOT NULL DEFAULT '' CHECK (length(version) <= 60),
      banner        text NOT NULL DEFAULT '' CHECK (length(banner) <= 240),
      confidence    text NOT NULL DEFAULT 'low' CHECK (confidence IN ('low', 'medium', 'high')),
      evidence      text NOT NULL DEFAULT '' CHECK (length(evidence) <= 200),
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at  timestamptz NOT NULL DEFAULT now(),
      UNIQUE (host_id, port, protocol));

    CREATE TABLE novrsoc.network_host_events (
      id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id     uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      network_id uuid NOT NULL,
      host_id    uuid,
      run_id     uuid,
      kind       text NOT NULL CHECK (kind ~ '^[a-z_]{3,48}$'),
      detail     text NOT NULL DEFAULT '' CHECK (length(detail) <= 300),
      created_at timestamptz NOT NULL DEFAULT now());
    CREATE INDEX network_host_events_host ON novrsoc.network_host_events (host_id, created_at DESC);
    CREATE INDEX network_host_events_network ON novrsoc.network_host_events (network_id, created_at DESC);
    """)
    for t in TENANT:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
        GRANT SELECT, INSERT, UPDATE ON novrsoc.{t} TO novrsoc_app;""")
    op.execute("GRANT DELETE ON novrsoc.network_services TO novrsoc_app;")
    op.execute("REVOKE UPDATE ON novrsoc.network_host_events FROM novrsoc_app;")  # an append-only history


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS novrsoc.network_host_events, novrsoc.network_services, novrsoc.network_hosts, novrsoc.network_discovery_runs;")
