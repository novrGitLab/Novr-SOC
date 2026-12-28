"""Private network routing state (NOT APPLIED): the Networks routing model, routing-peer health and connectivity evidence.

Additive only; no existing column or row changes meaning, so 0044 data (including routes created by the first release) keeps working.

* `private_networks.overlay_model`: `routes` (the first release's legacy routes, kept for existing networks until an operator upgrades
  them explicitly) or `networks` (the supported Networks model: a network, one resource per approved range, a routing peer per enrolled
  connector, one scanner-to-resource policy per range). New networks use `networks`. `netbird_network_id`, `last_sync_at`,
  `last_sync_error` and `verify_target` / `verify_port` (the one LAN host the connector may probe to prove the range is reachable).
* `network_cidrs.netbird_resource_id` and `netbird_policy_id`.
* `network_connectors.netbird_router_id`, the routing peer's observed health (`peer_connected`, `peer_last_seen`, `peer_checked_at`) and
  the connector's own LAN reachability check (`lan_state`: none | passed | failed, with the target, a short detail and the time).

Revision ID: 0045_private_network_routing
Revises: 0044_private_networks
"""
from alembic import op

revision = "0045_private_network_routing"
down_revision = "0044_private_networks"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.private_networks
      ADD COLUMN overlay_model     text NOT NULL DEFAULT 'routes' CHECK (overlay_model IN ('routes', 'networks')),
      ADD COLUMN netbird_network_id text NOT NULL DEFAULT '' CHECK (length(netbird_network_id) <= 80),
      ADD COLUMN last_sync_at      timestamptz,
      ADD COLUMN last_sync_error   text NOT NULL DEFAULT '' CHECK (length(last_sync_error) <= 300),
      ADD COLUMN verify_target     inet,
      ADD COLUMN verify_port       integer CHECK (verify_port BETWEEN 1 AND 65535);
    ALTER TABLE novrsoc.private_networks ALTER COLUMN overlay_model SET DEFAULT 'networks';

    ALTER TABLE novrsoc.network_cidrs
      ADD COLUMN netbird_resource_id text NOT NULL DEFAULT '' CHECK (length(netbird_resource_id) <= 80),
      ADD COLUMN netbird_policy_id   text NOT NULL DEFAULT '' CHECK (length(netbird_policy_id) <= 80);

    ALTER TABLE novrsoc.network_connectors
      ADD COLUMN netbird_router_id text NOT NULL DEFAULT '' CHECK (length(netbird_router_id) <= 80),
      ADD COLUMN peer_connected    boolean,
      ADD COLUMN peer_last_seen    timestamptz,
      ADD COLUMN peer_checked_at   timestamptz,
      ADD COLUMN lan_state         text NOT NULL DEFAULT 'none' CHECK (lan_state IN ('none', 'passed', 'failed')),
      ADD COLUMN lan_target        inet,
      ADD COLUMN lan_detail        text NOT NULL DEFAULT '' CHECK (length(lan_detail) <= 200),
      ADD COLUMN lan_checked_at    timestamptz;
    """)
    # Existing rows keep the first release's model (the column default for them was 'routes'); only rows created from now on use 'networks'.


def downgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.network_connectors
      DROP COLUMN lan_checked_at, DROP COLUMN lan_detail, DROP COLUMN lan_target, DROP COLUMN lan_state, DROP COLUMN peer_checked_at,
      DROP COLUMN peer_last_seen, DROP COLUMN peer_connected, DROP COLUMN netbird_router_id;
    ALTER TABLE novrsoc.network_cidrs DROP COLUMN netbird_policy_id, DROP COLUMN netbird_resource_id;
    ALTER TABLE novrsoc.private_networks
      DROP COLUMN verify_port, DROP COLUMN verify_target, DROP COLUMN last_sync_error, DROP COLUMN last_sync_at,
      DROP COLUMN netbird_network_id, DROP COLUMN overlay_model;
    """)
