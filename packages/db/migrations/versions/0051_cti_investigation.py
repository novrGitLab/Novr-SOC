"""CTI milestone 3: indicators, entities (actors, malware, tools, campaigns, ATT&CK objects), relationships, ATT&CK releases, the alias review queue and the
private phishing submission queue.

Global (no org_id, no RLS; public data every organization may read): cti_indicators, cti_indicator_obs, cti_entities, cti_edges, cti_attack_releases,
cti_alias_review. Tenant (RLS): cti_phish_submissions (a customer's submitted URL is private until a reviewer publishes nothing from it).

* One canonical typed indicator value (`cti_indicators`) with many source observations (`cti_indicator_obs`): a source, a category, the dated observation
  (NULL = undated), whether membership is still active, and a context object. Freshness is computed at read time, never renewed by re-import.
* `cti_entities` are keyed by (source, external id), so a re-import updates in place and historical ids are preserved; revoked and deprecated are flags.
* A shared alias never merges two groups: it lands in `cti_alias_review`.
Additive. Reversible.

Revision ID: 0051_cti_investigation
Revises: 0050_cti_exposure
"""
from alembic import op

revision = "0051_cti_investigation"
down_revision = "0050_cti_exposure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.cti_indicators (
      id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      itype      text NOT NULL CHECK (itype IN ('ip', 'domain', 'hash', 'url')),
      value      text NOT NULL CHECK (length(value) BETWEEN 1 AND 2000),
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (itype, value));

    CREATE TABLE novrsoc.cti_entities (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      source_key  text NOT NULL REFERENCES novrsoc.cti_sources(key),
      kind        text NOT NULL CHECK (kind IN ('actor', 'malware', 'tool', 'campaign', 'technique', 'tactic', 'mitigation')),
      ext_id      text NOT NULL CHECK (length(ext_id) BETWEEN 1 AND 200),
      domain      text NOT NULL DEFAULT '' CHECK (domain IN ('', 'enterprise', 'mobile', 'ics')),
      code        text NOT NULL DEFAULT '' CHECK (length(code) <= 40),
      name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 300),
      aliases     text[] NOT NULL DEFAULT '{}',
      description text NOT NULL DEFAULT '' CHECK (length(description) <= 20000),
      attrs       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attrs) = 'object'),
      first_seen  date,
      last_seen   date,
      revoked     boolean NOT NULL DEFAULT false,
      deprecated  boolean NOT NULL DEFAULT false,
      modified_at timestamptz NOT NULL DEFAULT now(),
      created_at  timestamptz NOT NULL DEFAULT now(),
      UNIQUE (source_key, ext_id));
    CREATE INDEX cti_entities_kind_idx ON novrsoc.cti_entities (kind, modified_at DESC, id);

    CREATE TABLE novrsoc.cti_edges (
      id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      source_key text NOT NULL REFERENCES novrsoc.cti_sources(key),
      ext_id     text NOT NULL,
      src        uuid NOT NULL REFERENCES novrsoc.cti_entities(id) ON DELETE CASCADE,
      dst        uuid NOT NULL REFERENCES novrsoc.cti_entities(id) ON DELETE CASCADE,
      rel        text NOT NULL CHECK (length(rel) BETWEEN 1 AND 60),
      UNIQUE (source_key, ext_id));
    CREATE INDEX cti_edges_src_idx ON novrsoc.cti_edges (src);
    CREATE INDEX cti_edges_dst_idx ON novrsoc.cti_edges (dst);

    CREATE TABLE novrsoc.cti_indicator_obs (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      indicator_id uuid NOT NULL REFERENCES novrsoc.cti_indicators(id) ON DELETE CASCADE,
      source_key   text NOT NULL REFERENCES novrsoc.cti_sources(key),
      category     text NOT NULL CHECK (category IN ('malicious_ip', 'phishing', 'c2', 'malware', 'blocklist', 'ioc')),
      observed_at  timestamptz,
      active       boolean NOT NULL DEFAULT true,
      entity_id    uuid REFERENCES novrsoc.cti_entities(id) ON DELETE SET NULL,
      context      jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(context) = 'object'),
      snapshot_member boolean NOT NULL DEFAULT false,
      last_seen_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (indicator_id, source_key, category));
    CREATE INDEX cti_indicator_obs_src_idx ON novrsoc.cti_indicator_obs (source_key, category, active);

    CREATE TABLE novrsoc.cti_attack_releases (
      id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      domain       text NOT NULL CHECK (domain IN ('enterprise', 'mobile', 'ics')),
      version      text NOT NULL CHECK (length(version) BETWEEN 1 AND 40),
      objects      integer NOT NULL DEFAULT 0,
      active       boolean NOT NULL DEFAULT false,
      activated_at timestamptz,
      UNIQUE (domain, version));
    CREATE UNIQUE INDEX cti_attack_one_active ON novrsoc.cti_attack_releases (domain) WHERE active;

    CREATE TABLE novrsoc.cti_alias_review (
      id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      alias      text NOT NULL CHECK (length(alias) BETWEEN 1 AND 300),
      entity_ids uuid[] NOT NULL,
      status     text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'kept_separate', 'merged')),
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (alias));

    CREATE TABLE novrsoc.cti_phish_submissions (
      id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id     uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      url        text NOT NULL CHECK (length(url) BETWEEN 1 AND 2000),
      host       text NOT NULL DEFAULT '' CHECK (length(host) <= 300),
      note       text NOT NULL DEFAULT '' CHECK (length(note) <= 1000),
      submitted_by text NOT NULL DEFAULT '' CHECK (length(submitted_by) <= 200),
      state      text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'confirmed_phishing', 'benign')),
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, url));
    ALTER TABLE novrsoc.cti_phish_submissions ENABLE ROW LEVEL SECURITY;
    CREATE POLICY cti_phish_submissions_tenant ON novrsoc.cti_phish_submissions FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());

    GRANT SELECT, INSERT, UPDATE ON novrsoc.cti_indicators, novrsoc.cti_entities, novrsoc.cti_edges, novrsoc.cti_indicator_obs, novrsoc.cti_attack_releases,
      novrsoc.cti_alias_review, novrsoc.cti_phish_submissions TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""DROP TABLE novrsoc.cti_phish_submissions, novrsoc.cti_alias_review, novrsoc.cti_attack_releases, novrsoc.cti_indicator_obs, novrsoc.cti_edges,
        novrsoc.cti_entities, novrsoc.cti_indicators;""")
