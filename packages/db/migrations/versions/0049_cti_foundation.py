"""CTI foundation: public intelligence sources, runs, revisions, CVE records and the published change log.

Public intelligence is GLOBAL (no org_id, no row level security): it is public data every organization may read through the API. Tenant data
never enters these tables. Tenant-scoped CTI records (exposure, watchlists, advisories, cases) arrive in later migrations under row level security.

* `cti_sources`: the six public sources. Seeded DISABLED. `rights` defaults to `denied` (unknown rights are denied); only CVE Program and NVD are
  seeded `permitted`, with their attribution. Enabling a source is a separate, deliberate action.
* `cti_runs`: one row per ingestion run (policy version, cursor before/after, counts, outcome). At most ONE running run per source (partial unique index).
* `cti_revisions`: one row per (source, external id, content digest): replaying a batch changes nothing.
* `cti_cves`: one canonical row per CVE id. `cti_cve_sources`: what each source said (CVSS per version, weaknesses, references, timestamps) so
  disagreement is kept, never overwritten. `cti_cve_affected`: vendor/product/version applicability per source, `known` says whether the match is complete.
* `cti_changes`: the published change log (new vs modified, changed fields), fed in the same transaction as the update.
* `cti_quarantine`: records a run could not parse, kept for replay after a fix.
Additive. Reversible.

Revision ID: 0049_cti_foundation
Revises: 0048_remove_range_approval
"""
from alembic import op

revision = "0049_cti_foundation"
down_revision = "0048_remove_range_approval"
branch_labels = None
depends_on = None

SOURCES = [
    ("cve_program", "CVE Program", "https://github.com/CVEProject/cvelistV5", 15, "permitted",
     "CVE Records are copyright The MITRE Corporation, used under the CVE Terms of Use (https://www.cve.org/Legal/TermsOfUse).",
     "{cve_id,state,descriptions,affected,references,dates}"),
    ("nvd", "NVD", "https://nvd.nist.gov/developers/vulnerabilities", 120, "permitted",
     "This product uses the NVD API but is not endorsed or certified by the NVD.",
     "{cve_id,cvss,weaknesses,configurations,kev,references,dates}"),
    ("mitre_attack", "MITRE ATT&CK", "https://github.com/mitre-attack/attack-stix-data", 1440, "denied",
     "ATT&CK is a trademark of The MITRE Corporation; used under the ATT&CK Terms of Use.", "{}"),
    ("infoblox", "Infoblox", "https://github.com/infobloxopen/threat-intelligence", 360, "denied",
     "Creative Commons Attribution 4.0: credit the source, link the licence and describe modifications.", "{}"),
    ("invictus_ir", "Invictus IR", "https://github.com/invictus-ir/IOCs", 720, "denied",
     "Creative Commons Attribution 4.0: credit the source, link the licence and describe modifications.", "{}"),
    ("carpathian", "Carpathian", "https://carpathian.ai/threat-intelligence", 60, "denied", "Rights not yet reviewed.", "{}"),
]


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.cti_sources (
      key                   text PRIMARY KEY CHECK (key ~ '^[a-z0-9_]{2,40}$'),
      title                 text NOT NULL CHECK (length(title) BETWEEN 2 AND 120),
      url                   text NOT NULL CHECK (url ~ '^https://'),
      poll_interval_minutes integer NOT NULL CHECK (poll_interval_minutes BETWEEN 1 AND 10080),
      enabled               boolean NOT NULL DEFAULT false,
      rights                text NOT NULL DEFAULT 'denied' CHECK (rights IN ('denied', 'permitted')),
      permitted_fields      text[] NOT NULL DEFAULT '{}',
      display_allowed       boolean NOT NULL DEFAULT false,
      export_allowed        boolean NOT NULL DEFAULT false,
      attribution           text NOT NULL DEFAULT '' CHECK (length(attribution) <= 600),
      agreement_version     text NOT NULL DEFAULT '' CHECK (length(agreement_version) <= 40),
      next_review_at        date,
      policy_version        integer NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
      cursor                jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(cursor) = 'object'),
      last_attempt_at       timestamptz,
      last_success_at       timestamptz,
      last_upstream_change_at timestamptz,
      next_run_at           timestamptz,
      consecutive_failures  integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
      last_error_code       text CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z0-9_]{2,40}$'),
      last_error            text NOT NULL DEFAULT '' CHECK (length(last_error) <= 300),
      updated_at            timestamptz NOT NULL DEFAULT now());

    CREATE TABLE novrsoc.cti_runs (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      source_key     text NOT NULL REFERENCES novrsoc.cti_sources(key),
      policy_version integer NOT NULL,
      status         text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'succeeded', 'unchanged', 'failed')),
      started_at     timestamptz NOT NULL DEFAULT now(),
      finished_at    timestamptz,
      cursor_before  jsonb NOT NULL DEFAULT '{}'::jsonb,
      cursor_after   jsonb,
      accepted       integer NOT NULL DEFAULT 0 CHECK (accepted >= 0),
      rejected       integer NOT NULL DEFAULT 0 CHECK (rejected >= 0),
      updated        integer NOT NULL DEFAULT 0 CHECK (updated >= 0),
      error_code     text CHECK (error_code IS NULL OR error_code ~ '^[a-z0-9_]{2,40}$'),
      error          text NOT NULL DEFAULT '' CHECK (length(error) <= 300));
    CREATE UNIQUE INDEX cti_runs_one_running ON novrsoc.cti_runs (source_key) WHERE status = 'running';
    CREATE INDEX cti_runs_recent ON novrsoc.cti_runs (source_key, started_at DESC);

    CREATE TABLE novrsoc.cti_revisions (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      source_key  text NOT NULL REFERENCES novrsoc.cti_sources(key),
      external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
      digest      text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
      run_id      uuid REFERENCES novrsoc.cti_runs(id) ON DELETE SET NULL,
      source_modified_at timestamptz,
      observed_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (source_key, external_id, digest));

    CREATE TABLE novrsoc.cti_cves (
      cve_id       text PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
      state        text NOT NULL DEFAULT 'published' CHECK (state IN ('published', 'rejected')),
      title        text NOT NULL DEFAULT '' CHECK (length(title) <= 500),
      description  text NOT NULL DEFAULT '' CHECK (length(description) <= 20000),
      published_at timestamptz,
      modified_at  timestamptz,
      kev          boolean NOT NULL DEFAULT false,
      kev_added    date,
      kev_due      date,
      kev_action   text NOT NULL DEFAULT '' CHECK (length(kev_action) <= 1000),
      kev_source   text NOT NULL DEFAULT '' CHECK (length(kev_source) <= 40),
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      updated_at   timestamptz NOT NULL DEFAULT now(),
      CHECK (kev OR (kev_added IS NULL AND kev_due IS NULL)));
    CREATE INDEX cti_cves_modified ON novrsoc.cti_cves (modified_at DESC NULLS LAST, cve_id);
    CREATE INDEX cti_cves_kev ON novrsoc.cti_cves (kev_added DESC, cve_id) WHERE kev;

    CREATE TABLE novrsoc.cti_cve_sources (
      cve_id      text NOT NULL REFERENCES novrsoc.cti_cves(cve_id) ON DELETE CASCADE,
      source_key  text NOT NULL REFERENCES novrsoc.cti_sources(key),
      cvss        jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(cvss) = 'array'),
      weaknesses  text[] NOT NULL DEFAULT '{}',
      refs        jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(refs) = 'array'),
      source_published_at timestamptz,
      source_modified_at  timestamptz,
      revision_id uuid REFERENCES novrsoc.cti_revisions(id) ON DELETE SET NULL,
      updated_at  timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (cve_id, source_key));

    CREATE TABLE novrsoc.cti_cve_affected (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      cve_id      text NOT NULL REFERENCES novrsoc.cti_cves(cve_id) ON DELETE CASCADE,
      source_key  text NOT NULL REFERENCES novrsoc.cti_sources(key),
      vendor      text NOT NULL CHECK (length(vendor) BETWEEN 1 AND 200),
      product     text NOT NULL CHECK (length(product) BETWEEN 1 AND 200),
      cpe         text NOT NULL DEFAULT '' CHECK (length(cpe) <= 400),
      version_start text NOT NULL DEFAULT '',
      version_end   text NOT NULL DEFAULT '',
      version_exact text NOT NULL DEFAULT '',
      status      text NOT NULL DEFAULT 'affected' CHECK (status IN ('affected', 'unaffected', 'unknown')),
      complete    boolean NOT NULL DEFAULT false);
    CREATE INDEX cti_affected_cve ON novrsoc.cti_cve_affected (cve_id, source_key);
    CREATE INDEX cti_affected_vendor ON novrsoc.cti_cve_affected (lower(vendor), lower(product));

    CREATE TABLE novrsoc.cti_changes (
      id          bigserial PRIMARY KEY,
      source_key  text NOT NULL REFERENCES novrsoc.cti_sources(key),
      entity_type text NOT NULL CHECK (entity_type IN ('cve')),
      entity_id   text NOT NULL,
      kind        text NOT NULL CHECK (kind IN ('new', 'modified', 'rejected')),
      changed_fields text[] NOT NULL DEFAULT '{}',
      revision_id uuid REFERENCES novrsoc.cti_revisions(id) ON DELETE SET NULL,
      at          timestamptz NOT NULL DEFAULT now());
    CREATE INDEX cti_changes_recent ON novrsoc.cti_changes (at DESC, id DESC);

    CREATE TABLE novrsoc.cti_quarantine (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      source_key  text NOT NULL REFERENCES novrsoc.cti_sources(key),
      external_id text NOT NULL DEFAULT '',
      reason      text NOT NULL CHECK (length(reason) <= 300),
      payload     jsonb NOT NULL DEFAULT '{}'::jsonb,
      run_id      uuid REFERENCES novrsoc.cti_runs(id) ON DELETE SET NULL,
      created_at  timestamptz NOT NULL DEFAULT now(),
      replayed_at timestamptz);

    GRANT SELECT, INSERT, UPDATE ON novrsoc.cti_sources, novrsoc.cti_runs, novrsoc.cti_revisions, novrsoc.cti_cves, novrsoc.cti_cve_sources,
          novrsoc.cti_cve_affected, novrsoc.cti_changes, novrsoc.cti_quarantine TO novrsoc_app;
    GRANT DELETE ON novrsoc.cti_cve_affected TO novrsoc_app;
    GRANT USAGE ON SEQUENCE novrsoc.cti_changes_id_seq TO novrsoc_app;
    """)
    for key, title, url, mins, rights, attribution, fields in SOURCES:
        op.execute(f"""INSERT INTO novrsoc.cti_sources (key, title, url, poll_interval_minutes, rights, permitted_fields, display_allowed, export_allowed, attribution, agreement_version)
                       VALUES ('{key}', '{title.replace("'", "''")}', '{url}', {mins}, '{rights}', '{fields}', {'true' if rights == 'permitted' else 'false'},
                               {'true' if rights == 'permitted' else 'false'}, '{attribution.replace("'", "''")}', '{'v1' if rights == 'permitted' else ''}')""")


def downgrade() -> None:
    op.execute("""
    DROP TABLE novrsoc.cti_quarantine, novrsoc.cti_changes, novrsoc.cti_cve_affected, novrsoc.cti_cve_sources, novrsoc.cti_cves,
               novrsoc.cti_revisions, novrsoc.cti_runs, novrsoc.cti_sources;
    """)
