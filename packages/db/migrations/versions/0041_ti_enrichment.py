"""Threat intelligence: submitted vs confirmed indicators, per-organization enrichment consent, enrichment outcomes (NOT APPLIED).

* `ti_indicators.verification`: `confirmed` (every existing row stays confirmed) | `submitted` (an analyst's or a Wazuh sighting,
  unverified) | `rejected`. A submitted indicator still matches alerts but its confidence is capped (never `high`); a rejected
  one never matches. `origin` records how it arrived (feed / manual / wazuh_sighting / enrichment). Each row already belongs
  to one organization, has a source, a confidence and an expiry (`valid_until`).
* `ti_enrichment_consent`: an external reputation lookup SENDS an observable to a third party, so each provider is OFF for an
  organization until a manager records consent (with a note). Credentials live in files on the host, never in the database.
* `ti_enrichment_results`: every lookup's OUTCOME (hit / no_hit / timeout / unavailable / rate_limited), verdict, and the
  bounded provider answer, with an expiry so a repeated lookup is served from the record instead of calling the provider again.

Downgrade drops the two tables and the columns (submitted indicators then look confirmed; rejected ones are deleted).

Revision ID: 0041_ti_enrichment
Revises: 0040_brand_protection_lifecycle
"""
from alembic import op

revision = "0041_ti_enrichment"
down_revision = "0040_brand_protection_lifecycle"
branch_labels = None
depends_on = None

PROVIDERS = "'abuseipdb', 'virustotal', 'greynoise', 'urlhaus', 'threatfox', 'ripestat'"


def upgrade() -> None:
    op.execute(f"""
    ALTER TABLE novrsoc.ti_indicators
      ADD COLUMN verification text NOT NULL DEFAULT 'confirmed' CHECK (verification IN ('confirmed', 'submitted', 'rejected')),
      ADD COLUMN origin text NOT NULL DEFAULT 'feed' CHECK (origin IN ('feed', 'manual', 'wazuh_sighting', 'enrichment')),
      ADD COLUMN verified_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      ADD COLUMN verified_at timestamptz,
      ADD COLUMN verification_note text NOT NULL DEFAULT '' CHECK (length(verification_note) <= 1000);
    UPDATE novrsoc.ti_indicators SET origin = 'manual' WHERE source IN ('manual', 'upload');

    CREATE TABLE novrsoc.ti_enrichment_consent (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      provider    text NOT NULL CHECK (provider IN ({PROVIDERS})),
      enabled     boolean NOT NULL DEFAULT false,
      consent_note text NOT NULL DEFAULT '' CHECK (length(consent_note) <= 1000),
      decided_by  uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      decided_at  timestamptz NOT NULL DEFAULT now(),
      UNIQUE (org_id, provider),
      CHECK (NOT enabled OR length(consent_note) >= 10));

    CREATE TABLE novrsoc.ti_enrichment_results (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      observable_type  text NOT NULL CHECK (observable_type IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256')),
      observable_value text NOT NULL CHECK (length(observable_value) BETWEEN 1 AND 2048),
      provider    text NOT NULL CHECK (provider IN ({PROVIDERS})),
      outcome     text NOT NULL CHECK (outcome IN ('hit', 'no_hit', 'timeout', 'unavailable', 'rate_limited')),
      verdict     text NOT NULL DEFAULT 'unknown' CHECK (verdict IN ('malicious', 'suspicious', 'benign', 'unknown')),
      score       integer CHECK (score IS NULL OR score BETWEEN 0 AND 100),
      detail      jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(detail) = 'object' AND pg_column_size(detail) <= 8192),
      requested_by uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      observed_at timestamptz NOT NULL DEFAULT now(),
      expires_at  timestamptz NOT NULL);
    CREATE INDEX ti_enrichment_lookup ON novrsoc.ti_enrichment_results (org_id, observable_type, observable_value, provider, observed_at DESC);

    ALTER TABLE novrsoc.ti_enrichment_consent ENABLE ROW LEVEL SECURITY;
    ALTER TABLE novrsoc.ti_enrichment_results ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ti_enrichment_consent_tenant ON novrsoc.ti_enrichment_consent FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    CREATE POLICY ti_enrichment_results_tenant ON novrsoc.ti_enrichment_results FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.ti_enrichment_consent TO novrsoc_app;
    GRANT SELECT, INSERT ON novrsoc.ti_enrichment_results TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""
    DROP TABLE novrsoc.ti_enrichment_results;
    DROP TABLE novrsoc.ti_enrichment_consent;
    DELETE FROM novrsoc.ti_indicators WHERE verification = 'rejected';
    ALTER TABLE novrsoc.ti_indicators DROP COLUMN verification_note, DROP COLUMN verified_at, DROP COLUMN verified_by,
      DROP COLUMN origin, DROP COLUMN verification;
    """)
