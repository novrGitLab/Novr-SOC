"""NovrVMS assessment reports: per-assessment outcome, coverage, warnings, inventory snapshot and finding snapshot (NOT APPLIED).

Additive. A report must survive later scans, so the facts of one assessment are stored WITH that assessment instead of being derived from
the mutable current inventory and current findings:

  novrvms_assessments.started_at / hostname / duration_ms   when collection began and how long it took
  novrvms_assessments.outcome        completed | completed_with_warnings | partial | failed | interrupted (NULL while queued or processing)
  novrvms_assessments.collection     what each collection step on the endpoint reported (ok, failed, skipped, unsupported)
  novrvms_assessments.coverage       what the server could and could not assess (inventory, advisory data, unsupported packages)
  novrvms_assessments.warnings/errors  human-readable, never containing credentials
  novrvms_assessments.inventory_delta  counts of added, changed and removed packages against the inventory before this assessment
  novrvms_assessments.findings_summary severity and status counts of the findings this assessment observed
  novrvms_assessments.previous_assessment  the processed assessment this one is compared with (NULL: comparison unavailable)
  novrvms_assessment_packages        the packages one assessment submitted (and removed), with their change since the previous inventory
  novrvms_assessment_findings        the findings one assessment observed or resolved, with new / continuing / resolved / reopened

Existing rows keep their data: processed rows become completed_with_warnings with a legacy warning (their coverage was not recorded, so
they are never presented as a verified clean scan); failed rows become failed.

Downgrade drops the two snapshot tables and the added columns (report history is lost).

Revision ID: 0033_novrvms_reports
Revises: 0032_novrvms
"""
from alembic import op

revision = "0033_novrvms_reports"
down_revision = "0032_novrvms"
branch_labels = None
depends_on = None

SNAPSHOT = ["novrvms_assessment_packages", "novrvms_assessment_findings"]


def upgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.novrvms_assessments
      ADD COLUMN started_at timestamptz,
      ADD COLUMN hostname text NOT NULL DEFAULT '' CHECK (length(hostname) <= 120),
      ADD COLUMN duration_ms integer CHECK (duration_ms >= 0),
      ADD COLUMN outcome text CHECK (outcome IN ('completed', 'completed_with_warnings', 'partial', 'failed', 'interrupted')),
      ADD COLUMN collection jsonb NOT NULL DEFAULT '{}'::jsonb,
      ADD COLUMN coverage jsonb NOT NULL DEFAULT '{}'::jsonb,
      ADD COLUMN warnings jsonb NOT NULL DEFAULT '[]'::jsonb,
      ADD COLUMN errors jsonb NOT NULL DEFAULT '[]'::jsonb,
      ADD COLUMN inventory_delta jsonb NOT NULL DEFAULT '{}'::jsonb,
      ADD COLUMN findings_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
      ADD COLUMN previous_assessment uuid;

    UPDATE novrsoc.novrvms_assessments SET outcome = 'completed_with_warnings',
      warnings = '[{"code": "legacy_assessment", "message": "Submitted before assessment reports existed: the collection steps and coverage were not recorded, so this is not a verified complete scan."}]'::jsonb
      WHERE state = 'processed' AND outcome IS NULL;
    UPDATE novrsoc.novrvms_assessments SET outcome = 'failed' WHERE state IN ('failed', 'rejected') AND outcome IS NULL;

    CREATE TABLE novrsoc.novrvms_assessment_packages (
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      assessment_pk uuid NOT NULL,
      ecosystem text NOT NULL CHECK (length(ecosystem) <= 20),
      name text NOT NULL CHECK (length(name) BETWEEN 1 AND 300),
      arch text NOT NULL DEFAULT '' CHECK (length(arch) <= 40),
      version text NOT NULL CHECK (length(version) <= 200),
      publisher text NOT NULL DEFAULT '' CHECK (length(publisher) <= 300),
      change text NOT NULL CHECK (change IN ('added', 'changed', 'unchanged', 'removed')),
      previous_version text NOT NULL DEFAULT '' CHECK (length(previous_version) <= 200),
      PRIMARY KEY (assessment_pk, ecosystem, name, arch, change),
      FOREIGN KEY (assessment_pk, org_id) REFERENCES novrsoc.novrvms_assessments (id, org_id) ON DELETE CASCADE);
    CREATE INDEX novrvms_assessment_packages_change ON novrsoc.novrvms_assessment_packages (assessment_pk, change);

    CREATE TABLE novrsoc.novrvms_assessment_findings (
      org_id uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      assessment_pk uuid NOT NULL,
      vulnerability_id uuid NOT NULL REFERENCES novrsoc.asset_vulnerabilities(id) ON DELETE CASCADE,
      change text NOT NULL CHECK (change IN ('new', 'continuing', 'resolved', 'reopened')),
      cve_id text NOT NULL,
      ecosystem text NOT NULL,
      package_name text NOT NULL,
      severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
      previous_severity text CHECK (previous_severity IN ('critical', 'high', 'medium', 'low', 'info')),
      installed_version text NOT NULL,
      previous_version text NOT NULL DEFAULT '',
      fixed_version text,
      confidence text NOT NULL DEFAULT '',
      status_after text NOT NULL,
      evidence text NOT NULL DEFAULT '' CHECK (length(evidence) <= 600),
      PRIMARY KEY (assessment_pk, vulnerability_id),
      FOREIGN KEY (assessment_pk, org_id) REFERENCES novrsoc.novrvms_assessments (id, org_id) ON DELETE CASCADE);
    CREATE INDEX novrvms_assessment_findings_vuln ON novrsoc.novrvms_assessment_findings (vulnerability_id);
    """)
    for t in SNAPSHOT:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
        GRANT SELECT, INSERT, DELETE ON novrsoc.{t} TO novrsoc_app;""")


def downgrade() -> None:
    op.execute("""
    DROP TABLE IF EXISTS novrsoc.novrvms_assessment_findings, novrsoc.novrvms_assessment_packages;
    ALTER TABLE novrsoc.novrvms_assessments
      DROP COLUMN IF EXISTS previous_assessment, DROP COLUMN IF EXISTS findings_summary, DROP COLUMN IF EXISTS inventory_delta,
      DROP COLUMN IF EXISTS errors, DROP COLUMN IF EXISTS warnings, DROP COLUMN IF EXISTS coverage, DROP COLUMN IF EXISTS collection,
      DROP COLUMN IF EXISTS outcome, DROP COLUMN IF EXISTS duration_ms, DROP COLUMN IF EXISTS hostname, DROP COLUMN IF EXISTS started_at;
    """)
