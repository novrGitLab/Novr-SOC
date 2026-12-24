"""Unified vulnerability findings: per-source detection state, source-scoped resolution, cross-source grouping (NOT APPLIED).

`vms_findings` is the single canonical store. Every finding still belongs to exactly ONE source (wazuh_agent, vuln_openvas, ...), so
Wazuh and Greenbone stay independent observations with their own evidence and timestamps. What was missing is what each source says
NOW, and who may close a finding:

  detection_state      detected | not_detected | not_assessed   what the finding's OWN source reported at its last assessment
  not_detected_since   when that source first stopped reporting it
  missed_observations  consecutive successful assessments of the asset that did not report it
  last_assessed_at     last time the source successfully assessed the asset (a source that was not able to assess leaves it alone)
  resolution_basis     '' | source_reassessment | scan_verification | operator | risk_accepted | false_positive | legacy
  resolved_at          when it reached verified / risk_accepted / false_positive
  group_key            (asset or host) + first CVE (else dedupe key): findings of different sources for the SAME vulnerability on the
                       SAME asset share it, so counts and dashboards deduplicate while the per-source evidence rows are all kept.

A finding is never closed because ANOTHER source stopped reporting it: closing is source-scoped in the application (a Wazuh finding by
a successful Wazuh reassessment, a scanner finding by a scan that covered the host, anything by an operator).

Also adds the `false_positive` status, and copies the history of the retired NovrVMS endpoint agent (asset_vulnerabilities) into the
unified store as read-only history (source novrvms_agent, detection_state not_assessed). The original tables are NOT dropped.

Downgrade removes the new columns, trigger and copied rows; rows in status false_positive are first moved to risk_accepted.

Revision ID: 0035_unified_findings
Revises: 0034_identifier_conflicts
"""
from alembic import op

revision = "0035_unified_findings"
down_revision = "0034_identifier_conflicts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE novrsoc.vms_findings
      ADD COLUMN detection_state text NOT NULL DEFAULT 'detected' CHECK (detection_state IN ('detected', 'not_detected', 'not_assessed')),
      ADD COLUMN not_detected_since timestamptz,
      ADD COLUMN missed_observations integer NOT NULL DEFAULT 0 CHECK (missed_observations >= 0),
      ADD COLUMN last_assessed_at timestamptz,
      ADD COLUMN resolution_basis text NOT NULL DEFAULT '' CHECK (resolution_basis IN
          ('', 'source_reassessment', 'scan_verification', 'operator', 'risk_accepted', 'false_positive', 'legacy')),
      ADD COLUMN resolved_at timestamptz,
      ADD COLUMN group_key text NOT NULL DEFAULT '';

    ALTER TABLE novrsoc.vms_findings DROP CONSTRAINT vms_findings_status_check;
    ALTER TABLE novrsoc.vms_findings ADD CONSTRAINT vms_findings_status_check CHECK (status IN
      ('open', 'acknowledged', 'in_progress', 'fixed_pending_verification', 'verified', 'reopened', 'risk_accepted', 'false_positive'));

    ALTER TABLE novrsoc.vms_verification_requests DROP CONSTRAINT vms_verification_requests_status_check;
    ALTER TABLE novrsoc.vms_verification_requests ADD CONSTRAINT vms_verification_requests_status_check CHECK (status IN
      ('scan_requested', 'blocked_scanning_disabled', 'blocked_no_scope', 'verified', 'still_present', 'cancelled',
       'awaiting_reassessment', 'source_unavailable'));

    CREATE FUNCTION novrsoc.vms_findings_group_key() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      NEW.group_key := coalesce(NEW.asset_id::text, lower(NEW.host)) || '|' ||
                       CASE WHEN cardinality(NEW.cves) > 0 THEN NEW.cves[1] ELSE NEW.dedupe_key END;
      RETURN NEW;
    END $$;
    CREATE TRIGGER vms_findings_group_key BEFORE INSERT OR UPDATE OF asset_id, host, cves, dedupe_key ON novrsoc.vms_findings
      FOR EACH ROW EXECUTE FUNCTION novrsoc.vms_findings_group_key();
    UPDATE novrsoc.vms_findings SET group_key = coalesce(asset_id::text, lower(host)) || '|' ||
                       CASE WHEN cardinality(cves) > 0 THEN cves[1] ELSE dedupe_key END;
    CREATE INDEX vms_findings_group ON novrsoc.vms_findings (org_id, group_key);
    CREATE INDEX vms_findings_detection ON novrsoc.vms_findings (org_id, source, detection_state) WHERE status NOT IN ('verified', 'risk_accepted', 'false_positive');

    -- Already closed findings keep an honest basis.
    UPDATE novrsoc.vms_findings SET resolved_at = last_seen_at, resolution_basis = 'scan_verification' WHERE status = 'verified';
    UPDATE novrsoc.vms_findings SET resolved_at = last_seen_at, resolution_basis = 'risk_accepted' WHERE status = 'risk_accepted';

    -- History of the retired NovrVMS endpoint agent becomes read-only history in the unified store.
    INSERT INTO novrsoc.vms_findings (org_id, dedupe_key, host, check_id, title, severity, cvss, cves, status, priority, risk_score, source,
                                      first_seen_at, last_seen_at, asset_id, detection_state, resolution_basis, resolved_at)
    SELECT v.org_id, 'novrvms_agent:' || v.asset_id || ':' || v.cve_id || ':' || v.package_name,
           coalesce(host(a.primary_ip), a.display_name), v.cve_id,
           left(v.cve_id || ' in ' || v.package_name || ' ' || v.installed_version, 300), v.severity, v.cvss,
           CASE WHEN v.cve_id LIKE 'CVE-%' THEN ARRAY[v.cve_id] ELSE '{}'::text[] END,
           CASE v.status WHEN 'in_progress' THEN 'in_progress' WHEN 'verification_pending' THEN 'fixed_pending_verification'
                         WHEN 'remediated' THEN 'verified' WHEN 'accepted_risk' THEN 'risk_accepted' WHEN 'false_positive' THEN 'false_positive'
                         WHEN 'reopened' THEN 'reopened' ELSE 'open' END,
           v.priority, v.priority_score, 'novrvms_agent', v.first_detected_at, v.last_observed_at, v.asset_id,
           'not_assessed',
           CASE WHEN v.status IN ('remediated', 'accepted_risk', 'false_positive') THEN 'legacy' ELSE '' END,
           v.closed_at
    FROM novrsoc.asset_vulnerabilities v JOIN novrsoc.assets a ON a.id = v.asset_id
    ON CONFLICT (org_id, dedupe_key) DO NOTHING;
    """)


def downgrade() -> None:
    op.execute("""
    UPDATE novrsoc.vms_verification_requests SET status = 'cancelled' WHERE status IN ('awaiting_reassessment', 'source_unavailable');
    ALTER TABLE novrsoc.vms_verification_requests DROP CONSTRAINT vms_verification_requests_status_check;
    ALTER TABLE novrsoc.vms_verification_requests ADD CONSTRAINT vms_verification_requests_status_check CHECK (status IN
      ('scan_requested', 'blocked_scanning_disabled', 'blocked_no_scope', 'verified', 'still_present', 'cancelled'));
    DELETE FROM novrsoc.vms_findings WHERE source = 'novrvms_agent';
    UPDATE novrsoc.vms_findings SET status = 'risk_accepted' WHERE status = 'false_positive';
    DROP TRIGGER IF EXISTS vms_findings_group_key ON novrsoc.vms_findings;
    DROP FUNCTION IF EXISTS novrsoc.vms_findings_group_key();
    DROP INDEX IF EXISTS novrsoc.vms_findings_group;
    DROP INDEX IF EXISTS novrsoc.vms_findings_detection;
    ALTER TABLE novrsoc.vms_findings DROP CONSTRAINT vms_findings_status_check;
    ALTER TABLE novrsoc.vms_findings ADD CONSTRAINT vms_findings_status_check CHECK (status IN
      ('open', 'acknowledged', 'in_progress', 'fixed_pending_verification', 'verified', 'reopened', 'risk_accepted'));
    ALTER TABLE novrsoc.vms_findings
      DROP COLUMN group_key, DROP COLUMN resolved_at, DROP COLUMN resolution_basis, DROP COLUMN last_assessed_at,
      DROP COLUMN missed_observations, DROP COLUMN not_detected_since, DROP COLUMN detection_state;
    """)
