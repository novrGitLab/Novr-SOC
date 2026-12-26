"""Backend capability completion for the V3 frontend (NOT APPLIED).

* Report scheduling and delivery: `report_schedules` (recurrence, next run, failure counters), `report_recipients` (organization
  members only: a trigger refuses anyone without a membership of the schedule's organization), `report_deliveries` (one row per
  report, recipient and channel, with attempts, last error and next attempt: retry-safe and unique, so a retried job never
  delivers twice).
* `user_notification_prefs`: a person's own notification choices (row level security: only their own row).
* `posture_snapshots`: one row per organization and day, written by the jobs worker from the live assessment, so posture history is
  a record and never a reconstruction.
* `vlm_risk_runs` and `vlm_risk_history`: the controlled migration of stored findings to risk formula 2.0. A run is a dry run or an
  apply run, resumable by cursor, and every stored change keeps the previous score and priority so it can be restored.
* Indexes that the analytics queries need (cases by status and close time, alerts by severity and time, SOAR runs by state and time).

Revision ID: 0043_backend_completion
Revises: 0042_vlm_core
"""
from alembic import op

revision = "0043_backend_completion"
down_revision = "0042_vlm_core"
branch_labels = None
depends_on = None

TENANT = ["report_schedules", "report_recipients", "report_deliveries", "posture_snapshots", "vlm_risk_runs", "vlm_risk_history"]


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.report_schedules (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id        uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      name          text NOT NULL CHECK (length(name) BETWEEN 3 AND 120),
      report_type   text NOT NULL CHECK (report_type ~ '^[a-z_]{3,40}$'),
      period_days   integer NOT NULL CHECK (period_days BETWEEN 1 AND 366),
      format        text NOT NULL CHECK (format IN ('json', 'csv')),
      recurrence    text NOT NULL CHECK (recurrence IN ('daily', 'weekly', 'monthly')),
      next_run_at   timestamptz NOT NULL,
      enabled       boolean NOT NULL DEFAULT true,
      created_by    uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at    timestamptz NOT NULL DEFAULT now(),
      last_run_at   timestamptz,
      last_report_id uuid,
      last_status   text NOT NULL DEFAULT 'never' CHECK (last_status IN ('never', 'generated', 'failed')),
      last_error    text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
      consecutive_failures integer NOT NULL DEFAULT 0,
      UNIQUE (id, org_id)
    );
    CREATE INDEX report_schedules_due ON novrsoc.report_schedules (next_run_at) WHERE enabled;

    CREATE TABLE novrsoc.report_recipients (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      schedule_id uuid NOT NULL,
      user_id     uuid NOT NULL REFERENCES novrsoc.users(id) ON DELETE CASCADE,
      channel     text NOT NULL CHECK (channel IN ('email', 'in_app')),
      created_by  uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_at  timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (schedule_id, org_id) REFERENCES novrsoc.report_schedules (id, org_id) ON DELETE CASCADE,
      UNIQUE (schedule_id, user_id, channel)
    );

    CREATE FUNCTION novrsoc.report_recipient_member() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM novrsoc.memberships m WHERE m.user_id = NEW.user_id AND m.org_id = NEW.org_id) THEN
        RAISE EXCEPTION 'report recipient is not a member of the organization' USING ERRCODE = '23514';
      END IF;
      RETURN NEW;
    END $$;
    REVOKE ALL ON FUNCTION novrsoc.report_recipient_member() FROM PUBLIC;  -- a trigger function: never callable by the API role
    CREATE TRIGGER report_recipient_member BEFORE INSERT OR UPDATE ON novrsoc.report_recipients
      FOR EACH ROW EXECUTE FUNCTION novrsoc.report_recipient_member();

    CREATE TABLE novrsoc.report_deliveries (
      id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id          uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      schedule_id     uuid,
      report_id       uuid NOT NULL,
      recipient_user_id uuid NOT NULL REFERENCES novrsoc.users(id) ON DELETE CASCADE,
      channel         text NOT NULL CHECK (channel IN ('email', 'in_app')),
      status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'skipped')),
      attempts        integer NOT NULL DEFAULT 0,
      last_error      text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
      next_attempt_at timestamptz NOT NULL DEFAULT now(),
      created_at      timestamptz NOT NULL DEFAULT now(),
      delivered_at    timestamptz,
      FOREIGN KEY (report_id) REFERENCES novrsoc.report_requests (id) ON DELETE CASCADE,
      UNIQUE (report_id, recipient_user_id, channel)
    );
    CREATE INDEX report_deliveries_due ON novrsoc.report_deliveries (next_attempt_at) WHERE status = 'pending';
    CREATE INDEX report_deliveries_org ON novrsoc.report_deliveries (org_id, created_at DESC);

    CREATE TABLE novrsoc.user_notification_prefs (
      user_id       uuid PRIMARY KEY REFERENCES novrsoc.users(id) ON DELETE CASCADE,
      email_enabled boolean NOT NULL DEFAULT true,
      in_app_enabled boolean NOT NULL DEFAULT true,
      muted_kinds   text[] NOT NULL DEFAULT '{}',
      updated_at    timestamptz NOT NULL DEFAULT now()
    );
    ALTER TABLE novrsoc.user_notification_prefs ENABLE ROW LEVEL SECURITY;
    CREATE POLICY user_notification_prefs_own ON novrsoc.user_notification_prefs FOR ALL
      USING (user_id = novrsoc.app_user()) WITH CHECK (user_id = novrsoc.app_user());
    GRANT SELECT, INSERT, UPDATE ON novrsoc.user_notification_prefs TO novrsoc_app;

    CREATE TABLE novrsoc.posture_snapshots (
      org_id     uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      taken_on   date NOT NULL,
      score      integer CHECK (score BETWEEN 0 AND 100),
      state      text NOT NULL,
      coverage_percent integer NOT NULL CHECK (coverage_percent BETWEEN 0 AND 100),
      measures   jsonb NOT NULL DEFAULT '[]'::jsonb,
      gaps       integer NOT NULL DEFAULT 0,
      created_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (org_id, taken_on)
    );

    CREATE TABLE novrsoc.vlm_risk_runs (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      mode        text NOT NULL CHECK (mode IN ('dry_run', 'apply')),
      formula     text NOT NULL,
      state       text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'completed', 'failed', 'cancelled', 'restored')),
      cursor_id   uuid,
      batch_size  integer NOT NULL DEFAULT 500 CHECK (batch_size BETWEEN 50 AND 2000),
      scanned     integer NOT NULL DEFAULT 0,
      changed     integer NOT NULL DEFAULT 0,
      based_on    uuid,
      created_by  uuid REFERENCES novrsoc.users(id) ON DELETE SET NULL,
      created_label text NOT NULL DEFAULT '',
      created_at  timestamptz NOT NULL DEFAULT now(),
      finished_at timestamptz,
      note        text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
      UNIQUE (id, org_id)
    );
    CREATE UNIQUE INDEX vlm_risk_runs_one_running ON novrsoc.vlm_risk_runs (org_id) WHERE state = 'running';

    CREATE TABLE novrsoc.vlm_risk_history (
      id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      org_id      uuid NOT NULL REFERENCES novrsoc.organizations(id) ON DELETE CASCADE,
      run_id      uuid,
      finding_id  uuid NOT NULL,
      old_score   integer NOT NULL, old_priority text NOT NULL,
      new_score   integer NOT NULL, new_priority text NOT NULL,
      applied     boolean NOT NULL,
      restored_at timestamptz,
      recorded_at timestamptz NOT NULL DEFAULT now(),
      FOREIGN KEY (run_id, org_id) REFERENCES novrsoc.vlm_risk_runs (id, org_id) ON DELETE CASCADE
    );
    CREATE UNIQUE INDEX vlm_risk_history_run_finding ON novrsoc.vlm_risk_history (run_id, finding_id) WHERE run_id IS NOT NULL;
    CREATE INDEX vlm_risk_history_finding ON novrsoc.vlm_risk_history (org_id, finding_id, recorded_at DESC);

    -- Members of the active organization (ids, labels, role): recipients are chosen from this list and report delivery reads email addresses through it.
    CREATE FUNCTION novrsoc.org_members() RETURNS TABLE (user_id uuid, email citext, display_name text, role_key text)
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS
      $$ SELECT u.id, u.email, u.display_name, m.role_key FROM novrsoc.memberships m JOIN novrsoc.users u ON u.id = m.user_id
          WHERE m.org_id = novrsoc.app_org() AND u.status = 'active' ORDER BY u.email $$;
    REVOKE ALL ON FUNCTION novrsoc.org_members() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.org_members() TO novrsoc_app;
    -- A member's notification choices, readable by the jobs worker inside the organization (prefs rows are otherwise private to their owner).
    CREATE FUNCTION novrsoc.notification_pref(p_user uuid) RETURNS TABLE (email_enabled boolean, in_app_enabled boolean, muted_kinds text[])
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS
      $$ SELECT p.email_enabled, p.in_app_enabled, p.muted_kinds FROM novrsoc.user_notification_prefs p
          WHERE p.user_id = p_user AND EXISTS (SELECT 1 FROM novrsoc.memberships m WHERE m.user_id = p_user AND m.org_id = novrsoc.app_org()) $$;
    REVOKE ALL ON FUNCTION novrsoc.notification_pref(uuid) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.notification_pref(uuid) TO novrsoc_app;

    -- A person's own sessions. The sessions table has no policy for the app role, so these functions are the only way in, and each one is
    -- bound to the signed-in user (app_user()): a caller can list or revoke only their own sessions, never the current one by mistake.
    CREATE FUNCTION novrsoc.my_sessions(p_current bytea) RETURNS TABLE (id uuid, created_at timestamptz, expires_at timestamptz, is_current boolean)
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS
      $$ SELECT s.id, s.created_at, s.expires_at, (s.token_hash = p_current) FROM novrsoc.sessions s
          WHERE s.user_id = novrsoc.app_user() AND s.revoked_at IS NULL AND s.expires_at > now() ORDER BY s.created_at DESC LIMIT 100 $$;
    CREATE FUNCTION novrsoc.revoke_my_session(p_id uuid, p_current bytea) RETURNS integer
      LANGUAGE sql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS
      $$ WITH r AS (UPDATE novrsoc.sessions SET revoked_at = now() WHERE id = p_id AND user_id = novrsoc.app_user()
                      AND revoked_at IS NULL AND token_hash <> p_current RETURNING 1) SELECT count(*)::integer FROM r $$;
    CREATE FUNCTION novrsoc.revoke_my_other_sessions(p_current bytea) RETURNS integer
      LANGUAGE sql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS
      $$ WITH r AS (UPDATE novrsoc.sessions SET revoked_at = now() WHERE user_id = novrsoc.app_user()
                      AND revoked_at IS NULL AND token_hash <> p_current RETURNING 1) SELECT count(*)::integer FROM r $$;
    REVOKE ALL ON FUNCTION novrsoc.my_sessions(bytea), novrsoc.revoke_my_session(uuid, bytea), novrsoc.revoke_my_other_sessions(bytea) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.my_sessions(bytea), novrsoc.revoke_my_session(uuid, bytea), novrsoc.revoke_my_other_sessions(bytea) TO novrsoc_app;

    CREATE INDEX cases_org_status_closed ON novrsoc.cases (org_id, status, closed_at);
    CREATE INDEX alerts_org_severity_observed ON novrsoc.alerts (org_id, severity, observed_at DESC);
    CREATE INDEX soar_runs_org_state_created ON novrsoc.soar_runs (org_id, state, created_at DESC);
    CREATE INDEX report_requests_org_status ON novrsoc.report_requests (org_id, status, requested_at DESC);
    """)
    for t in TENANT:
        op.execute(f"""
        ALTER TABLE novrsoc.{t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_tenant ON novrsoc.{t} FOR ALL USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
        GRANT SELECT, INSERT, UPDATE ON novrsoc.{t} TO novrsoc_app;""")
    op.execute("GRANT DELETE ON novrsoc.report_recipients, novrsoc.report_schedules TO novrsoc_app;"
               "GRANT USAGE ON SEQUENCE novrsoc.vlm_risk_history_id_seq TO novrsoc_app;")


def downgrade() -> None:
    op.execute("""
    DROP INDEX IF EXISTS novrsoc.report_requests_org_status, novrsoc.soar_runs_org_state_created, novrsoc.alerts_org_severity_observed, novrsoc.cases_org_status_closed;
    DROP TABLE IF EXISTS novrsoc.vlm_risk_history, novrsoc.vlm_risk_runs, novrsoc.posture_snapshots, novrsoc.user_notification_prefs,
      novrsoc.report_deliveries, novrsoc.report_recipients, novrsoc.report_schedules;
    DROP FUNCTION IF EXISTS novrsoc.report_recipient_member();
    DROP FUNCTION IF EXISTS novrsoc.my_sessions(bytea);
    DROP FUNCTION IF EXISTS novrsoc.revoke_my_session(uuid, bytea);
    DROP FUNCTION IF EXISTS novrsoc.revoke_my_other_sessions(bytea);
    DROP FUNCTION IF EXISTS novrsoc.org_members();
    DROP FUNCTION IF EXISTS novrsoc.notification_pref(uuid);
    DROP TABLE IF EXISTS novrsoc.user_notification_prefs;
    """)
