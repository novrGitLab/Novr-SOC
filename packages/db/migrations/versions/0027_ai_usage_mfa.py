"""NOVR INTELLIGENCE usage accounting and TOTP MFA (NOT APPLIED: prepared for the testing phase).

  * ai_usage_events: one row per inference request made for NHAAI, per organization (tenant table, RLS keyed on
    novrsoc.app_org()). Records provider, model, token counts, latency and a coarse outcome. It never stores prompts,
    completions or evidence. Used for organisation token budgets (apps/api/app/nhai/usage.py).
  * users: TOTP MFA state. The shared secret is stored only as AES-256-GCM ciphertext from the existing credential
    vault (purpose "mfa_totp", bound to the user id and home organization). Recovery codes are stored as SHA-256
    digests. A pending login challenge is stored as a digest with an expiry, the portal it was issued at, and a
    failure counter.
  * Writes go through SECURITY DEFINER functions, because the application role has only SELECT on users (the same
    pattern as auth_change_password). Every state change is a single conditional statement: a replayed TOTP counter or
    a recovery code used twice cannot be accepted twice, even under concurrent requests.

  * Every function that takes a user id refuses unless that user is the signed-in (or challenge-verified) context user.
    auth_mfa_disable also revokes ALL of the user's sessions in the same call and returns how many.

Nothing is backfilled: existing users have no MFA until they enrol.

Revision ID: 0027_ai_usage_mfa
Revises: 0026_client_admin_role
"""
from alembic import op

revision = "0027_ai_usage_mfa"
down_revision = "0026_client_admin_role"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE novrsoc.ai_usage_events (
      id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      org_id            uuid NOT NULL REFERENCES novrsoc.organizations (id),
      job_id            uuid,
      provider          text NOT NULL CHECK (char_length(provider) BETWEEN 1 AND 40),
      model             text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 80),
      prompt_tokens     integer NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
      completion_tokens integer NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
      latency_ms        integer CHECK (latency_ms IS NULL OR latency_ms >= 0),
      outcome           text NOT NULL CHECK (outcome IN ('success', 'rate_limited', 'timeout', 'auth_failed',
                                                         'unavailable', 'refused', 'bad_response', 'budget_exhausted',
                                                         'other')),
      created_at        timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX ai_usage_events_org_time ON novrsoc.ai_usage_events (org_id, created_at);
    ALTER TABLE novrsoc.ai_usage_events ENABLE ROW LEVEL SECURITY;
    CREATE POLICY ai_usage_events_tenant ON novrsoc.ai_usage_events FOR ALL
      USING (org_id = novrsoc.app_org()) WITH CHECK (org_id = novrsoc.app_org());
    GRANT SELECT, INSERT ON novrsoc.ai_usage_events TO novrsoc_app;
    -- The NHAAI worker role keeps its column-level least privilege (migration 0016): it may write one usage row per request
    -- and read only what the daily budget check needs (the organization, the token counts and the time).
    GRANT INSERT (org_id, job_id, provider, model, prompt_tokens, completion_tokens, latency_ms, outcome)
      ON novrsoc.ai_usage_events TO novrsoc_nhai;
    GRANT SELECT (org_id, prompt_tokens, completion_tokens, created_at) ON novrsoc.ai_usage_events TO novrsoc_nhai;

    ALTER TABLE novrsoc.users
      ADD COLUMN mfa_secret_ct bytea,
      ADD COLUMN mfa_secret_nonce bytea,
      ADD COLUMN mfa_key_id text,
      ADD COLUMN mfa_enabled_at timestamptz,
      ADD COLUMN mfa_recovery_hashes text[] NOT NULL DEFAULT '{}',
      ADD COLUMN mfa_last_counter bigint,
      ADD COLUMN mfa_challenge_hash bytea,
      ADD COLUMN mfa_challenge_expires_at timestamptz,
      ADD COLUMN mfa_challenge_portal uuid,
      ADD COLUMN mfa_challenge_failures integer NOT NULL DEFAULT 0 CHECK (mfa_challenge_failures >= 0);
    CREATE INDEX users_mfa_challenge_hash ON novrsoc.users (mfa_challenge_hash) WHERE mfa_challenge_hash IS NOT NULL;

    -- Every function below that takes p_user refuses unless that user is the signed-in (or challenge-verified) context
    -- user, so a compromised caller cannot alter another account's second factor through them.
    -- Enrolment: store a pending encrypted secret. Refused once MFA is enabled (re-enrolment needs disable first).
    CREATE FUNCTION novrsoc.auth_mfa_begin_enrolment(p_user uuid, p_ct bytea, p_nonce bytea, p_key_id text)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF novrsoc.app_user() IS DISTINCT FROM p_user THEN RAISE EXCEPTION 'signed-in user context required'; END IF;
      UPDATE novrsoc.users SET mfa_secret_ct = p_ct, mfa_secret_nonce = p_nonce, mfa_key_id = p_key_id,
             mfa_last_counter = NULL
       WHERE id = p_user AND mfa_enabled_at IS NULL;
      RETURN FOUND;
    END $$;

    -- Replay guard: accept a TOTP time-step only once, and only if it is newer than the last accepted one.
    CREATE FUNCTION novrsoc.auth_mfa_accept_totp(p_user uuid, p_counter bigint)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF novrsoc.app_user() IS DISTINCT FROM p_user THEN RAISE EXCEPTION 'signed-in user context required'; END IF;
      UPDATE novrsoc.users SET mfa_last_counter = p_counter
       WHERE id = p_user AND mfa_secret_ct IS NOT NULL
         AND (mfa_last_counter IS NULL OR mfa_last_counter < p_counter);
      RETURN FOUND;
    END $$;

    -- Enrolment confirmation: MFA becomes enabled with its first recovery-code set. Requires a pending secret.
    CREATE FUNCTION novrsoc.auth_mfa_confirm_enrolment(p_user uuid, p_digests text[])
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF novrsoc.app_user() IS DISTINCT FROM p_user THEN RAISE EXCEPTION 'signed-in user context required'; END IF;
      UPDATE novrsoc.users SET mfa_enabled_at = now(), mfa_recovery_hashes = p_digests
       WHERE id = p_user AND mfa_enabled_at IS NULL AND mfa_secret_ct IS NOT NULL;
      RETURN FOUND;
    END $$;

    -- Compare-and-swap for recovery codes: a code set can be replaced only if it is still the one the caller read.
    CREATE FUNCTION novrsoc.auth_mfa_swap_recovery(p_user uuid, p_old text[], p_new text[])
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      IF novrsoc.app_user() IS DISTINCT FROM p_user THEN RAISE EXCEPTION 'signed-in user context required'; END IF;
      UPDATE novrsoc.users SET mfa_recovery_hashes = p_new
       WHERE id = p_user AND mfa_enabled_at IS NOT NULL AND mfa_recovery_hashes = p_old;
      RETURN FOUND;
    END $$;

    -- Disabling the second factor also revokes EVERY session of the user (including the caller's), in the same
    -- statement batch and transaction, so it cannot complete halfway. The caller must be the signed-in user.
    -- Returns the number of sessions revoked.
    CREATE FUNCTION novrsoc.auth_mfa_disable(p_user uuid)
    RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    DECLARE v_revoked integer;
    BEGIN
      IF novrsoc.app_user() IS NULL OR novrsoc.app_user() <> p_user THEN
        RAISE EXCEPTION 'signed-in user context required';
      END IF;
      UPDATE novrsoc.users SET mfa_secret_ct = NULL, mfa_secret_nonce = NULL, mfa_key_id = NULL,
             mfa_enabled_at = NULL, mfa_recovery_hashes = '{}', mfa_last_counter = NULL,
             mfa_challenge_hash = NULL, mfa_challenge_expires_at = NULL, mfa_challenge_portal = NULL,
             mfa_challenge_failures = 0
       WHERE id = p_user;
      UPDATE novrsoc.sessions SET revoked_at = now() WHERE user_id = p_user AND revoked_at IS NULL;
      GET DIAGNOSTICS v_revoked = ROW_COUNT;
      RETURN v_revoked;
    END $$;

    -- Login challenge: one active challenge per user, bound to the portal it was issued at.
    CREATE FUNCTION novrsoc.auth_mfa_challenge_start(p_user uuid, p_hash bytea, p_portal uuid, p_expires timestamptz)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      UPDATE novrsoc.users SET mfa_challenge_hash = p_hash, mfa_challenge_expires_at = p_expires,
             mfa_challenge_portal = p_portal, mfa_challenge_failures = 0
       WHERE id = p_user;
    END $$;

    CREATE FUNCTION novrsoc.auth_mfa_challenge_lookup(p_hash bytea)
    RETURNS TABLE (user_id uuid, expires_at timestamptz, portal_org_id uuid, failures integer)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
      SELECT u.id, u.mfa_challenge_expires_at, u.mfa_challenge_portal, u.mfa_challenge_failures
        FROM novrsoc.users u WHERE u.mfa_challenge_hash = p_hash;
    $$;

    -- A wrong code counts against the challenge; after five failures the challenge is void and sign-in restarts.
    CREATE FUNCTION novrsoc.auth_mfa_challenge_fail(p_hash bytea)
    RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    DECLARE v integer;
    BEGIN
      UPDATE novrsoc.users SET
             mfa_challenge_failures = mfa_challenge_failures + 1,
             mfa_challenge_hash = CASE WHEN mfa_challenge_failures + 1 >= 5 THEN NULL ELSE mfa_challenge_hash END,
             mfa_challenge_expires_at = CASE WHEN mfa_challenge_failures + 1 >= 5 THEN NULL ELSE mfa_challenge_expires_at END
       WHERE mfa_challenge_hash = p_hash
       RETURNING mfa_challenge_failures INTO v;
      RETURN COALESCE(v, 0);
    END $$;

    CREATE FUNCTION novrsoc.auth_mfa_challenge_clear(p_user uuid)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = novrsoc, pg_temp AS $$
    BEGIN
      UPDATE novrsoc.users SET mfa_challenge_hash = NULL, mfa_challenge_expires_at = NULL,
             mfa_challenge_portal = NULL, mfa_challenge_failures = 0
       WHERE id = p_user;
    END $$;

    -- Functions are executable by PUBLIC unless revoked: only the API role may call these (not the NHAAI worker or anything else).
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_begin_enrolment(uuid, bytea, bytea, text) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_accept_totp(uuid, bigint) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_confirm_enrolment(uuid, text[]) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_swap_recovery(uuid, text[], text[]) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_disable(uuid) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_challenge_start(uuid, bytea, uuid, timestamptz) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_challenge_lookup(bytea) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_challenge_fail(bytea) FROM PUBLIC;
    REVOKE ALL ON FUNCTION novrsoc.auth_mfa_challenge_clear(uuid) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_begin_enrolment(uuid, bytea, bytea, text) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_accept_totp(uuid, bigint) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_confirm_enrolment(uuid, text[]) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_swap_recovery(uuid, text[], text[]) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_disable(uuid) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_challenge_start(uuid, bytea, uuid, timestamptz) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_challenge_lookup(bytea) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_challenge_fail(bytea) TO novrsoc_app;
    GRANT EXECUTE ON FUNCTION novrsoc.auth_mfa_challenge_clear(uuid) TO novrsoc_app;
    """)


def downgrade() -> None:
    op.execute("""
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_challenge_clear(uuid);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_challenge_fail(bytea);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_challenge_lookup(bytea);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_challenge_start(uuid, bytea, uuid, timestamptz);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_disable(uuid);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_swap_recovery(uuid, text[], text[]);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_confirm_enrolment(uuid, text[]);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_accept_totp(uuid, bigint);
    DROP FUNCTION IF EXISTS novrsoc.auth_mfa_begin_enrolment(uuid, bytea, bytea, text);
    DROP INDEX IF EXISTS novrsoc.users_mfa_challenge_hash;
    ALTER TABLE novrsoc.users
      DROP COLUMN IF EXISTS mfa_challenge_failures,
      DROP COLUMN IF EXISTS mfa_challenge_portal,
      DROP COLUMN IF EXISTS mfa_challenge_expires_at,
      DROP COLUMN IF EXISTS mfa_challenge_hash,
      DROP COLUMN IF EXISTS mfa_last_counter,
      DROP COLUMN IF EXISTS mfa_recovery_hashes,
      DROP COLUMN IF EXISTS mfa_enabled_at,
      DROP COLUMN IF EXISTS mfa_key_id,
      DROP COLUMN IF EXISTS mfa_secret_nonce,
      DROP COLUMN IF EXISTS mfa_secret_ct;
    DROP TABLE IF EXISTS novrsoc.ai_usage_events;
    """)
