-- Replace browser-visible UUID MFA challenges with a 256-bit one-time
-- pre-auth carrier. PostgreSQL stores only the SHA-256 carrier digest plus a
-- digest of an independent 256-bit client-binding secret; the UUID remains an
-- internal relation.

BEGIN;

DO $bootstrap_auth_capability$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_auth'
    ) THEN
        CREATE ROLE w2cpay_auth
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
            NOBYPASSRLS NOINHERIT;
    END IF;
END
$bootstrap_auth_capability$;

ALTER ROLE w2cpay_auth
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_auth RESET ALL;
ALTER ROLE w2cpay_auth SET search_path = pg_catalog, auth;

-- A pre-created capability role is normalized before it receives any
-- privilege. Remove every inbound and outbound membership, including grants
-- made by a different grantor, so a stale cluster role cannot become an
-- escalation bridge for the dedicated auth LOGIN.
DO $remove_auth_membership$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT
            granted.rolname AS granted_role,
            member.rolname AS member_role,
            grantor.rolname AS grantor_role
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = am.grantor
        WHERE granted.rolname = 'w2cpay_auth'
           OR member.rolname = 'w2cpay_auth'
           OR grantor.rolname = 'w2cpay_auth'
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members AS am
            JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
            JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
            JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = am.grantor
            WHERE granted.rolname = membership.granted_role
              AND member.rolname = membership.member_role
              AND grantor.rolname = membership.grantor_role
        ) THEN
            EXECUTE format(
                'REVOKE %I FROM %I GRANTED BY %I CASCADE',
                membership.granted_role,
                membership.member_role,
                membership.grantor_role
            );
        END IF;
    END LOOP;
END
$remove_auth_membership$;

-- Ownership and direct ACLs cannot be normalized without risking unrelated
-- cluster objects. Refuse the migration if a pre-created role has either.
DO $assert_clean_auth_capability$
DECLARE
    v_auth_role_oid oid;
BEGIN
    SELECT oid
    INTO v_auth_role_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_auth';

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.refobjid = v_auth_role_oid
    ) THEN
        RAISE EXCEPTION
            'pre-existing w2cpay_auth role has a residual shared dependency';
    END IF;
END
$assert_clean_auth_capability$;

SET ROLE w2cpay_table_owner;

-- PostgreSQL's built-in function default grants EXECUTE to PUBLIC. A
-- schema-scoped ALTER DEFAULT PRIVILEGES does not override that global
-- default, so harden both function-owning roles globally.
ALTER DEFAULT PRIVILEGES
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER TABLE auth.mfa_challenges
    ADD COLUMN preauth_token_hash bytea,
    ADD COLUMN client_binding_hash bytea;

ALTER TABLE auth.mfa_challenges
    ADD CONSTRAINT ck_mfa_challenges_preauth_hash_pair CHECK (
        (
            preauth_token_hash IS NULL
            AND client_binding_hash IS NULL
        )
        OR (
            preauth_token_hash IS NOT NULL
            AND client_binding_hash IS NOT NULL
        )
    ),
    ADD CONSTRAINT ck_mfa_challenges_preauth_token_hash CHECK (
        preauth_token_hash IS NULL
        OR (
            octet_length(preauth_token_hash) = 32
            AND preauth_token_hash <>
                decode(repeat('00', 32), 'hex')
        )
    ),
    ADD CONSTRAINT ck_mfa_challenges_client_binding_hash CHECK (
        client_binding_hash IS NULL
        OR (
            octet_length(client_binding_hash) = 32
            AND client_binding_hash <>
                decode(repeat('00', 32), 'hex')
        )
    );

-- This is deliberately not a partial index. A carrier digest can never be
-- reused, even after its challenge expires, fails, or is consumed.
CREATE UNIQUE INDEX uq_mfa_challenges_preauth_token_hash
    ON auth.mfa_challenges (preauth_token_hash);
CREATE UNIQUE INDEX uq_mfa_challenges_client_binding_hash
    ON auth.mfa_challenges (client_binding_hash);

COMMENT ON COLUMN auth.mfa_challenges.preauth_token_hash IS
    'SHA-256 digest of the one-time 256-bit browser pre-auth carrier; plaintext is never stored';
COMMENT ON COLUMN auth.mfa_challenges.client_binding_hash IS
    'SHA-256 client-binding digest computed by the trusted HTTP boundary';

-- A pre-migration UUID-only challenge must not remain usable after the API
-- loses access to the UUID functions.
UPDATE auth.mfa_challenges
SET status = 'FAILED'
WHERE purpose = 'LOGIN'
  AND action_code = 'ADMIN_LOGIN'
  AND status = 'PENDING';

CREATE FUNCTION auth.enforce_admin_login_preauth_binding()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
BEGIN
    -- Deferred trigger tuples contain the row image from their original
    -- event. Re-read the final row so create-then-bind in one transaction is
    -- accepted while an unbound row at COMMIT is rejected.
    IF EXISTS (
        SELECT 1
        FROM auth.mfa_challenges AS c
        WHERE c.id = NEW.id
          AND c.purpose = 'LOGIN'
          AND c.action_code = 'ADMIN_LOGIN'
          AND c.status = 'PENDING'
          AND (
              c.preauth_token_hash IS NULL
              OR c.client_binding_hash IS NULL
          )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'pending administrator login challenge lacks pre-auth binding';
    END IF;
    RETURN NULL;
END
$function$;

CREATE CONSTRAINT TRIGGER ct_admin_login_preauth_binding
AFTER INSERT OR UPDATE ON auth.mfa_challenges
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION auth.enforce_admin_login_preauth_binding();

REVOKE ALL ON FUNCTION auth.enforce_admin_login_preauth_binding()
    FROM PUBLIC;

GRANT UPDATE (preauth_token_hash, client_binding_hash)
    ON auth.mfa_challenges TO w2cpay_state_owner;
GRANT USAGE ON SCHEMA auth TO w2cpay_auth;
GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

ALTER DEFAULT PRIVILEGES
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE FUNCTION auth.create_admin_login_mfa_preauth(
    p_user_id uuid,
    p_credential_version bigint,
    p_request_ip inet,
    p_preauth_token_hash bytea,
    p_client_binding_hash bytea,
    p_ttl_seconds integer,
    p_max_attempts integer
)
RETURNS TABLE (
    result_status text,
    result_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_status text;
    v_challenge_id uuid;
    v_mfa_method_id uuid;
    v_expires_at timestamptz;
BEGIN
    IF p_preauth_token_hash IS NULL
       OR octet_length(p_preauth_token_hash) <> 32
       OR p_preauth_token_hash =
          decode(repeat('00', 32), 'hex')
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash =
          decode(repeat('00', 32), 'hex') THEN
        RETURN QUERY
            SELECT 'INVALID_INPUT'::text, NULL::timestamptz;
        RETURN;
    END IF;

    -- The exception block is a PostgreSQL subtransaction. A digest collision
    -- rolls back both the nested challenge creation and any supersede updates,
    -- so no orphan UUID challenge can escape.
    BEGIN
        SELECT
            c.result_status,
            c.result_challenge_id,
            c.result_mfa_method_id,
            c.result_expires_at
        INTO
            v_status,
            v_challenge_id,
            v_mfa_method_id,
            v_expires_at
        FROM auth.create_admin_login_mfa_challenge(
            p_user_id,
            p_credential_version,
            p_request_ip,
            p_ttl_seconds,
            p_max_attempts
        ) AS c;

        IF v_status <> 'CREATED' THEN
            RETURN QUERY SELECT v_status, NULL::timestamptz;
            RETURN;
        END IF;

        IF v_challenge_id IS NULL
           OR v_mfa_method_id IS NULL
           OR v_expires_at IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'invalid nested MFA challenge result';
        END IF;

        UPDATE auth.mfa_challenges
        SET
            preauth_token_hash = p_preauth_token_hash,
            client_binding_hash = p_client_binding_hash
        WHERE id = v_challenge_id
          AND mfa_method_id = v_mfa_method_id
          AND preauth_token_hash IS NULL
          AND client_binding_hash IS NULL;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'MFA pre-auth binding update failed';
        END IF;
    EXCEPTION
        WHEN unique_violation THEN
            RETURN QUERY SELECT 'CONFLICT'::text, NULL::timestamptz;
            RETURN;
    END;

    RETURN QUERY SELECT 'CREATED'::text, v_expires_at;
END
$function$;

CREATE FUNCTION auth.load_admin_login_mfa_preauth(
    p_preauth_token_hash bytea,
    p_client_binding_hash bytea,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_mfa_method_id uuid,
    result_secret_ciphertext bytea,
    result_secret_nonce bytea,
    result_secret_key_version integer,
    result_expires_at timestamptz,
    result_attempt_count integer,
    result_max_attempts integer,
    result_credential_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_challenge_id uuid;
    v_client_binding_hash bytea;
BEGIN
    IF p_preauth_token_hash IS NULL
       OR octet_length(p_preauth_token_hash) <> 32
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32 THEN
        RETURN QUERY
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    SELECT c.id, c.client_binding_hash
    INTO v_challenge_id, v_client_binding_hash
    FROM auth.mfa_challenges AS c
    WHERE c.preauth_token_hash = p_preauth_token_hash;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_NOT_FOUND'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    IF v_client_binding_hash IS DISTINCT FROM p_client_binding_hash THEN
        RETURN QUERY
            SELECT
                'BINDING_MISMATCH'::text,
                NULL::uuid,
                NULL::uuid,
                NULL::bytea,
                NULL::bytea,
                NULL::integer,
                NULL::timestamptz,
                NULL::integer,
                NULL::integer,
                NULL::bigint;
        RETURN;
    END IF;

    RETURN QUERY
        SELECT
            c.result_status,
            c.result_user_id,
            c.result_mfa_method_id,
            c.result_secret_ciphertext,
            c.result_secret_nonce,
            c.result_secret_key_version,
            c.result_expires_at,
            c.result_attempt_count,
            c.result_max_attempts,
            c.result_credential_version
        FROM auth.load_admin_login_mfa_challenge(
            v_challenge_id,
            p_request_ip
        ) AS c;
END
$function$;

CREATE FUNCTION auth.record_admin_login_mfa_preauth_failure(
    p_preauth_token_hash bytea,
    p_client_binding_hash bytea,
    p_request_ip inet
)
RETURNS TABLE (
    result_status text,
    result_attempt_count integer
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_challenge_id uuid;
    v_client_binding_hash bytea;
BEGIN
    IF p_preauth_token_hash IS NULL
       OR octet_length(p_preauth_token_hash) <> 32
       OR p_preauth_token_hash =
          decode(repeat('00', 32), 'hex')
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash =
          decode(repeat('00', 32), 'hex') THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text, NULL::integer;
        RETURN;
    END IF;

    SELECT c.id, c.client_binding_hash
    INTO v_challenge_id, v_client_binding_hash
    FROM auth.mfa_challenges AS c
    WHERE c.preauth_token_hash = p_preauth_token_hash;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT 'CHALLENGE_NOT_FOUND'::text, NULL::integer;
        RETURN;
    END IF;

    IF v_client_binding_hash IS DISTINCT FROM p_client_binding_hash THEN
        RETURN QUERY SELECT 'BINDING_MISMATCH'::text, NULL::integer;
        RETURN;
    END IF;

    RETURN QUERY
        SELECT c.result_status, c.result_attempt_count
        FROM auth.record_admin_login_mfa_failure(
            v_challenge_id,
            p_request_ip
        ) AS c;
END
$function$;

CREATE FUNCTION auth.complete_admin_login_mfa_preauth(
    p_preauth_token_hash bytea,
    p_client_binding_hash bytea,
    p_totp_time_step bigint,
    p_request_ip inet,
    p_session_id uuid,
    p_family_id uuid,
    p_refresh_token_id uuid,
    p_refresh_token_hash bytea,
    p_device_fingerprint_hash bytea,
    p_user_agent_hash bytea,
    p_session_expires_at timestamptz,
    p_refresh_expires_at timestamptz
)
RETURNS TABLE (
    result_status text,
    result_user_id uuid,
    result_credential_version bigint,
    result_session_id uuid,
    result_refresh_token_id uuid,
    result_mfa_satisfied_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_challenge_id uuid;
    v_client_binding_hash bytea;
    v_candidate_user_id uuid;
    v_status text;
    v_user_id uuid;
    v_mfa_method_id uuid;
    v_consumed_at timestamptz;
    v_credential_version bigint;
    v_session_status text;
    v_created_session_id uuid;
    v_created_refresh_token_id uuid;
BEGIN
    IF p_preauth_token_hash IS NULL
       OR octet_length(p_preauth_token_hash) <> 32
       OR p_preauth_token_hash =
          decode(repeat('00', 32), 'hex')
       OR p_client_binding_hash IS NULL
       OR octet_length(p_client_binding_hash) <> 32
       OR p_client_binding_hash =
          decode(repeat('00', 32), 'hex') THEN
        RETURN QUERY
            SELECT
                'INVALID_INPUT'::text,
                NULL::uuid,
                NULL::bigint,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    SELECT c.id, c.client_binding_hash, c.user_id
    INTO v_challenge_id, v_client_binding_hash, v_candidate_user_id
    FROM auth.mfa_challenges AS c
    WHERE c.preauth_token_hash = p_preauth_token_hash;

    IF NOT FOUND THEN
        RETURN QUERY
            SELECT
                'CHALLENGE_NOT_FOUND'::text,
                NULL::uuid,
                NULL::bigint,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    IF v_client_binding_hash IS DISTINCT FROM p_client_binding_hash THEN
        RETURN QUERY
            SELECT
                'BINDING_MISMATCH'::text,
                NULL::uuid,
                NULL::bigint,
                NULL::uuid,
                NULL::uuid,
                NULL::timestamptz;
        RETURN;
    END IF;

    -- Both nested calls run in a PL/pgSQL subtransaction. If session creation
    -- cannot finish, the custom exception rolls back the timestep replay row
    -- and challenge consumption before returning a protocol-safe status.
    BEGIN
        -- Acquire the strongest user lock before either nested primitive.
        -- Without this pre-lock, concurrent completions could deadlock while
        -- one caller holds the challenge row and tries to upgrade the shared
        -- user lock used by consume_admin_login_mfa_challenge(). Keeping this
        -- inside the subtransaction also releases it on SESSION_REJECTED.
        PERFORM 1
        FROM auth.users AS u
        WHERE u.id = v_candidate_user_id
        FOR UPDATE;

        IF NOT FOUND THEN
            RETURN QUERY
                SELECT
                    'CHALLENGE_NOT_FOUND'::text,
                    NULL::uuid,
                    NULL::bigint,
                    NULL::uuid,
                    NULL::uuid,
                    NULL::timestamptz;
            RETURN;
        END IF;

        SELECT
            c.result_status,
            c.result_user_id,
            c.result_mfa_method_id,
            c.result_consumed_at,
            c.result_credential_version
        INTO
            v_status,
            v_user_id,
            v_mfa_method_id,
            v_consumed_at,
            v_credential_version
        FROM auth.consume_admin_login_mfa_challenge(
            v_challenge_id,
            p_totp_time_step,
            p_request_ip
        ) AS c;

        IF v_status <> 'VERIFIED' THEN
            RETURN QUERY
                SELECT
                    v_status,
                    NULL::uuid,
                    NULL::bigint,
                    NULL::uuid,
                    NULL::uuid,
                    NULL::timestamptz;
            RETURN;
        END IF;

        SELECT
            s.result_status,
            s.result_session_id,
            s.result_refresh_token_id
        INTO
            v_session_status,
            v_created_session_id,
            v_created_refresh_token_id
        FROM auth.create_admin_auth_session(
            v_user_id,
            v_credential_version,
            v_challenge_id,
            p_session_id,
            p_family_id,
            p_refresh_token_id,
            p_refresh_token_hash,
            p_request_ip,
            p_device_fingerprint_hash,
            p_user_agent_hash,
            v_consumed_at,
            p_session_expires_at,
            p_refresh_expires_at
        ) AS s;

        IF v_session_status <> 'CREATED'
           OR v_created_session_id IS DISTINCT FROM p_session_id
           OR v_created_refresh_token_id IS DISTINCT FROM
              p_refresh_token_id THEN
            RAISE EXCEPTION USING
                ERRCODE = 'W2C01',
                MESSAGE = 'administrator session completion rejected';
        END IF;
    EXCEPTION
        WHEN SQLSTATE 'W2C01' THEN
            RETURN QUERY
                SELECT
                    'SESSION_REJECTED'::text,
                    NULL::uuid,
                    NULL::bigint,
                    NULL::uuid,
                    NULL::uuid,
                    NULL::timestamptz;
            RETURN;
    END;

    RETURN QUERY
        SELECT
            'COMPLETED'::text,
            v_user_id,
            v_credential_version,
            v_created_session_id,
            v_created_refresh_token_id,
            v_consumed_at;
END
$function$;

-- UUID challenge and session-creation primitives remain callable only by
-- their NOLOGIN owner for composition. No runtime capability receives them.
REVOKE EXECUTE ON FUNCTION auth.lookup_admin_login_credential(
    text
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.record_admin_login_failure(
    text, inet
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.rotate_auth_refresh_token(
    uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.revoke_auth_session(
    uuid, uuid, uuid, text, inet, bytea
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.create_admin_login_mfa_challenge(
    uuid, bigint, inet, integer, integer
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.load_admin_login_mfa_challenge(
    uuid, inet
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.record_admin_login_mfa_failure(
    uuid, inet
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.consume_admin_login_mfa_challenge(
    uuid, bigint, inet
) FROM w2cpay_api;
REVOKE EXECUTE ON FUNCTION auth.create_admin_auth_session(
    uuid, bigint, uuid, uuid, uuid, uuid, bytea, inet, bytea, bytea,
    timestamptz, timestamptz, timestamptz
) FROM w2cpay_api;

REVOKE ALL ON FUNCTION auth.create_admin_login_mfa_preauth(
    uuid, bigint, inet, bytea, bytea, integer, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.load_admin_login_mfa_preauth(
    bytea, bytea, inet
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.record_admin_login_mfa_preauth_failure(
    bytea, bytea, inet
) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth.complete_admin_login_mfa_preauth(
    bytea, bytea, bigint, inet, uuid, uuid, uuid, bytea, bytea, bytea,
    timestamptz, timestamptz
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION auth.lookup_admin_login_credential(
    text
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.record_admin_login_failure(
    text, inet
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.create_admin_login_mfa_preauth(
    uuid, bigint, inet, bytea, bytea, integer, integer
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.load_admin_login_mfa_preauth(
    bytea, bytea, inet
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.record_admin_login_mfa_preauth_failure(
    bytea, bytea, inet
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.complete_admin_login_mfa_preauth(
    bytea, bytea, bigint, inet, uuid, uuid, uuid, bytea, bytea, bytea,
    timestamptz, timestamptz
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.rotate_auth_refresh_token(
    uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
) TO w2cpay_auth;
GRANT EXECUTE ON FUNCTION auth.revoke_auth_session(
    uuid, uuid, uuid, text, inet, bytea
) TO w2cpay_auth;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;
COMMIT;
