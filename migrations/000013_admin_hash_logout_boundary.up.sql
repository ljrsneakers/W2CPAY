-- Hash-only administrator logout boundary for the HTTP API.
--
-- A browser presents only its opaque refresh carrier. The trusted HTTP
-- boundary hashes it and submits that digest; user, session, family, and
-- revocation reason are resolved inside PostgreSQL.

BEGIN;

SET ROLE w2cpay_table_owner;

-- The v12 scoped logout call and the v13 hash-only call are not wire
-- compatible. Fail closed across a mixed-version rollout.
UPDATE auth.mfa_challenges
SET status = 'FAILED'
WHERE purpose = 'LOGIN'
  AND action_code = 'ADMIN_LOGIN'
  AND status = 'PENDING';

WITH invalidated_sessions AS (
    UPDATE auth.auth_sessions
    SET
        status = 'REVOKED',
        revoked_at = COALESCE(revoked_at, statement_timestamp()),
        updated_at = statement_timestamp()
    WHERE status = 'ACTIVE'
    RETURNING id, user_id, family_id
)
INSERT INTO auth.auth_security_events (
    user_id,
    session_id,
    event_type,
    details,
    created_at
)
SELECT
    invalidated.user_id,
    invalidated.id,
    'auth.session.revoked',
    jsonb_build_object(
        'family_id', invalidated.family_id,
        'reason', 'AUTH_BOUNDARY_MIGRATION',
        'migration', '000013',
        'direction', 'up'
    ),
    statement_timestamp()
FROM invalidated_sessions AS invalidated;

UPDATE auth.auth_refresh_tokens
SET
    status = 'REVOKED',
    revoked_at = COALESCE(revoked_at, statement_timestamp())
WHERE status = 'ACTIVE';

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION auth.revoke_admin_session_by_refresh_hash(
    p_presented_token_hash bytea,
    p_request_ip inet,
    p_user_agent_hash bytea
)
RETURNS TABLE (
    result_status text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
AS $function$
DECLARE
    v_zero_hash constant bytea := decode(repeat('00', 32), 'hex');
    v_lookup_session_id uuid;
    v_lookup_family_id uuid;
    v_session_user_id uuid;
    v_session_family_id uuid;
    v_session_status varchar(20);
    v_session_expires_at timestamptz;
    v_token_session_id uuid;
    v_token_family_id uuid;
    v_token_status varchar(20);
    v_revoke_status text;
    v_revoked_session_id uuid;
BEGIN
    IF p_presented_token_hash IS NULL
       OR octet_length(p_presented_token_hash) <> 32
       OR p_presented_token_hash = v_zero_hash
       OR p_request_ip IS NULL
       OR family(p_request_ip) NOT IN (4, 6)
       OR (
           family(p_request_ip) = 4
           AND masklen(p_request_ip) <> 32
       )
       OR (
           family(p_request_ip) = 6
           AND masklen(p_request_ip) <> 128
       )
       OR p_user_agent_hash IS NULL
       OR octet_length(p_user_agent_hash) <> 32
       OR p_user_agent_hash = v_zero_hash THEN
        RETURN QUERY SELECT 'INVALID_INPUT'::text;
        RETURN;
    END IF;

    -- This indexed lookup discovers only the internal lock scope. Every value
    -- is re-read after acquiring locks in the global session -> token order.
    SELECT lookup_token.session_id, lookup_token.family_id
    INTO v_lookup_session_id, v_lookup_family_id
    FROM auth.auth_refresh_tokens AS lookup_token
    WHERE lookup_token.token_hash = p_presented_token_hash;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'TOKEN_NOT_FOUND'::text;
        RETURN;
    END IF;

    SELECT
        locked_session.user_id,
        locked_session.family_id,
        locked_session.status,
        locked_session.expires_at
    INTO
        v_session_user_id,
        v_session_family_id,
        v_session_status,
        v_session_expires_at
    FROM auth.auth_sessions AS locked_session
    WHERE locked_session.id = v_lookup_session_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_session_family_id IS DISTINCT FROM v_lookup_family_id THEN
        RETURN QUERY SELECT 'TOKEN_INVALID_STATE'::text;
        RETURN;
    END IF;

    SELECT
        locked_token.session_id,
        locked_token.family_id,
        locked_token.status
    INTO
        v_token_session_id,
        v_token_family_id,
        v_token_status
    FROM auth.auth_refresh_tokens AS locked_token
    WHERE locked_token.token_hash = p_presented_token_hash
    FOR UPDATE;

    IF NOT FOUND
       OR v_token_session_id IS DISTINCT FROM v_lookup_session_id
       OR v_token_family_id IS DISTINCT FROM v_lookup_family_id
       OR v_token_family_id IS DISTINCT FROM v_session_family_id
       OR v_token_status IS NULL
       OR v_token_status NOT IN (
           'ACTIVE',
           'USED',
           'REVOKED',
           'EXPIRED'
       ) THEN
        RETURN QUERY SELECT 'TOKEN_INVALID_STATE'::text;
        RETURN;
    END IF;

    -- Do not delegate terminal states to the legacy primitive. In particular,
    -- its EXPIRED branch records an event on every call. These short circuits
    -- make repeated logout read-only and never reinterpret a revoked carrier
    -- as refresh-token replay evidence.
    IF v_session_status = 'REVOKED' THEN
        RETURN QUERY SELECT 'ALREADY_REVOKED'::text;
        RETURN;
    ELSIF v_session_status = 'COMPROMISED' THEN
        RETURN QUERY SELECT 'ALREADY_COMPROMISED'::text;
        RETURN;
    ELSIF v_session_status = 'EXPIRED' THEN
        RETURN QUERY SELECT 'SESSION_EXPIRED'::text;
        RETURN;
    ELSIF v_session_status <> 'ACTIVE'
          OR v_session_expires_at IS NULL THEN
        RETURN QUERY SELECT 'TOKEN_INVALID_STATE'::text;
        RETURN;
    END IF;

    -- Only an ACTIVE aggregate reaches the owner primitive. LOGOUT is fixed by
    -- this boundary and cannot be influenced by the browser.
    SELECT
        revoked.result_status,
        revoked.result_session_id
    INTO
        v_revoke_status,
        v_revoked_session_id
    FROM auth.revoke_auth_session(
        v_session_user_id,
        v_lookup_session_id,
        v_lookup_family_id,
        'LOGOUT',
        p_request_ip,
        p_user_agent_hash
    ) AS revoked;

    IF v_revoke_status IS NULL
       OR v_revoke_status IN (
           'SESSION_NOT_FOUND',
           'SCOPE_MISMATCH'
       )
       OR v_revoke_status NOT IN (
           'REVOKED',
           'USER_NOT_ACTIVE_REVOKED',
           'SESSION_EXPIRED'
       )
       OR v_revoked_session_id IS DISTINCT FROM
          v_lookup_session_id THEN
        RETURN QUERY SELECT 'TOKEN_INVALID_STATE'::text;
        RETURN;
    END IF;

    RETURN QUERY SELECT v_revoke_status;
END
$function$;

-- Normalize both logout ACLs from the complete catalog ACL. CASCADE removes
-- privileges delegated by stale WITH GRANT OPTION carriers. The scoped
-- primitive remains owner-callable for composition only.
DO $normalize_logout_acls$
DECLARE
    v_function pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'::pg_catalog.regprocedure,
        'auth.revoke_auth_session(uuid,uuid,uuid,text,inet,bytea)'::pg_catalog.regprocedure
    ]
    LOOP
        FOR v_grantee_sql IN
            SELECT DISTINCT
                CASE
                    WHEN privilege.grantee = 0 THEN 'PUBLIC'
                    ELSE pg_catalog.quote_ident(grantee.rolname)
                END
            FROM pg_catalog.pg_proc AS proc
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    proc.proacl,
                    pg_catalog.acldefault('f', proc.proowner)
                )
            ) AS privilege
            LEFT JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE proc.oid = v_function
              AND privilege.grantee <> proc.proowner
        LOOP
            IF v_grantee_sql IS NULL THEN
                RAISE EXCEPTION USING
                    ERRCODE = '42704',
                    MESSAGE = 'cannot resolve logout function ACL grantee';
            END IF;

            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
                v_function,
                v_grantee_sql
            );
        END LOOP;
    END LOOP;
END
$normalize_logout_acls$;

GRANT EXECUTE ON FUNCTION auth.revoke_admin_session_by_refresh_hash(
    bytea, inet, bytea
) TO w2cpay_auth;

COMMENT ON FUNCTION auth.revoke_admin_session_by_refresh_hash(
    bytea, inet, bytea
) IS
    'Idempotently revokes an administrator session resolved only from a refresh-token SHA-256 digest';

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
