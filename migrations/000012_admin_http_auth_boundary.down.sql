-- Restore migration 000011's scoped refresh primitive.
--
-- This is a security-sensitive compatibility downgrade. Stop all API/Auth
-- traffic first; every active login continuation and browser session is
-- invalidated so no v12 carrier survives into the older authorization shape.

BEGIN;

SET ROLE w2cpay_table_owner;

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
        'migration', '000012',
        'direction', 'down'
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

-- Remove every non-owner grant (including delegated grant options) before the
-- v12-only function is dropped.
DO $normalize_removed_refresh_acl$
DECLARE
    v_function pg_catalog.regprocedure :=
        'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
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
                MESSAGE = 'cannot resolve removed refresh function ACL grantee';
        END IF;

        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
            v_function,
            v_grantee_sql
        );
    END LOOP;
END
$normalize_removed_refresh_acl$;

DROP FUNCTION auth.rotate_admin_refresh_token(
    bytea, uuid, bytea, timestamptz, inet, bytea
);

-- Restore v11's wrapper before removing the temporary expires_at column
-- privilege. Pending carriers were invalidated above, so no canonical v12
-- continuation is reinterpreted by the older deployment.
CREATE OR REPLACE FUNCTION auth.create_admin_login_mfa_preauth(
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

    BEGIN
        SELECT
            challenge.result_status,
            challenge.result_challenge_id,
            challenge.result_mfa_method_id,
            challenge.result_expires_at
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
        ) AS challenge;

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

-- CREATE OR REPLACE preserves ACLs. Normalize the restored v11 functions from
-- the complete catalog ACL, then add back only v11's exact Auth allowlist.
DO $normalize_restored_auth_acls$
DECLARE
    v_function pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::pg_catalog.regprocedure,
        'auth.rotate_auth_refresh_token(uuid,uuid,bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::pg_catalog.regprocedure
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
                    MESSAGE = 'cannot resolve restored auth function ACL grantee';
            END IF;

            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
                v_function,
                v_grantee_sql
            );
        END LOOP;
    END LOOP;
END
$normalize_restored_auth_acls$;

GRANT EXECUTE ON FUNCTION auth.create_admin_login_mfa_preauth(
    uuid, bigint, inet, bytea, bytea, integer, integer
) TO w2cpay_auth;

GRANT EXECUTE ON FUNCTION auth.rotate_auth_refresh_token(
    uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
) TO w2cpay_auth;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE UPDATE (expires_at)
    ON auth.mfa_challenges FROM w2cpay_state_owner;
REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
