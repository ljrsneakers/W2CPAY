-- Restore migration 000012's caller-scoped administrator logout primitive.
--
-- Stop Auth/API traffic before this compatibility downgrade. All pending
-- login continuations and active browser sessions are invalidated.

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
        'migration', '000013',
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

-- Normalize both v13 and restored v12 ACLs from their actual catalog state.
-- CASCADE removes any grants delegated by unexpected grant-option holders.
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

DROP FUNCTION auth.revoke_admin_session_by_refresh_hash(
    bytea, inet, bytea
);

GRANT EXECUTE ON FUNCTION auth.revoke_auth_session(
    uuid, uuid, uuid, text, inet, bytea
) TO w2cpay_auth;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
