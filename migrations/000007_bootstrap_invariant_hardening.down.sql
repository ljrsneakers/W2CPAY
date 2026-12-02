-- Return to the 000006 bootstrap implementation while preserving the dedicated
-- bootstrap capability boundary. This downgrade removes the permanent marker,
-- so runtime services must remain stopped until the security impact is reviewed.

BEGIN;

SET ROLE w2cpay_table_owner;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE OR REPLACE FUNCTION auth.bootstrap_initial_super_admin(
    p_user_id uuid,
    p_username text,
    p_email text,
    p_password_hash text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, audit, pg_temp
AS $function$
DECLARE
    normalized_username text := lower(btrim(p_username));
    normalized_email text := lower(btrim(p_email));
    super_admin_role_id uuid;
BEGIN
    IF p_user_id IS NULL
       OR normalized_username IS NULL
       OR normalized_email IS NULL
       OR p_password_hash IS NULL
       OR normalized_username !~ '^[a-z0-9._-]{3,64}$'
       OR char_length(normalized_email) NOT BETWEEN 3 AND 254
       OR normalized_email !~ '^[^[:space:]@]+@[^[:space:]@]+$'
       OR char_length(p_password_hash) NOT BETWEEN 64 AND 512
       OR p_password_hash NOT LIKE '$argon2id$v=19$%' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid initial administrator input',
            CONSTRAINT = 'ck_initial_super_admin_input';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('w2cpay:init-admin')
    );

    SELECT r.id
    INTO super_admin_role_id
    FROM auth.roles AS r
    WHERE r.code = 'SUPER_ADMIN'
      AND r.scope_type = 'PLATFORM'
      AND r.is_system;

    IF super_admin_role_id IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'system SUPER_ADMIN role is unavailable',
            CONSTRAINT = 'ck_initial_super_admin_role';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.users AS u
        LEFT JOIN auth.user_role_bindings AS urb
          ON urb.user_id = u.id
         AND urb.merchant_id IS NULL
         AND urb.role_id = super_admin_role_id
        WHERE urb.id IS NOT NULL OR u.role = 'SUPER_ADMIN'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'an initial super administrator already exists',
            CONSTRAINT = 'uq_initial_super_admin';
    END IF;

    INSERT INTO auth.users (
        id,
        username,
        email,
        password_hash,
        role,
        status,
        two_factor_enabled,
        failed_login_count,
        created_at,
        updated_at
    )
    VALUES (
        p_user_id,
        normalized_username,
        normalized_email,
        p_password_hash,
        'SUPER_ADMIN',
        'ACTIVE',
        false,
        0,
        clock_timestamp(),
        clock_timestamp()
    );

    INSERT INTO auth.user_role_bindings (
        user_id,
        role_id,
        merchant_id,
        scope
    )
    VALUES (
        p_user_id,
        super_admin_role_id,
        NULL,
        '{}'::jsonb
    );

    INSERT INTO audit.audit_logs (
        user_id,
        action,
        resource_type,
        resource_id,
        new_data,
        reason
    )
    VALUES (
        NULL,
        'auth.initial_admin.created',
        'user',
        p_user_id,
        jsonb_build_object(
            'username', normalized_username,
            'email', normalized_email,
            'role_code', 'SUPER_ADMIN',
            'mfa_enabled', false
        ),
        'Initial bootstrap; MFA enrollment is still required'
    );

    RETURN p_user_id;
END
$function$;

REVOKE ALL ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) FROM w2cpay_api;
GRANT EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) TO w2cpay_bootstrap;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DROP TABLE auth.bootstrap_initialization;
DROP FUNCTION auth.guard_bootstrap_initialization_immutable();

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
