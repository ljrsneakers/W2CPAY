-- Preserve the initial-administrator one-shot invariant independently of the
-- lifecycle of auth.users rows and remove inherited privilege surprises from
-- the dedicated bootstrap capability and both object-owner principals.

BEGIN;

DO $remove_bootstrap_membership$
DECLARE
    membership record;
    managed_membership_count bigint;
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
        WHERE (
            member.rolname IN (
                'w2cpay_table_owner',
                'w2cpay_state_owner',
                'w2cpay_bootstrap',
                'w2cpay_bootstrap_login'
            )
            OR granted.rolname IN (
                'w2cpay_table_owner',
                'w2cpay_state_owner',
                'w2cpay_bootstrap',
                'w2cpay_bootstrap_login'
            )
        )
    LOOP
        -- A preceding CASCADE may already have removed a row captured by the
        -- FOR-query snapshot. Recheck the exact grantor edge before revoking.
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

    IF to_regrole('w2cpay_bootstrap_login') IS NOT NULL THEN
        EXECUTE
            'GRANT w2cpay_bootstrap TO w2cpay_bootstrap_login ' ||
            'WITH ADMIN FALSE, INHERIT TRUE, SET FALSE';
    END IF;

    SELECT count(*)
    INTO managed_membership_count
    FROM pg_catalog.pg_auth_members AS am
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
    WHERE (
        member.rolname IN (
            'w2cpay_table_owner',
            'w2cpay_state_owner',
            'w2cpay_bootstrap',
            'w2cpay_bootstrap_login'
        )
        OR granted.rolname IN (
            'w2cpay_table_owner',
            'w2cpay_state_owner',
            'w2cpay_bootstrap',
            'w2cpay_bootstrap_login'
        )
    );

    IF (
        to_regrole('w2cpay_bootstrap_login') IS NULL
        AND managed_membership_count <> 0
    ) OR (
        to_regrole('w2cpay_bootstrap_login') IS NOT NULL
        AND (
            managed_membership_count <> 1
            OR NOT EXISTS (
                SELECT 1
                FROM pg_catalog.pg_auth_members AS am
                JOIN pg_catalog.pg_roles AS granted
                  ON granted.oid = am.roleid
                JOIN pg_catalog.pg_roles AS member
                  ON member.oid = am.member
                WHERE granted.rolname = 'w2cpay_bootstrap'
                  AND member.rolname = 'w2cpay_bootstrap_login'
                  AND NOT am.admin_option
                  AND am.inherit_option
                  AND NOT am.set_option
            )
        )
    ) THEN
        RAISE EXCEPTION
            'bootstrap or owner principal retains an unexpected role membership';
    END IF;
END
$remove_bootstrap_membership$;

SET ROLE w2cpay_table_owner;

CREATE TABLE auth.bootstrap_initialization (
    singleton boolean NOT NULL DEFAULT true,
    initial_user_id uuid,
    initialized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    evidence_source varchar(32) NOT NULL,
    CONSTRAINT uq_initial_super_admin PRIMARY KEY (singleton),
    CONSTRAINT ck_bootstrap_initialization_singleton CHECK (singleton),
    CONSTRAINT ck_bootstrap_initialization_evidence CHECK (
        evidence_source IN (
            'FUNCTION',
            'BOOTSTRAP_AUDIT',
            'LEGACY_SUPER_ADMIN'
        )
    )
);

CREATE FUNCTION auth.guard_bootstrap_initialization_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE = 'bootstrap initialization marker is immutable',
        CONSTRAINT = 'ck_bootstrap_initialization_immutable';
END
$function$;

REVOKE ALL ON FUNCTION auth.guard_bootstrap_initialization_immutable()
    FROM PUBLIC;

CREATE TRIGGER trg_bootstrap_initialization_immutable
BEFORE UPDATE OR DELETE ON auth.bootstrap_initialization
FOR EACH ROW
EXECUTE FUNCTION auth.guard_bootstrap_initialization_immutable();

REVOKE ALL ON TABLE auth.bootstrap_initialization
    FROM PUBLIC, w2cpay_api, w2cpay_bootstrap, w2cpay_watcher,
         w2cpay_worker, w2cpay_readonly;
GRANT SELECT, INSERT ON TABLE auth.bootstrap_initialization
    TO w2cpay_state_owner;
GRANT SELECT ON TABLE auth.bootstrap_initialization TO w2cpay_backup;

-- Databases upgraded from 000006 may already contain an initial administrator,
-- or only its audit evidence if the user was hard-deleted. Materialize either
-- form as the permanent singleton before replacing the bootstrap function.
WITH evidence AS (
    SELECT
        a.resource_id AS initial_user_id,
        a.created_at AS initialized_at,
        'BOOTSTRAP_AUDIT'::varchar(32) AS evidence_source,
        1 AS evidence_priority
    FROM audit.audit_logs AS a
    WHERE a.action = 'auth.initial_admin.created'

    UNION ALL

    SELECT
        u.id,
        u.created_at,
        'LEGACY_SUPER_ADMIN'::varchar(32),
        2
    FROM auth.users AS u
    WHERE u.role = 'SUPER_ADMIN'
       OR EXISTS (
           SELECT 1
           FROM auth.user_role_bindings AS urb
           JOIN auth.roles AS r ON r.id = urb.role_id
           WHERE urb.user_id = u.id
             AND urb.merchant_id IS NULL
             AND r.code = 'SUPER_ADMIN'
             AND r.scope_type = 'PLATFORM'
       )
)
INSERT INTO auth.bootstrap_initialization (
    singleton,
    initial_user_id,
    initialized_at,
    evidence_source
)
SELECT
    true,
    evidence.initial_user_id,
    evidence.initialized_at,
    evidence.evidence_source
FROM evidence
ORDER BY evidence.evidence_priority, evidence.initialized_at, evidence.initial_user_id
LIMIT 1;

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

    IF EXISTS (
        SELECT 1
        FROM auth.bootstrap_initialization
        WHERE singleton
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'an initial super administrator already exists',
            CONSTRAINT = 'uq_initial_super_admin';
    END IF;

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

    -- This compatibility check protects an upgraded database even if an
    -- operator has damaged or manually removed the singleton marker.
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

    INSERT INTO auth.bootstrap_initialization (
        singleton,
        initial_user_id,
        initialized_at,
        evidence_source
    )
    VALUES (
        true,
        p_user_id,
        clock_timestamp(),
        'FUNCTION'
    );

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

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
