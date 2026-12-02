\set ON_ERROR_STOP on

BEGIN;

DO $test$
DECLARE
    role_count integer;
    permission_count integer;
    grant_count integer;
BEGIN
    SELECT count(*) INTO role_count
    FROM auth.roles
    WHERE code IN (
        'SUPER_ADMIN',
        'PLATFORM_OPERATOR',
        'MERCHANT_ADMIN',
        'MERCHANT_FINANCE',
        'MERCHANT_DEVELOPER',
        'MERCHANT_VIEWER'
    );
    SELECT count(*) INTO permission_count
    FROM auth.permissions
    WHERE code IN (
        'merchant.read', 'merchant.write', 'store.read', 'store.write',
        'invoice.read', 'invoice.manual_confirm', 'invoice.cancel',
        'wallet.read', 'wallet.write', 'webhook.read', 'webhook.retry',
        'api_key.read', 'api_key.create', 'api_key.revoke',
        'audit.read', 'setting.read', 'setting.write'
    );
    SELECT count(*) INTO grant_count
    FROM auth.role_permissions AS rp
    JOIN auth.roles AS r ON r.id = rp.role_id
    WHERE r.code IN (
        'SUPER_ADMIN',
        'PLATFORM_OPERATOR',
        'MERCHANT_ADMIN',
        'MERCHANT_FINANCE',
        'MERCHANT_DEVELOPER',
        'MERCHANT_VIEWER'
    );

    IF role_count <> 6 OR permission_count <> 17 OR grant_count <> 72 THEN
        RAISE EXCEPTION
            'RBAC seed counts are invalid: roles %, permissions %, grants %',
            role_count, permission_count, grant_count;
    END IF;
    IF EXISTS (
        (
            VALUES
                ('SUPER_ADMIN', 'Super Admin', 'PLATFORM', true),
                ('PLATFORM_OPERATOR', 'Platform Operator', 'PLATFORM', true),
                ('MERCHANT_ADMIN', 'Merchant Admin', 'MERCHANT', true),
                ('MERCHANT_FINANCE', 'Merchant Finance', 'MERCHANT', true),
                ('MERCHANT_DEVELOPER', 'Merchant Developer', 'MERCHANT', true),
                ('MERCHANT_VIEWER', 'Merchant Viewer', 'MERCHANT', true)
            EXCEPT
            SELECT code, name, scope_type, is_system
            FROM auth.roles
            WHERE code IN (
                'SUPER_ADMIN',
                'PLATFORM_OPERATOR',
                'MERCHANT_ADMIN',
                'MERCHANT_FINANCE',
                'MERCHANT_DEVELOPER',
                'MERCHANT_VIEWER'
            )
        )
    ) THEN
        RAISE EXCEPTION 'RBAC system role metadata differs from the expected policy';
    END IF;
END
$test$;

CREATE TEMP TABLE expected_rbac (
    role_code text NOT NULL,
    permission_code text NOT NULL,
    PRIMARY KEY (role_code, permission_code)
);

INSERT INTO expected_rbac (role_code, permission_code)
SELECT 'SUPER_ADMIN', unnest(ARRAY[
    'merchant.read', 'merchant.write', 'store.read', 'store.write',
    'invoice.read', 'invoice.manual_confirm', 'invoice.cancel',
    'wallet.read', 'wallet.write', 'webhook.read', 'webhook.retry',
    'api_key.read', 'api_key.create', 'api_key.revoke',
    'audit.read', 'setting.read', 'setting.write'
]);

INSERT INTO expected_rbac (role_code, permission_code)
SELECT 'PLATFORM_OPERATOR', unnest(ARRAY[
    'merchant.read', 'merchant.write', 'store.read', 'store.write',
    'invoice.read', 'invoice.manual_confirm', 'invoice.cancel',
    'wallet.read', 'wallet.write', 'webhook.read', 'webhook.retry',
    'api_key.read', 'api_key.create', 'api_key.revoke',
    'audit.read', 'setting.read'
]);

INSERT INTO expected_rbac (role_code, permission_code)
SELECT 'MERCHANT_ADMIN', unnest(ARRAY[
    'merchant.read', 'merchant.write', 'store.read', 'store.write',
    'invoice.read', 'invoice.manual_confirm', 'invoice.cancel',
    'wallet.read', 'wallet.write', 'webhook.read', 'webhook.retry',
    'api_key.read', 'api_key.create', 'api_key.revoke', 'audit.read'
]);

INSERT INTO expected_rbac (role_code, permission_code)
SELECT 'MERCHANT_FINANCE', unnest(ARRAY[
    'merchant.read', 'store.read', 'invoice.read',
    'invoice.manual_confirm', 'invoice.cancel', 'wallet.read',
    'webhook.read', 'audit.read'
]);

INSERT INTO expected_rbac (role_code, permission_code)
SELECT 'MERCHANT_DEVELOPER', unnest(ARRAY[
    'merchant.read', 'store.read', 'invoice.read', 'wallet.read',
    'webhook.read', 'webhook.retry', 'api_key.read',
    'api_key.create', 'api_key.revoke'
]);

INSERT INTO expected_rbac (role_code, permission_code)
SELECT 'MERCHANT_VIEWER', unnest(ARRAY[
    'merchant.read', 'store.read', 'invoice.read', 'wallet.read',
    'webhook.read', 'api_key.read', 'audit.read'
]);

DO $test$
BEGIN
    IF EXISTS (
        (
            SELECT r.code, p.code
            FROM auth.role_permissions AS rp
            JOIN auth.roles AS r ON r.id = rp.role_id
            JOIN auth.permissions AS p ON p.id = rp.permission_id
            WHERE r.code IN (
                'SUPER_ADMIN',
                'PLATFORM_OPERATOR',
                'MERCHANT_ADMIN',
                'MERCHANT_FINANCE',
                'MERCHANT_DEVELOPER',
                'MERCHANT_VIEWER'
            )
            EXCEPT
            SELECT role_code, permission_code FROM expected_rbac
        )
        UNION ALL
        (
            SELECT role_code, permission_code FROM expected_rbac
            EXCEPT
            SELECT r.code, p.code
            FROM auth.role_permissions AS rp
            JOIN auth.roles AS r ON r.id = rp.role_id
            JOIN auth.permissions AS p ON p.id = rp.permission_id
            WHERE r.code IN (
                'SUPER_ADMIN',
                'PLATFORM_OPERATOR',
                'MERCHANT_ADMIN',
                'MERCHANT_FINANCE',
                'MERCHANT_DEVELOPER',
                'MERCHANT_VIEWER'
            )
        )
    ) THEN
        RAISE EXCEPTION 'RBAC role-permission matrix differs from the expected policy';
    END IF;
END
$test$;

DROP TABLE expected_rbac;

DO $test$
DECLARE
    function_is_safe boolean;
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_table_owner', 'w2cpay_state_owner',
        'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap', 'w2cpay_watcher',
        'w2cpay_worker', 'w2cpay_rate_ingestor',
        'w2cpay_readonly', 'w2cpay_backup'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = role_name
              AND NOT rolcanlogin
              AND NOT rolinherit
              AND NOT rolsuper
              AND NOT rolcreaterole
              AND NOT rolcreatedb
              AND NOT rolreplication
              AND NOT rolbypassrls
              AND rolconnlimit = -1
              AND rolvaliduntil = 'infinity'::timestamptz
        ) THEN
            RAISE EXCEPTION 'managed owner/capability role is unsafe: %',
                role_name;
        END IF;
    END LOOP;

    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_api_login', 'w2cpay_auth_login',
        'w2cpay_bootstrap_login',
        'w2cpay_watcher_login', 'w2cpay_worker_login',
        'w2cpay_rate_ingestor_login',
        'w2cpay_readonly_login', 'w2cpay_backup_login'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = role_name
              AND rolcanlogin
              AND rolinherit
              AND NOT rolsuper
              AND NOT rolcreaterole
              AND NOT rolcreatedb
              AND NOT rolreplication
              AND NOT rolbypassrls
              AND rolconnlimit = CASE
                  WHEN role_name = 'w2cpay_bootstrap_login' THEN 1
                  ELSE -1
              END
              AND rolvaliduntil = 'infinity'::timestamptz
        ) THEN
            RAISE EXCEPTION 'managed runtime LOGIN is unsafe: %', role_name;
        END IF;
    END LOOP;

    SELECT
        p.prosecdef
        AND owner.rolname = 'w2cpay_state_owner'
        AND p.proconfig @> ARRAY[
            'search_path=pg_catalog, auth, audit, pg_temp'
        ]::text[]
    INTO function_is_safe
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
    JOIN pg_catalog.pg_roles AS owner ON owner.oid = p.proowner
    WHERE n.nspname = 'auth'
      AND p.proname = 'bootstrap_initial_super_admin'
      AND pg_catalog.pg_get_function_identity_arguments(p.oid) =
          'p_user_id uuid, p_username text, p_email text, p_password_hash text';

    IF function_is_safe IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'bootstrap function owner, SECURITY DEFINER, or search_path is unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS c
        WHERE c.oid = 'auth.bootstrap_initialization'::regclass
          AND c.relowner = 'w2cpay_table_owner'::regrole
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS t
        JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid
        WHERE t.tgrelid = 'auth.bootstrap_initialization'::regclass
          AND t.tgname = 'trg_bootstrap_initialization_immutable'
          AND NOT t.tgisinternal
          AND p.proowner = 'w2cpay_table_owner'::regrole
    ) THEN
        RAISE EXCEPTION
            'bootstrap singleton owner or immutable trigger is unsafe';
    END IF;
    IF NOT has_table_privilege(
        'w2cpay_state_owner',
        'auth.bootstrap_initialization',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'auth.bootstrap_initialization',
        'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'auth.bootstrap_initialization',
        'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) THEN
        RAISE EXCEPTION
            'state owner bootstrap singleton privileges are broader than SELECT/INSERT';
    END IF;
    IF EXISTS (
        WITH expected(member_role, granted_role) AS (
            VALUES
                ('w2cpay_api_login', 'w2cpay_api'),
                ('w2cpay_auth_login', 'w2cpay_auth'),
                ('w2cpay_bootstrap_login', 'w2cpay_bootstrap'),
                ('w2cpay_watcher_login', 'w2cpay_watcher'),
                ('w2cpay_worker_login', 'w2cpay_worker'),
                ('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor'),
                ('w2cpay_readonly_login', 'w2cpay_readonly'),
                ('w2cpay_backup_login', 'w2cpay_backup')
        )
        SELECT 1
        FROM expected AS e
        LEFT JOIN pg_catalog.pg_roles AS member
          ON member.rolname = e.member_role
        LEFT JOIN pg_catalog.pg_roles AS granted
          ON granted.rolname = e.granted_role
        LEFT JOIN pg_catalog.pg_auth_members AS am
          ON am.member = member.oid
         AND am.roleid = granted.oid
        WHERE am.roleid IS NULL
           OR am.admin_option
           OR am.inherit_option IS DISTINCT FROM true
           OR am.set_option
    ) OR EXISTS (
        WITH expected(member_role, granted_role) AS (
            VALUES
                ('w2cpay_api_login', 'w2cpay_api'),
                ('w2cpay_auth_login', 'w2cpay_auth'),
                ('w2cpay_bootstrap_login', 'w2cpay_bootstrap'),
                ('w2cpay_watcher_login', 'w2cpay_watcher'),
                ('w2cpay_worker_login', 'w2cpay_worker'),
                ('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor'),
                ('w2cpay_readonly_login', 'w2cpay_readonly'),
                ('w2cpay_backup_login', 'w2cpay_backup')
        )
        SELECT 1
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        WHERE (
            member.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
            OR granted.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
        )
          AND NOT EXISTS (
              SELECT 1
              FROM expected AS e
              WHERE e.member_role = member.rolname
                AND e.granted_role = granted.rolname
          )
    ) OR (
        SELECT count(*)
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        WHERE (
            member.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
            OR granted.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
        )
    ) <> 8 THEN
        RAISE EXCEPTION
            'runtime LOGIN or bootstrap capability membership is broader than expected';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND dependency.deptype IN ('a', 'o')
          AND referenced_role.rolname IN (
              'w2cpay_api_login', 'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login', 'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login',
              'w2cpay_readonly_login', 'w2cpay_backup_login'
          )
    ) THEN
        RAISE EXCEPTION
            'a managed runtime LOGIN retains direct ACLs or object ownership';
    END IF;
    IF has_function_privilege(
        'w2cpay_api',
        'auth.bootstrap_initial_super_admin(uuid,text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'API capability must not execute the bootstrap function';
    END IF;
    IF to_regrole('w2cpay_api_login') IS NULL
       OR has_function_privilege(
           'w2cpay_api_login',
           'auth.bootstrap_initial_super_admin(uuid,text,text,text)',
           'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'real API login is absent or can execute bootstrap';
    END IF;
    IF to_regrole('w2cpay_bootstrap_login') IS NULL
       OR NOT has_function_privilege(
           'w2cpay_bootstrap_login',
           'auth.bootstrap_initial_super_admin(uuid,text,text,text)',
           'EXECUTE'
       )
       OR has_table_privilege('w2cpay_bootstrap_login', 'auth.users', 'SELECT,INSERT,UPDATE,DELETE')
       OR has_table_privilege('w2cpay_bootstrap_login', 'auth.roles', 'SELECT,INSERT,UPDATE,DELETE')
       OR has_table_privilege(
           'w2cpay_bootstrap_login',
           'auth.user_role_bindings',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
           'w2cpay_bootstrap_login',
           'auth.bootstrap_initialization',
           'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'
       ) THEN
        RAISE EXCEPTION 'bootstrap login is absent or has privileges beyond the one-shot function';
    END IF;
    IF has_table_privilege('w2cpay_api_login', 'auth.users', 'INSERT')
       OR has_any_column_privilege('w2cpay_api_login', 'auth.users', 'UPDATE')
       OR has_table_privilege('w2cpay_api_login', 'auth.roles', 'INSERT,UPDATE')
       OR has_table_privilege('w2cpay_api_login', 'auth.permissions', 'INSERT,UPDATE')
       OR has_table_privilege('w2cpay_api_login', 'auth.role_permissions', 'INSERT,UPDATE')
       OR has_table_privilege('w2cpay_api_login', 'auth.user_role_bindings', 'INSERT,UPDATE')
       OR has_column_privilege(
           'w2cpay_api_login', 'auth.users', 'password_hash', 'SELECT'
       ) THEN
        RAISE EXCEPTION 'real API login retains a forbidden direct RBAC privilege';
    END IF;
    IF NOT has_column_privilege('w2cpay_api_login', 'auth.users', 'id', 'SELECT') THEN
        RAISE EXCEPTION 'real API login lost its non-secret user catalog read privilege';
    END IF;
END
$test$;

SET ROLE w2cpay_api_login;

DO $test$
BEGIN
    BEGIN
        INSERT INTO auth.users (
            id, username, email, password_hash, role, status
        )
        VALUES (
            '00000000-0000-7000-8000-000000000001',
            'forbidden-user',
            'forbidden-user@example.com',
            '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
            'SUPER_ADMIN',
            'ACTIVE'
        );
        RAISE EXCEPTION 'direct API user INSERT unexpectedly succeeded';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        UPDATE auth.users SET status = 'DISABLED' WHERE false;
        RAISE EXCEPTION 'direct API user UPDATE unexpectedly succeeded';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        INSERT INTO auth.roles (code, name, scope_type, is_system)
        VALUES ('FORBIDDEN_ROLE', 'Forbidden', 'PLATFORM', false);
        RAISE EXCEPTION 'direct API role INSERT unexpectedly succeeded';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        INSERT INTO auth.user_role_bindings (
            user_id, role_id, merchant_id, scope
        )
        VALUES (
            '00000000-0000-7000-8000-000000000001',
            '00000000-0000-7000-8000-000000000002',
            NULL,
            '{}'::jsonb
        );
        RAISE EXCEPTION 'direct API role binding INSERT unexpectedly succeeded';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $test$
DECLARE
    platform_role_id uuid;
    merchant_role_id uuid;
    caught_constraint text;
    platform_scope_rejected boolean := false;
    merchant_scope_rejected boolean := false;
BEGIN
    SELECT id INTO platform_role_id
    FROM auth.roles WHERE code = 'SUPER_ADMIN';
    SELECT id INTO merchant_role_id
    FROM auth.roles WHERE code = 'MERCHANT_ADMIN';

    BEGIN
        INSERT INTO auth.user_role_bindings (
            user_id, role_id, merchant_id, scope
        )
        VALUES (
            '00000000-0000-7000-8000-000000000010',
            platform_role_id,
            '00000000-0000-7000-8000-000000000011',
            '{}'::jsonb
        );
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS caught_constraint = CONSTRAINT_NAME;
            platform_scope_rejected :=
                caught_constraint = 'ck_user_role_binding_role_scope';
    END;

    caught_constraint := NULL;
    BEGIN
        INSERT INTO auth.user_role_bindings (
            user_id, role_id, merchant_id, scope
        )
        VALUES (
            '00000000-0000-7000-8000-000000000012',
            merchant_role_id,
            NULL,
            '{}'::jsonb
        );
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS caught_constraint = CONSTRAINT_NAME;
            merchant_scope_rejected :=
                caught_constraint = 'ck_user_role_binding_role_scope';
    END;

    IF NOT platform_scope_rejected OR NOT merchant_scope_rejected THEN
        RAISE EXCEPTION 'database role-binding scope guard is ineffective';
    END IF;
END
$test$;

CREATE FUNCTION audit.test_reject_initial_admin_audit()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF NEW.action = 'auth.initial_admin.created' THEN
        RAISE EXCEPTION 'injected audit failure';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER trg_test_reject_initial_admin_audit
BEFORE INSERT ON audit.audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit.test_reject_initial_admin_audit();

RESET ROLE;
SET ROLE w2cpay_bootstrap_login;

DO $test$
DECLARE
    failed_as_expected boolean := false;
BEGIN
    BEGIN
        PERFORM auth.bootstrap_initial_super_admin(
            '00000000-0000-7000-8000-000000000003',
            'rollback-admin',
            'rollback-admin@example.com',
            '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef'
        );
    EXCEPTION
        WHEN raise_exception THEN
            failed_as_expected := true;
    END;
    IF NOT failed_as_expected THEN
        RAISE EXCEPTION 'injected late bootstrap failure did not propagate';
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DROP TRIGGER trg_test_reject_initial_admin_audit ON audit.audit_logs;
DROP FUNCTION audit.test_reject_initial_admin_audit();

RESET ROLE;

DO $test$
BEGIN
    IF EXISTS (
        SELECT 1 FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000000003'
    ) OR EXISTS (
        SELECT 1 FROM auth.user_role_bindings
        WHERE user_id = '00000000-0000-7000-8000-000000000003'
    ) OR EXISTS (
        SELECT 1 FROM audit.audit_logs
        WHERE resource_id = '00000000-0000-7000-8000-000000000003'
    ) OR EXISTS (
        SELECT 1 FROM auth.bootstrap_initialization
    ) THEN
        RAISE EXCEPTION 'late bootstrap failure left partial database state';
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_bootstrap_login;

SELECT auth.bootstrap_initial_super_admin(
    '00000000-0000-7000-8000-000000000004',
    'Bootstrap-Admin',
    'Bootstrap-Admin@Example.com',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef'
);

DO $test$
DECLARE
    caught_constraint text;
    duplicate_rejected boolean := false;
BEGIN
    BEGIN
        PERFORM auth.bootstrap_initial_super_admin(
            '00000000-0000-7000-8000-000000000005',
            'another-admin',
            'another-admin@example.com',
            '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef'
        );
    EXCEPTION
        WHEN unique_violation THEN
            GET STACKED DIAGNOSTICS caught_constraint = CONSTRAINT_NAME;
            IF caught_constraint <> 'uq_initial_super_admin' THEN
                RAISE;
            END IF;
            duplicate_rejected := true;
    END;
    IF NOT duplicate_rejected THEN
        RAISE EXCEPTION 'a second initial super administrator was accepted';
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.users
SET status = 'DISABLED', updated_at = clock_timestamp()
WHERE id = '00000000-0000-7000-8000-000000000004';

RESET ROLE;
SET ROLE w2cpay_bootstrap_login;

DO $test$
DECLARE
    caught_constraint text;
    disabled_history_rejected boolean := false;
BEGIN
    BEGIN
        PERFORM auth.bootstrap_initial_super_admin(
            '00000000-0000-7000-8000-000000000006',
            'replacement-admin',
            'replacement-admin@example.com',
            '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef'
        );
    EXCEPTION
        WHEN unique_violation THEN
            GET STACKED DIAGNOSTICS caught_constraint = CONSTRAINT_NAME;
            disabled_history_rejected :=
                caught_constraint = 'uq_initial_super_admin';
    END;
    IF NOT disabled_history_rejected THEN
        RAISE EXCEPTION 'disabled bootstrap history allowed another initial administrator';
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.users
SET status = 'ACTIVE', updated_at = clock_timestamp()
WHERE id = '00000000-0000-7000-8000-000000000004';

RESET ROLE;

SAVEPOINT bootstrap_hard_delete_test;

SET ROLE w2cpay_table_owner;

DELETE FROM auth.user_role_bindings
WHERE user_id = '00000000-0000-7000-8000-000000000004';
DELETE FROM auth.users
WHERE id = '00000000-0000-7000-8000-000000000004';

RESET ROLE;
SET ROLE w2cpay_bootstrap_login;

DO $test$
DECLARE
    caught_constraint text;
    hard_delete_history_rejected boolean := false;
BEGIN
    BEGIN
        PERFORM auth.bootstrap_initial_super_admin(
            '00000000-0000-7000-8000-000000000007',
            'hard-delete-replacement',
            'hard-delete-replacement@example.com',
            '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef'
        );
    EXCEPTION
        WHEN unique_violation THEN
            GET STACKED DIAGNOSTICS caught_constraint = CONSTRAINT_NAME;
            hard_delete_history_rejected :=
                caught_constraint = 'uq_initial_super_admin';
    END;
    IF NOT hard_delete_history_rejected THEN
        RAISE EXCEPTION
            'hard-deleted bootstrap user and binding reopened initialization';
    END IF;
END
$test$;

RESET ROLE;
ROLLBACK TO SAVEPOINT bootstrap_hard_delete_test;
RELEASE SAVEPOINT bootstrap_hard_delete_test;

SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    delete_rejected boolean := false;
    trigger_disable_rejected boolean := false;
BEGIN
    BEGIN
        DELETE FROM auth.bootstrap_initialization WHERE singleton;
    EXCEPTION
        WHEN insufficient_privilege THEN
            delete_rejected := true;
    END;

    BEGIN
        EXECUTE
            'ALTER TABLE auth.bootstrap_initialization ' ||
            'DISABLE TRIGGER trg_bootstrap_initialization_immutable';
    EXCEPTION
        WHEN insufficient_privilege THEN
            trigger_disable_rejected := true;
    END;

    IF NOT delete_rejected OR NOT trigger_disable_rejected THEN
        RAISE EXCEPTION
            'state owner can delete the bootstrap singleton or disable its trigger';
    END IF;
END
$test$;

RESET ROLE;

DO $test$
DECLARE
    audit_payload jsonb;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM auth.users AS u
        JOIN auth.user_role_bindings AS urb
          ON urb.user_id = u.id
         AND urb.merchant_id IS NULL
        JOIN auth.roles AS r
          ON r.id = urb.role_id
         AND r.code = 'SUPER_ADMIN'
         AND r.scope_type = 'PLATFORM'
        WHERE u.id = '00000000-0000-7000-8000-000000000004'
          AND u.username = 'bootstrap-admin'
          AND u.email = 'bootstrap-admin@example.com'
          AND u.status = 'ACTIVE'
          AND NOT u.two_factor_enabled
    ) THEN
        RAISE EXCEPTION 'bootstrap user or platform role binding is invalid';
    END IF;

    SELECT new_data INTO audit_payload
    FROM audit.audit_logs
    WHERE action = 'auth.initial_admin.created'
      AND resource_id = '00000000-0000-7000-8000-000000000004';

    IF audit_payload IS NULL
       OR audit_payload ? 'password'
       OR audit_payload ? 'password_hash'
       OR audit_payload::text LIKE '%argon2id%' THEN
        RAISE EXCEPTION 'bootstrap audit record is missing or exposes password material';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM auth.bootstrap_initialization
        WHERE singleton
          AND initial_user_id = '00000000-0000-7000-8000-000000000004'
          AND evidence_source = 'FUNCTION'
    ) THEN
        RAISE EXCEPTION 'permanent bootstrap singleton was not recorded';
    END IF;
END
$test$;

ROLLBACK;

\echo '004_rbac_bootstrap_security.sql: PASS'
