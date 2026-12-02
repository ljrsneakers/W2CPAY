\set ON_ERROR_STOP on

-- Administrator login credential and lockout boundary tests.
-- Run against an isolated database migrated through 000009.

BEGIN;

SELECT to_regrole('w2cpay_auth') IS NOT NULL AS has_auth_capability
\gset

DO $test$
DECLARE
    function_name text;
    function_oid regprocedure;
    function_row record;
    expected_api_execute boolean;
    api_can_execute boolean;
    expected_auth_execute boolean;
    auth_can_execute boolean;
    has_initial_admin_totp_boundary boolean :=
        to_regprocedure(
            'auth.activate_initial_super_admin_totp(uuid,bigint,bytea,bytea,integer,bigint)'
        ) IS NOT NULL;
BEGIN
    FOREACH function_name IN ARRAY ARRAY[
        'auth.lookup_admin_login_credential(text)',
        'auth.record_admin_login_failure(text,inet)',
        'auth.record_admin_login_success(uuid,bigint,inet)'
    ]
    LOOP
        function_oid := to_regprocedure(function_name);
        IF function_oid IS NULL THEN
            RAISE EXCEPTION 'required admin-login function is missing: %',
                function_name;
        END IF;

        SELECT p.proowner, p.prosecdef, p.proconfig
        INTO function_row
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid = function_oid;

        IF function_row.proowner <> 'w2cpay_state_owner'::regrole
           OR function_row.prosecdef IS DISTINCT FROM true
           OR function_row.proconfig IS DISTINCT FROM
              ARRAY['search_path=pg_catalog, auth, pg_temp']::text[] THEN
            RAISE EXCEPTION
                'unsafe owner, SECURITY DEFINER flag, or search_path: %',
                function_name;
        END IF;

        -- 000010 deliberately removes the API role's ability to reset login
        -- state independently. The MFA-bound session function owns that
        -- bookkeeping after the challenge has been consumed.
        IF to_regrole('w2cpay_auth') IS NOT NULL THEN
            expected_api_execute := false;
            expected_auth_execute :=
                function_name <>
                    'auth.record_admin_login_success(uuid,bigint,inet)';
        ELSE
            expected_api_execute :=
                function_name <>
                    'auth.record_admin_login_success(uuid,bigint,inet)'
                OR to_regprocedure(
                    'auth.create_admin_login_mfa_challenge(' ||
                    'uuid,bigint,inet,integer,integer)'
                ) IS NULL;
            expected_auth_execute := false;
        END IF;
        api_can_execute := has_function_privilege(
            'w2cpay_api', function_oid, 'EXECUTE'
        );
        auth_can_execute :=
            to_regrole('w2cpay_auth') IS NOT NULL
            AND has_function_privilege(
                'w2cpay_auth', function_oid, 'EXECUTE'
            );

        IF api_can_execute IS DISTINCT FROM expected_api_execute
           OR auth_can_execute IS DISTINCT FROM expected_auth_execute
           OR has_function_privilege(
            'w2cpay_watcher', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_worker', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_readonly', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_backup', function_oid, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'admin-login function EXECUTE ACL is unsafe: %',
                function_name;
        END IF;
    END LOOP;

    IF (
        SELECT p.provolatile <> 's'
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid =
            'auth.lookup_admin_login_credential(text)'::regprocedure
    ) THEN
        RAISE EXCEPTION 'credential lookup is not declared STABLE';
    END IF;

    IF has_column_privilege(
        'w2cpay_api', 'auth.users', 'password_hash', 'SELECT'
    ) OR has_column_privilege(
        'w2cpay_api', 'auth.users', 'credential_version', 'SELECT'
    ) OR has_any_column_privilege(
        'w2cpay_api', 'auth.users', 'UPDATE'
    ) THEN
        RAISE EXCEPTION
            'API retains password-hash read or direct user-update privilege';
    END IF;

    IF NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'failed_login_count', 'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'locked_until', 'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'last_login_ip', 'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'last_login_at', 'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'updated_at', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'password_hash', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'status', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'two_factor_enabled', 'UPDATE'
    ) IS DISTINCT FROM has_initial_admin_totp_boundary
      OR has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'credential_version', 'UPDATE'
    ) IS DISTINCT FROM has_initial_admin_totp_boundary THEN
        RAISE EXCEPTION 'state-owner auth.users column ACL is unsafe';
    END IF;

    IF position(
        'FOR UPDATE' IN upper(pg_get_functiondef(
            'auth.record_admin_login_failure(text,inet)'::regprocedure
        ))
    ) = 0 THEN
        RAISE EXCEPTION
            'login failure function does not lock the account row';
    END IF;
END
$test$;

SET ROLE w2cpay_table_owner;

INSERT INTO auth.users (
    id,
    username,
    email,
    password_hash,
    status,
    two_factor_enabled,
    failed_login_count,
    locked_until,
    created_at,
    updated_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000000701',
        'login-active',
        'login-active@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
        'ACTIVE',
        false,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000702',
        'login-mfa',
        'login-mfa@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$1123456789abcdef$1123456789abcdef0123456789abcdef',
        'ACTIVE',
        true,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000703',
        'login-locked',
        'login-locked@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$2123456789abcdef$2123456789abcdef0123456789abcdef',
        'ACTIVE',
        true,
        5,
        clock_timestamp() + interval '1 hour',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000704',
        'login-disabled',
        'login-disabled@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$3123456789abcdef$3123456789abcdef0123456789abcdef',
        'DISABLED',
        false,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000705',
        'login-expired-lock',
        'login-expired-lock@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$4123456789abcdef$4123456789abcdef0123456789abcdef',
        'ACTIVE',
        false,
        5,
        clock_timestamp() - interval '1 hour',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000706',
        'login-manual-lock',
        'login-manual-lock@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$5123456789abcdef$5123456789abcdef0123456789abcdef',
        'LOCKED',
        false,
        2,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000707',
        'login-cross-collision',
        'collision-owner-a@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$6123456789abcdef$6123456789abcdef0123456789abcdef',
        'ACTIVE',
        false,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000708',
        'collision-owner-b',
        'login-cross-collision',
        '$argon2id$v=19$m=65536,t=3,p=2$7123456789abcdef$7123456789abcdef0123456789abcdef',
        'ACTIVE',
        false,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    );

RESET ROLE;
SET ROLE w2cpay_api;

DO $test$
DECLARE
    denied_count integer := 0;
    exposed_hash text;
    exposed_version bigint;
BEGIN
    BEGIN
        SELECT password_hash
        INTO exposed_hash
        FROM auth.users
        WHERE username = 'login-active';
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        SELECT credential_version
        INTO exposed_version
        FROM auth.users
        WHERE username = 'login-active';
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        UPDATE auth.users
        SET failed_login_count = 999
        WHERE username = 'login-active';
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        UPDATE auth.users
        SET password_hash = 'forbidden'
        WHERE username = 'login-active';
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    IF denied_count <> 4
       OR exposed_hash IS NOT NULL
       OR exposed_version IS NOT NULL THEN
        RAISE EXCEPTION
            'direct credential read/write boundary was bypassed: % denials',
            denied_count;
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;
GRANT SELECT ON auth.auth_security_events TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
    v_user_id uuid;
    v_password_hash text;
    v_mfa boolean;
    v_credential_version bigint;
BEGIN
    SELECT
        c.result_status,
        c.result_user_id,
        c.result_password_hash,
        c.result_two_factor_enabled,
        c.result_credential_version
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential('  LOGIN-ACTIVE  ') AS c;

    IF v_status <> 'FOUND'
       OR v_user_id <> '00000000-0000-7000-8000-000000000701'
       OR v_password_hash NOT LIKE '$argon2id$v=19$%'
       OR v_mfa IS DISTINCT FROM false
       OR v_credential_version <> 1 THEN
        RAISE EXCEPTION 'normalized username lookup failed';
    END IF;

    SELECT
        c.result_status,
        c.result_user_id,
        c.result_password_hash,
        c.result_two_factor_enabled,
        c.result_credential_version
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential(
        'LOGIN-MFA@EXAMPLE.COM'
    ) AS c;

    IF v_status <> 'FOUND'
       OR v_user_id <> '00000000-0000-7000-8000-000000000702'
       OR v_password_hash IS NULL
       OR v_mfa IS DISTINCT FROM true
       OR v_credential_version <> 1 THEN
        RAISE EXCEPTION 'case-insensitive email lookup failed';
    END IF;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential('missing-user');
    IF v_status <> 'NOT_FOUND'
       OR v_user_id IS NOT NULL
       OR v_password_hash IS NOT NULL
       OR v_mfa IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'unknown identifier leaked credential state';
    END IF;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential('login-disabled');
    IF v_status <> 'INACTIVE'
       OR v_user_id IS NOT NULL
       OR v_password_hash IS NOT NULL
       OR v_mfa IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'disabled account leaked credential state';
    END IF;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential('login-locked');
    IF v_status <> 'LOCKED'
       OR v_user_id IS NOT NULL
       OR v_password_hash IS NOT NULL
       OR v_mfa IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'temporarily locked account leaked credential state';
    END IF;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential('login-manual-lock');
    IF v_status <> 'INACTIVE'
       OR v_user_id IS NOT NULL
       OR v_password_hash IS NOT NULL
       OR v_mfa IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'manual lock did not fail closed';
    END IF;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential('login-cross-collision');
    IF v_status <> 'NOT_FOUND'
       OR v_user_id IS NOT NULL
       OR v_password_hash IS NOT NULL
       OR v_mfa IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'ambiguous identifier did not fail closed';
    END IF;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_password_hash,
        v_mfa,
        v_credential_version
    FROM auth.lookup_admin_login_credential(E'bad\nidentifier');
    IF v_status <> 'INVALID_INPUT'
       OR v_user_id IS NOT NULL
       OR v_password_hash IS NOT NULL
       OR v_mfa IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'invalid identifier was accepted';
    END IF;
END
$test$;

DO $test$
DECLARE
    v_status text;
    v_count integer;
    v_locked_until timestamptz;
    v_first_lock timestamptz;
    v_event_count integer;
    failure_number integer;
BEGIN
    SELECT *
    INTO v_status, v_count, v_locked_until
    FROM auth.record_admin_login_failure(
        'missing-user', '192.0.2.70'
    );
    IF v_status <> 'NOT_FOUND'
       OR v_count IS NOT NULL
       OR v_locked_until IS NOT NULL THEN
        RAISE EXCEPTION 'unknown failure result is unsafe';
    END IF;

    SELECT *
    INTO v_status, v_count, v_locked_until
    FROM auth.record_admin_login_failure(
        'login-disabled', '192.0.2.70'
    );
    IF v_status <> 'INACTIVE'
       OR v_count IS NOT NULL
       OR v_locked_until IS NOT NULL THEN
        RAISE EXCEPTION 'disabled-account failure did not fail closed';
    END IF;

    SELECT *
    INTO v_status, v_count, v_locked_until
    FROM auth.record_admin_login_failure(
        'login-active', '192.0.2.0/24'::inet
    );
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'non-host request IP was accepted';
    END IF;

    FOR failure_number IN 1..4
    LOOP
        SELECT *
        INTO v_status, v_count, v_locked_until
        FROM auth.record_admin_login_failure(
            'login-active', '192.0.2.70'
        );

        IF v_status <> 'RECORDED'
           OR v_count <> failure_number
           OR v_locked_until IS NOT NULL THEN
            RAISE EXCEPTION
                'failure % produced %, %, %',
                failure_number, v_status, v_count, v_locked_until;
        END IF;
    END LOOP;

    SELECT *
    INTO v_status, v_count, v_locked_until
    FROM auth.record_admin_login_failure(
        'login-active', '192.0.2.70'
    );
    IF v_status <> 'RECORDED'
       OR v_count <> 5
       OR v_locked_until NOT BETWEEN
            statement_timestamp() + interval '14 minutes'
            AND statement_timestamp() + interval '16 minutes' THEN
        RAISE EXCEPTION
            'fifth failure did not start the expected lock: %, %, %',
            v_status, v_count, v_locked_until;
    END IF;
    v_first_lock := v_locked_until;

    SELECT *
    INTO v_status, v_count, v_locked_until
    FROM auth.record_admin_login_failure(
        'login-active', '192.0.2.71'
    );
    IF v_status <> 'LOCKED'
       OR v_count <> 5
       OR v_locked_until IS DISTINCT FROM v_first_lock THEN
        RAISE EXCEPTION
            'live lock was incremented or extended: %, %, %',
            v_status, v_count, v_locked_until;
    END IF;

    SELECT count(*)
    INTO v_event_count
    FROM auth.auth_security_events AS e
    WHERE e.user_id = '00000000-0000-7000-8000-000000000701'
      AND e.event_type = 'auth.login.failed';
    IF v_event_count <> 5 THEN
        RAISE EXCEPTION 'expected 5 failed-login events, found %',
            v_event_count;
    END IF;

    SELECT *
    INTO v_status, v_count, v_locked_until
    FROM auth.record_admin_login_failure(
        'login-expired-lock', '2001:db8::70'
    );
    IF v_status <> 'RECORDED'
       OR v_count <> 1
       OR v_locked_until IS NOT NULL THEN
        RAISE EXCEPTION
            'expired lock did not begin a fresh failure window';
    END IF;
END
$test$;

-- Exercise the 000009 function's state-transition semantics as its owner.
-- Its API EXECUTE boundary is asserted separately above and is intentionally
-- revoked once 000010 installs the MFA-bound session completion function.
RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
    v_user_id uuid;
    v_failed_login_count integer;
    v_locked_until timestamptz;
    v_last_login_ip inet;
    v_last_login_at timestamptz;
    v_event_count integer;
BEGIN
    SELECT *
    INTO v_status, v_user_id
    FROM auth.record_admin_login_success(
        '00000000-0000-7000-8000-000000000701',
        1,
        '192.0.2.80'
    );
    IF v_status <> 'LOCKED' OR v_user_id IS NOT NULL THEN
        RAISE EXCEPTION 'success bookkeeping bypassed a live lock';
    END IF;

    SELECT *
    INTO v_status, v_user_id
    FROM auth.record_admin_login_success(
        '00000000-0000-7000-8000-000000000704',
        1,
        '192.0.2.80'
    );
    IF v_status <> 'INACTIVE' OR v_user_id IS NOT NULL THEN
        RAISE EXCEPTION 'success bookkeeping bypassed disabled state';
    END IF;

    SELECT *
    INTO v_status, v_user_id
    FROM auth.record_admin_login_success(
        '00000000-0000-7000-8000-000000000799',
        1,
        '192.0.2.80'
    );
    IF v_status <> 'NOT_FOUND' OR v_user_id IS NOT NULL THEN
        RAISE EXCEPTION 'unknown success bookkeeping result is unsafe';
    END IF;

    SELECT *
    INTO v_status, v_user_id
    FROM auth.record_admin_login_success(
        '00000000-0000-7000-8000-000000000705',
        1,
        '2001:db8::80'
    );
    IF v_status <> 'RECORDED'
       OR v_user_id <> '00000000-0000-7000-8000-000000000705' THEN
        RAISE EXCEPTION 'valid success bookkeeping failed';
    END IF;

    RESET ROLE;
    SET ROLE w2cpay_table_owner;

    SELECT
        u.failed_login_count,
        u.locked_until,
        u.last_login_ip,
        u.last_login_at
    INTO
        v_failed_login_count,
        v_locked_until,
        v_last_login_ip,
        v_last_login_at
    FROM auth.users AS u
    WHERE u.id = '00000000-0000-7000-8000-000000000705';

    IF v_failed_login_count <> 0
       OR v_locked_until IS NOT NULL
       OR v_last_login_ip IS DISTINCT FROM '2001:db8::80'::inet
       OR v_last_login_at IS NULL THEN
        RAISE EXCEPTION
            'success did not reset and record login state';
    END IF;

    SELECT count(*)
    INTO v_event_count
    FROM auth.auth_security_events AS e
    WHERE e.user_id = '00000000-0000-7000-8000-000000000705'
      AND e.event_type = 'auth.login.succeeded'
      AND e.details->>'previous_failed_login_count' = '1';
    IF v_event_count <> 1 THEN
        RAISE EXCEPTION 'successful login security event is missing';
    END IF;

    RESET ROLE;
    SET ROLE w2cpay_table_owner;

    UPDATE auth.users
    SET
        credential_version = credential_version + 1,
        updated_at = clock_timestamp()
    WHERE id = '00000000-0000-7000-8000-000000000705';

    RESET ROLE;
    SET ROLE w2cpay_state_owner;

    SELECT *
    INTO v_status, v_user_id
    FROM auth.record_admin_login_success(
        '00000000-0000-7000-8000-000000000705',
        1,
        '2001:db8::81'
    );
    IF v_status <> 'STALE_CREDENTIAL' OR v_user_id IS NOT NULL THEN
        RAISE EXCEPTION
            'stale credential version completed login: %',
            v_status;
    END IF;

    SELECT *
    INTO v_status, v_user_id
    FROM auth.record_admin_login_success(
        '00000000-0000-7000-8000-000000000705',
        2,
        '192.0.2.0/24'::inet
    );
    IF v_status <> 'INVALID_INPUT' OR v_user_id IS NOT NULL THEN
        RAISE EXCEPTION 'success accepted a non-host request IP';
    END IF;
END
$test$;

RESET ROLE;

ROLLBACK;

\echo '007_admin_login_security.sql: PASS'
