\set ON_ERROR_STOP on

-- Authentication-session aggregate security and behavior tests.
-- Run against an isolated database migrated through 000008.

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
    hash_refresh_function regprocedure :=
        to_regprocedure(
            'auth.rotate_admin_refresh_token(' ||
            'bytea,uuid,bytea,timestamp with time zone,inet,bytea)'
        );
    hash_logout_function regprocedure :=
        to_regprocedure(
            'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'
        );
BEGIN
    FOREACH function_name IN ARRAY ARRAY[
        'auth.create_auth_session(uuid,uuid,uuid,uuid,bytea,inet,bytea,bytea,timestamp with time zone,timestamp with time zone,timestamp with time zone)',
        'auth.rotate_auth_refresh_token(uuid,uuid,bytea,uuid,bytea,timestamp with time zone,inet,bytea)',
        'auth.revoke_auth_session(uuid,uuid,uuid,text,inet,bytea)'
    ]
    LOOP
        function_oid := to_regprocedure(function_name);
        IF function_oid IS NULL THEN
            RAISE EXCEPTION 'required auth function is missing: %', function_name;
        END IF;

        SELECT
            p.proowner,
            p.prosecdef,
            p.proconfig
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

        -- 000010 replaces direct session creation with an MFA-challenge-bound
        -- wrapper. 000012 replaces caller-scoped refresh rotation and 000013
        -- replaces caller-scoped logout with hash-only HTTP boundaries; the
        -- owner-only primitives remain for their v8 aggregate tests below.
        IF to_regrole('w2cpay_auth') IS NOT NULL THEN
            expected_api_execute := false;
            expected_auth_execute := CASE
                WHEN function_name LIKE 'auth.create_auth_session(%'
                    THEN false
                WHEN function_name LIKE
                    'auth.rotate_auth_refresh_token(%'
                    THEN hash_refresh_function IS NULL
                WHEN function_name LIKE
                    'auth.revoke_auth_session(%'
                    THEN hash_logout_function IS NULL
                ELSE true
            END;
        ELSE
            expected_api_execute :=
                function_name NOT LIKE 'auth.create_auth_session(%'
                OR to_regprocedure(
                    'auth.create_admin_auth_session(' ||
                    'uuid,bigint,uuid,uuid,uuid,uuid,bytea,inet,bytea,bytea,' ||
                    'timestamp with time zone,timestamp with time zone,' ||
                    'timestamp with time zone)'
                ) IS NULL;
            expected_auth_execute := false;
        END IF;
        api_can_execute := has_function_privilege(
            'w2cpay_api',
            function_oid,
            'EXECUTE'
        );
        auth_can_execute :=
            to_regrole('w2cpay_auth') IS NOT NULL
            AND has_function_privilege(
                'w2cpay_auth',
                function_oid,
                'EXECUTE'
            );

        IF api_can_execute IS DISTINCT FROM expected_api_execute
           OR auth_can_execute IS DISTINCT FROM expected_auth_execute
           OR has_function_privilege(
            'w2cpay_watcher',
            function_oid,
            'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_worker',
            function_oid,
            'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_readonly',
            function_oid,
            'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_backup',
            function_oid,
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'auth function EXECUTE ACL is unsafe: %', function_name;
        END IF;
    END LOOP;

    IF hash_refresh_function IS NOT NULL THEN
        SELECT
            p.proowner,
            p.prosecdef,
            p.proconfig
        INTO function_row
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid = hash_refresh_function;

        IF function_row.proowner <> 'w2cpay_state_owner'::regrole
           OR function_row.prosecdef IS DISTINCT FROM true
           OR function_row.proconfig IS DISTINCT FROM
              ARRAY['search_path=pg_catalog, auth, pg_temp']::text[]
           OR NOT has_function_privilege(
               'w2cpay_auth', hash_refresh_function, 'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_api', hash_refresh_function, 'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_watcher', hash_refresh_function, 'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_worker', hash_refresh_function, 'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_readonly', hash_refresh_function, 'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_backup', hash_refresh_function, 'EXECUTE'
           ) THEN
            RAISE EXCEPTION
                'v12 hash-only refresh function boundary is unsafe';
        END IF;
    END IF;

    IF has_table_privilege(
        'w2cpay_api', 'auth.auth_sessions', 'INSERT,UPDATE'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.auth_refresh_tokens', 'INSERT,UPDATE'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.auth_security_events', 'INSERT,UPDATE'
    ) OR has_any_column_privilege(
        'w2cpay_api', 'auth.auth_sessions', 'INSERT,UPDATE'
    ) OR has_any_column_privilege(
        'w2cpay_api', 'auth.auth_refresh_tokens', 'INSERT,UPDATE'
    ) OR has_any_column_privilege(
        'w2cpay_api', 'auth.auth_security_events', 'INSERT,UPDATE'
    ) THEN
        RAISE EXCEPTION 'API retains a direct authentication-state write ACL';
    END IF;

    IF NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.auth_sessions', 'SELECT,INSERT,UPDATE'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'auth.auth_refresh_tokens',
        'SELECT,INSERT,UPDATE'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.auth_security_events', 'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'auth.auth_sessions',
        'DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'auth.auth_refresh_tokens',
        'DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'auth.auth_security_events',
        'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'updated_at', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'status', 'UPDATE'
    ) OR (
        to_regprocedure(
            'auth.record_admin_login_failure(text,inet)'
        ) IS NULL
        AND has_column_privilege(
            'w2cpay_state_owner', 'auth.users', 'locked_until', 'UPDATE'
        )
    ) OR has_column_privilege(
        'w2cpay_state_owner', 'auth.users', 'password_hash', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'state owner authentication-table ACL is unsafe';
    END IF;
END
$test$;

SET ROLE w2cpay_table_owner;

INSERT INTO auth.users (
    id,
    username,
    email,
    password_hash,
    role,
    status,
    two_factor_enabled,
    failed_login_count,
    locked_until,
    created_at,
    updated_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000000101',
        'auth-session-active',
        'auth-session-active@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
        NULL,
        'ACTIVE',
        true,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000102',
        'auth-session-disabled',
        'auth-session-disabled@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
        NULL,
        'DISABLED',
        true,
        0,
        NULL,
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000103',
        'auth-session-locked',
        'auth-session-locked@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
        NULL,
        'ACTIVE',
        true,
        1,
        clock_timestamp() + interval '1 hour',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000104',
        'auth-session-no-mfa',
        'auth-session-no-mfa@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
        NULL,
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
BEGIN
    BEGIN
        INSERT INTO auth.auth_sessions (
            id, user_id, family_id, created_ip, user_agent_hash, expires_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000291',
            '00000000-0000-7000-8000-000000000101',
            '00000000-0000-7000-8000-000000000391',
            '192.0.2.10',
            decode(repeat('91', 32), 'hex'),
            clock_timestamp() + interval '1 hour'
        );
    EXCEPTION
        WHEN insufficient_privilege THEN denied_count := denied_count + 1;
    END;

    BEGIN
        UPDATE auth.auth_sessions SET status = 'REVOKED' WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN denied_count := denied_count + 1;
    END;

    BEGIN
        INSERT INTO auth.auth_refresh_tokens (
            id, session_id, family_id, token_hash, expires_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000491',
            '00000000-0000-7000-8000-000000000291',
            '00000000-0000-7000-8000-000000000391',
            decode(repeat('92', 32), 'hex'),
            clock_timestamp() + interval '1 hour'
        );
    EXCEPTION
        WHEN insufficient_privilege THEN denied_count := denied_count + 1;
    END;

    BEGIN
        UPDATE auth.auth_refresh_tokens SET status = 'REVOKED' WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN denied_count := denied_count + 1;
    END;

    BEGIN
        INSERT INTO auth.auth_security_events (event_type)
        VALUES ('forbidden.direct.write');
    EXCEPTION
        WHEN insufficient_privilege THEN denied_count := denied_count + 1;
    END;

    BEGIN
        UPDATE auth.auth_security_events
        SET event_type = 'forbidden.direct.update'
        WHERE false;
    EXCEPTION
        WHEN insufficient_privilege THEN denied_count := denied_count + 1;
    END;

    IF denied_count <> 6 THEN
        RAISE EXCEPTION
            'only % of 6 direct authentication-state writes were denied',
            denied_count;
    END IF;
END
$test$;

-- The 000008 primitive is exercised as its owner. Its API EXECUTE ACL is
-- asserted above and is intentionally revoked by 000010.
RESET ROLE;
SET ROLE w2cpay_table_owner;
GRANT SELECT ON auth.auth_security_events TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-4000-8000-000000000210',
        '00000000-0000-7000-8000-000000000310',
        '00000000-0000-7000-8000-000000000410',
        decode(repeat('10', 32), 'hex'),
        '192.0.2.10',
        NULL,
        decode(repeat('a1', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'non-v7 session ID was accepted: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000211',
        '00000000-0000-7000-8000-000000000311',
        '00000000-0000-7000-8000-000000000411',
        decode(repeat('11', 31), 'hex'),
        '192.0.2.0/24',
        NULL,
        decode(repeat('a1', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'invalid hash/network IP was accepted: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000102',
        '00000000-0000-7000-8000-000000000212',
        '00000000-0000-7000-8000-000000000312',
        '00000000-0000-7000-8000-000000000412',
        decode(repeat('12', 32), 'hex'),
        '192.0.2.12',
        NULL,
        decode(repeat('a2', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'USER_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'disabled user received a session: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000103',
        '00000000-0000-7000-8000-000000000213',
        '00000000-0000-7000-8000-000000000313',
        '00000000-0000-7000-8000-000000000413',
        decode(repeat('13', 32), 'hex'),
        '192.0.2.13',
        NULL,
        decode(repeat('a3', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'USER_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'locked user received a session: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000214',
        '00000000-0000-7000-8000-000000000314',
        '00000000-0000-7000-8000-000000000414',
        decode(repeat('14', 32), 'hex'),
        '192.0.2.14',
        NULL,
        decode(repeat('a4', 32), 'hex'),
        NULL,
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'MFA_REQUIRED' THEN
        RAISE EXCEPTION
            'MFA-enabled user received an unauthenticated ACTIVE session: %',
            v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000104',
        '00000000-0000-7000-8000-000000000215',
        '00000000-0000-7000-8000-000000000315',
        '00000000-0000-7000-8000-000000000415',
        decode(repeat('15', 32), 'hex'),
        '192.0.2.15',
        NULL,
        decode(repeat('a5', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION
            'non-MFA user received a false MFA-satisfied marker: %',
            v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000104',
        '00000000-0000-7000-8000-000000000216',
        '00000000-0000-7000-8000-000000000316',
        '00000000-0000-7000-8000-000000000416',
        decode(repeat('16', 32), 'hex'),
        '192.0.2.16',
        NULL,
        decode(repeat('a6', 32), 'hex'),
        NULL,
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'CREATED' THEN
        RAISE EXCEPTION
            'non-MFA user could not create a correctly unmarked session: %',
            v_status;
    END IF;
END
$test$;

DO $test$
DECLARE
    v_status text;
    v_session_id uuid;
    v_refresh_token_id uuid;
BEGIN
    SELECT
        c.result_status,
        c.result_session_id,
        c.result_refresh_token_id
    INTO v_status, v_session_id, v_refresh_token_id
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000201',
        '00000000-0000-7000-8000-000000000301',
        '00000000-0000-7000-8000-000000000401',
        decode(repeat('11', 32), 'hex'),
        '192.0.2.21',
        decode(repeat('d1', 32), 'hex'),
        decode(repeat('a1', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;

    IF v_status <> 'CREATED'
       OR v_session_id <> '00000000-0000-7000-8000-000000000201'
       OR v_refresh_token_id <> '00000000-0000-7000-8000-000000000401' THEN
        RAISE EXCEPTION 'valid session creation failed: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000201',
        '00000000-0000-7000-8000-000000000301',
        '00000000-0000-7000-8000-000000000401',
        decode(repeat('11', 32), 'hex'),
        '192.0.2.21',
        decode(repeat('d1', 32), 'hex'),
        decode(repeat('a1', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;

    IF v_status <> 'CONFLICT' THEN
        RAISE EXCEPTION 'session/token collision was not atomic: %', v_status;
    END IF;
END
$test$;

DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000202',
        '00000000-0000-7000-8000-000000000302',
        '00000000-0000-7000-8000-000000000402',
        decode(repeat('22', 32), 'hex'),
        '192.0.2.22',
        NULL,
        decode(repeat('a2', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'CREATED' THEN
        RAISE EXCEPTION 'second test session creation failed: %', v_status;
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000202',
        '00000000-0000-7000-8000-000000000301',
        decode(repeat('11', 32), 'hex'),
        '00000000-0000-7000-8000-000000000501',
        decode(repeat('31', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.31',
        decode(repeat('b1', 32), 'hex')
    ) AS r;
    IF v_status <> 'SCOPE_MISMATCH' THEN
        RAISE EXCEPTION 'cross-session token use was accepted: %', v_status;
    END IF;

    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000201',
        '00000000-0000-7000-8000-000000000302',
        decode(repeat('11', 32), 'hex'),
        '00000000-0000-7000-8000-000000000502',
        decode(repeat('32', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.32',
        decode(repeat('b2', 32), 'hex')
    ) AS r;
    IF v_status <> 'SCOPE_MISMATCH' THEN
        RAISE EXCEPTION 'cross-family token use was accepted: %', v_status;
    END IF;

    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000201',
        '00000000-0000-7000-8000-000000000301',
        decode(repeat('99', 32), 'hex'),
        '00000000-0000-7000-8000-000000000503',
        decode(repeat('33', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.33',
        decode(repeat('b3', 32), 'hex')
    ) AS r;
    IF v_status <> 'TOKEN_NOT_FOUND' THEN
        RAISE EXCEPTION 'unknown refresh token status is unsafe: %', v_status;
    END IF;
END
$test$;

-- The session row lock serializes simultaneous contenders.  The first call is
-- the winning rotation; a second contender arriving with the same old token
-- must observe USED and persistently compromise the whole family.
DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000201',
        '00000000-0000-7000-8000-000000000301',
        decode(repeat('11', 32), 'hex'),
        '00000000-0000-7000-8000-000000000403',
        decode(repeat('33', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.41',
        decode(repeat('b1', 32), 'hex')
    ) AS r;
    IF v_status <> 'ROTATED' THEN
        RAISE EXCEPTION 'first refresh rotation failed: %', v_status;
    END IF;

    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000201',
        '00000000-0000-7000-8000-000000000301',
        decode(repeat('11', 32), 'hex'),
        '00000000-0000-7000-8000-000000000404',
        decode(repeat('44', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.42',
        decode(repeat('b2', 32), 'hex')
    ) AS r;
    IF v_status <> 'REUSE_DETECTED' THEN
        RAISE EXCEPTION 'duplicate refresh did not detect replay: %', v_status;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions AS s
        WHERE s.id = '00000000-0000-7000-8000-000000000201'
          AND s.status = 'COMPROMISED'
          AND s.compromised_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens AS old_token
        WHERE old_token.id = '00000000-0000-7000-8000-000000000401'
          AND old_token.status = 'USED'
          AND old_token.used_at IS NOT NULL
          AND old_token.reuse_detected_at IS NOT NULL
          AND old_token.replacement_token_id =
              '00000000-0000-7000-8000-000000000403'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens AS replacement
        WHERE replacement.id =
              '00000000-0000-7000-8000-000000000403'
          AND replacement.status = 'REVOKED'
          AND replacement.revoked_at IS NOT NULL
          AND replacement.parent_token_id =
              '00000000-0000-7000-8000-000000000401'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_security_events AS e
        WHERE e.session_id = '00000000-0000-7000-8000-000000000201'
          AND e.event_type = 'auth.refresh_token.reuse_detected'
    ) THEN
        RAISE EXCEPTION 'refresh replay did not atomically compromise the family';
    END IF;
END
$test$;

DO $test$
DECLARE
    v_status text;
BEGIN
    -- A collision in the new token ID/hash must roll back the inner rotation
    -- and leave the presented token ACTIVE.
    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000202',
        '00000000-0000-7000-8000-000000000302',
        decode(repeat('22', 32), 'hex'),
        '00000000-0000-7000-8000-000000000403',
        decode(repeat('52', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.52',
        decode(repeat('b2', 32), 'hex')
    ) AS r;
    IF v_status <> 'CONFLICT' OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000000402'
          AND status = 'ACTIVE'
          AND used_at IS NULL
          AND replacement_token_id IS NULL
    ) THEN
        RAISE EXCEPTION 'rotation collision left partial state: %', v_status;
    END IF;

    SELECT x.result_status
    INTO v_status
    FROM auth.revoke_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000202',
        '00000000-0000-7000-8000-000000000301',
        'LOGOUT',
        '192.0.2.53',
        decode(repeat('b3', 32), 'hex')
    ) AS x;
    IF v_status <> 'SCOPE_MISMATCH' THEN
        RAISE EXCEPTION 'cross-family revocation was accepted: %', v_status;
    END IF;

    SELECT x.result_status
    INTO v_status
    FROM auth.revoke_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000202',
        '00000000-0000-7000-8000-000000000302',
        'LOGOUT',
        '192.0.2.54',
        decode(repeat('b4', 32), 'hex')
    ) AS x;
    IF v_status <> 'REVOKED' THEN
        RAISE EXCEPTION 'session revocation failed: %', v_status;
    END IF;

    SELECT x.result_status
    INTO v_status
    FROM auth.revoke_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000202',
        '00000000-0000-7000-8000-000000000302',
        'LOGOUT',
        '192.0.2.55',
        decode(repeat('b5', 32), 'hex')
    ) AS x;
    IF v_status <> 'ALREADY_REVOKED' THEN
        RAISE EXCEPTION 'repeat revocation is not idempotent: %', v_status;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000000202'
          AND status = 'REVOKED'
          AND revoked_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000000402'
          AND status = 'REVOKED'
          AND revoked_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE session_id = '00000000-0000-7000-8000-000000000202'
          AND event_type = 'auth.session.revoked'
          AND details->>'reason' = 'LOGOUT'
    ) THEN
        RAISE EXCEPTION 'session revocation was not atomic';
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- Seed historical rows that are valid under the unchanged v2 schema but whose
-- session or refresh expiry is already in the past.
INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, created_ip, last_seen_ip,
    user_agent_hash, expires_at, created_at, updated_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000000204',
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000304',
        'ACTIVE',
        '192.0.2.64',
        '192.0.2.64',
        decode(repeat('c4', 32), 'hex'),
        clock_timestamp() - interval '1 hour',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '2 hours'
    ),
    (
        '00000000-0000-7000-8000-000000000205',
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000305',
        'ACTIVE',
        '192.0.2.65',
        '192.0.2.65',
        decode(repeat('c5', 32), 'hex'),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '2 hours'
    );

INSERT INTO auth.auth_refresh_tokens (
    id, session_id, family_id, token_hash, status, issued_at, expires_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000000406',
        '00000000-0000-7000-8000-000000000204',
        '00000000-0000-7000-8000-000000000304',
        decode(repeat('66', 32), 'hex'),
        'ACTIVE',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour'
    ),
    (
        '00000000-0000-7000-8000-000000000407',
        '00000000-0000-7000-8000-000000000205',
        '00000000-0000-7000-8000-000000000305',
        decode(repeat('77', 32), 'hex'),
        'ACTIVE',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour'
    );

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000204',
        '00000000-0000-7000-8000-000000000304',
        decode(repeat('66', 32), 'hex'),
        '00000000-0000-7000-8000-000000000506',
        decode(repeat('76', 32), 'hex'),
        clock_timestamp() + interval '30 minutes',
        '192.0.2.66',
        decode(repeat('c6', 32), 'hex')
    ) AS r;
    IF v_status <> 'SESSION_EXPIRED' OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000000204'
          AND status = 'EXPIRED'
    ) THEN
        RAISE EXCEPTION 'expired session was not closed: %', v_status;
    END IF;

    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000205',
        '00000000-0000-7000-8000-000000000305',
        decode(repeat('77', 32), 'hex'),
        '00000000-0000-7000-8000-000000000507',
        decode(repeat('87', 32), 'hex'),
        clock_timestamp() + interval '30 minutes',
        '192.0.2.67',
        decode(repeat('c7', 32), 'hex')
    ) AS r;
    IF v_status <> 'TOKEN_EXPIRED' OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000000407'
          AND status = 'EXPIRED'
    ) THEN
        RAISE EXCEPTION 'expired refresh token was not closed: %', v_status;
    END IF;
END
$test$;

-- Create a session while the user is active, disable the account, and prove a
-- subsequent refresh revokes the entire family in the same transaction.
RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT c.result_status
    INTO v_status
    FROM auth.create_auth_session(
        '00000000-0000-7000-8000-000000000101',
        '00000000-0000-7000-8000-000000000206',
        '00000000-0000-7000-8000-000000000306',
        '00000000-0000-7000-8000-000000000408',
        decode(repeat('88', 32), 'hex'),
        '192.0.2.68',
        NULL,
        decode(repeat('c8', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    ) AS c;
    IF v_status <> 'CREATED' THEN
        RAISE EXCEPTION 'inactive-user rotation fixture failed: %', v_status;
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.users
SET status = 'DISABLED', updated_at = clock_timestamp()
WHERE id = '00000000-0000-7000-8000-000000000101';

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
BEGIN
    SELECT r.result_status
    INTO v_status
    FROM auth.rotate_auth_refresh_token(
        '00000000-0000-7000-8000-000000000206',
        '00000000-0000-7000-8000-000000000306',
        decode(repeat('88', 32), 'hex'),
        '00000000-0000-7000-8000-000000000508',
        decode(repeat('98', 32), 'hex'),
        clock_timestamp() + interval '1 hour',
        '192.0.2.69',
        decode(repeat('c9', 32), 'hex')
    ) AS r;

    IF v_status <> 'USER_NOT_ACTIVE'
       OR NOT EXISTS (
           SELECT 1
           FROM auth.auth_sessions
           WHERE id = '00000000-0000-7000-8000-000000000206'
             AND status = 'REVOKED'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM auth.auth_refresh_tokens
           WHERE id = '00000000-0000-7000-8000-000000000408'
             AND status = 'REVOKED'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM auth.auth_security_events
           WHERE session_id = '00000000-0000-7000-8000-000000000206'
             AND event_type = 'auth.session.user_inactive'
       ) THEN
        RAISE EXCEPTION
            'disabled-user refresh did not atomically revoke the family: %',
            v_status;
    END IF;
END
$test$;

RESET ROLE;

DO $test$
BEGIN
    IF (
        SELECT count(*)
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000000201'
    ) <> 1 OR (
        SELECT count(*)
        FROM auth.auth_refresh_tokens
        WHERE session_id = '00000000-0000-7000-8000-000000000201'
    ) <> 2 OR (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE session_id = '00000000-0000-7000-8000-000000000201'
          AND event_type = 'auth.session.created'
    ) <> 1 OR EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE details::text LIKE '%11111111111111111111111111111111%'
           OR details ? 'token_hash'
           OR details ? 'refresh_token_hash'
    ) THEN
        RAISE EXCEPTION
            'session aggregate counts or security-event redaction are invalid';
    END IF;
END
$test$;

ROLLBACK;

\echo '006_auth_session_security.sql: PASS'
