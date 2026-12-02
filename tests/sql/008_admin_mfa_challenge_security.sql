\set ON_ERROR_STOP on

-- Administrator LOGIN TOTP challenge boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000010.

BEGIN;

DO $test$
DECLARE
    function_name text;
    function_oid regprocedure;
    function_row record;
    expected_api_execute boolean;
BEGIN
    FOREACH function_name IN ARRAY ARRAY[
        'auth.create_admin_login_mfa_challenge(uuid,bigint,inet,integer,integer)',
        'auth.load_admin_login_mfa_challenge(uuid,inet)',
        'auth.record_admin_login_mfa_failure(uuid,inet)',
        'auth.consume_admin_login_mfa_challenge(uuid,bigint,inet)',
        'auth.create_admin_auth_session(uuid,bigint,uuid,uuid,uuid,uuid,bytea,inet,bytea,bytea,timestamp with time zone,timestamp with time zone,timestamp with time zone)'
    ]
    LOOP
        function_oid := to_regprocedure(function_name);
        IF function_oid IS NULL THEN
            RAISE EXCEPTION 'required admin-MFA function is missing: %',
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

        expected_api_execute := to_regrole('w2cpay_auth') IS NULL;
        IF has_function_privilege(
            'w2cpay_api', function_oid, 'EXECUTE'
        ) IS DISTINCT FROM expected_api_execute
        OR (
            to_regrole('w2cpay_auth') IS NOT NULL
            AND has_function_privilege(
                'w2cpay_auth', function_oid, 'EXECUTE'
            )
        ) OR has_function_privilege(
            'w2cpay_watcher', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_worker', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_readonly', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_backup', function_oid, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'admin-MFA function EXECUTE ACL is unsafe: %',
                function_name;
        END IF;
    END LOOP;

    IF has_function_privilege(
        'w2cpay_api',
        'auth.create_auth_session(uuid,uuid,uuid,uuid,bytea,inet,bytea,bytea,timestamp with time zone,timestamp with time zone,timestamp with time zone)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'API can bypass credential-version session wrapper';
    END IF;

    IF has_function_privilege(
        'w2cpay_api',
        'auth.record_admin_login_success(uuid,bigint,inet)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'API can forge independent login-success bookkeeping';
    END IF;

    IF has_table_privilege(
        'w2cpay_api', 'auth.user_mfa_methods', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.user_mfa_methods', 'INSERT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.user_mfa_methods', 'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_api',
        'auth.user_mfa_methods',
        'secret_ciphertext',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.mfa_challenges', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.mfa_challenges', 'INSERT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.mfa_challenges', 'UPDATE'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.mfa_used_timesteps', 'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.mfa_used_timesteps', 'INSERT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.auth_security_events', 'INSERT'
    ) OR has_table_privilege(
        'w2cpay_api', 'auth.auth_security_events', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'API retains a direct MFA secret/state write boundary';
    END IF;

    IF NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.user_mfa_methods', 'SELECT'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'auth.user_mfa_methods',
        'updated_at',
        'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner',
        'auth.user_mfa_methods',
        'secret_ciphertext',
        'UPDATE'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.mfa_challenges', 'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.mfa_challenges', 'INSERT'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'auth.mfa_challenges',
        'status',
        'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'auth.mfa_challenges',
        'session_id',
        'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner',
        'auth.mfa_challenges',
        'mfa_method_id',
        'UPDATE'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner', 'auth.mfa_used_timesteps', 'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner', 'auth.mfa_used_timesteps', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'state-owner MFA ACL is broader or narrower than expected';
    END IF;

    IF to_regclass('auth.uq_user_mfa_secret_key_nonce') IS NULL
       OR to_regclass('auth.ix_mfa_challenges_login_lookup') IS NULL
       OR NOT EXISTS (
           SELECT 1
           FROM information_schema.columns AS c
           WHERE c.table_schema = 'auth'
             AND c.table_name = 'mfa_challenges'
             AND c.column_name = 'mfa_method_id'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM information_schema.columns AS c
           WHERE c.table_schema = 'auth'
             AND c.table_name = 'mfa_challenges'
             AND c.column_name = 'created_ip'
       ) OR NOT EXISTS (
           SELECT 1
           FROM information_schema.columns AS c
           WHERE c.table_schema = 'auth'
             AND c.table_name = 'mfa_challenges'
             AND c.column_name = 'credential_version'
       ) THEN
        RAISE EXCEPTION 'MFA challenge binding columns or indexes are missing';
    END IF;

    IF position(
        ' WHERE ' IN upper(pg_get_indexdef(
            'auth.uq_user_mfa_secret_key_nonce'::regclass
        ))
    ) > 0 THEN
        RAISE EXCEPTION 'GCM key/nonce uniqueness is only partially enforced';
    END IF;

    IF position(
        'FOR UPDATE' IN upper(pg_get_functiondef(
            'auth.consume_admin_login_mfa_challenge(uuid,bigint,inet)'::regprocedure
        ))
    ) = 0 OR position(
        'FOR UPDATE' IN upper(pg_get_functiondef(
            'auth.record_admin_login_mfa_failure(uuid,inet)'::regprocedure
        ))
    ) = 0 THEN
        RAISE EXCEPTION 'MFA mutation functions do not lock challenge rows';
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
        '00000000-0000-7000-8000-000000000901',
        'mfa-failure',
        'mfa-failure@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000902',
        'mfa-success',
        'mfa-success@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$1123456789abcdef$1123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000903',
        'mfa-disabled',
        'mfa-disabled@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$2123456789abcdef$2123456789abcdef0123456789abcdef',
        'ACTIVE', false, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000904',
        'mfa-no-method',
        'mfa-no-method@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$3123456789abcdef$3123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000905',
        'mfa-locked',
        'mfa-locked@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$4123456789abcdef$4123456789abcdef0123456789abcdef',
        'ACTIVE', true, 5, clock_timestamp() + interval '1 hour',
        clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000906',
        'mfa-inactive',
        'mfa-inactive@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$5123456789abcdef$5123456789abcdef0123456789abcdef',
        'DISABLED', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000907',
        'mfa-revoked-only',
        'mfa-revoked-only@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$6123456789abcdef$6123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000908',
        'mfa-method-revoke',
        'mfa-method-revoke@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$7123456789abcdef$7123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000909',
        'mfa-user-disable',
        'mfa-user-disable@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$8123456789abcdef$8123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000910',
        'mfa-supersede',
        'mfa-supersede@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$9123456789abcdef$9123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000911',
        'mfa-stale-load',
        'mfa-stale-load@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$a123456789abcdef$a123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000912',
        'mfa-stale-consume',
        'mfa-stale-consume@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$b123456789abcdef$b123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000913',
        'mfa-stale-session',
        'mfa-stale-session@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$c123456789abcdef$c123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000914',
        'mfa-stale-failure',
        'mfa-stale-failure@example.com',
        '$argon2id$v=19$m=65536,t=3,p=2$e123456789abcdef$e123456789abcdef0123456789abcdef',
        'ACTIVE', true, 0, NULL, clock_timestamp(), clock_timestamp()
    );

INSERT INTO auth.user_mfa_methods (
    id,
    user_id,
    method_type,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    status,
    verified_at,
    created_at,
    updated_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000000a01',
        '00000000-0000-7000-8000-000000000901',
        'TOTP', decode(repeat('a1', 48), 'hex'),
        decode(repeat('01', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a02',
        '00000000-0000-7000-8000-000000000902',
        'TOTP', decode(repeat('a2', 48), 'hex'),
        decode(repeat('02', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a05',
        '00000000-0000-7000-8000-000000000905',
        'TOTP', decode(repeat('a5', 48), 'hex'),
        decode(repeat('05', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a06',
        '00000000-0000-7000-8000-000000000906',
        'TOTP', decode(repeat('a6', 48), 'hex'),
        decode(repeat('06', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a07',
        '00000000-0000-7000-8000-000000000907',
        'TOTP', decode(repeat('a7', 48), 'hex'),
        decode(repeat('07', 12), 'hex'), 1, 'REVOKED',
        NULL, clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a08',
        '00000000-0000-7000-8000-000000000908',
        'TOTP', decode(repeat('a8', 48), 'hex'),
        decode(repeat('08', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a09',
        '00000000-0000-7000-8000-000000000909',
        'TOTP', decode(repeat('a9', 48), 'hex'),
        decode(repeat('09', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a10',
        '00000000-0000-7000-8000-000000000910',
        'TOTP', decode(repeat('aa', 48), 'hex'),
        decode(repeat('10', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a13',
        '00000000-0000-7000-8000-000000000911',
        'TOTP', decode(repeat('b1', 48), 'hex'),
        decode(repeat('13', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a14',
        '00000000-0000-7000-8000-000000000912',
        'TOTP', decode(repeat('b2', 48), 'hex'),
        decode(repeat('14', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a15',
        '00000000-0000-7000-8000-000000000913',
        'TOTP', decode(repeat('b3', 48), 'hex'),
        decode(repeat('15', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000000a19',
        '00000000-0000-7000-8000-000000000914',
        'TOTP', decode(repeat('b4', 48), 'hex'),
        decode(repeat('19', 12), 'hex'), 1, 'ACTIVE',
        clock_timestamp(), clock_timestamp(), clock_timestamp()
    );

-- A reused nonce under the same encryption-key version is rejected even for
-- historical revoked rows. GCM nonce and ciphertext lengths are exact.
DO $test$
DECLARE
    duplicate_rejected boolean := false;
    revoked_duplicate_rejected boolean := false;
    invalid_length_count integer := 0;
BEGIN
    BEGIN
        INSERT INTO auth.user_mfa_methods (
            id, user_id, method_type, secret_ciphertext, secret_nonce,
            secret_key_version, status, created_at, updated_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000a11',
            '00000000-0000-7000-8000-000000000904',
            'TOTP',
            decode(repeat('ab', 48), 'hex'),
            decode(repeat('01', 12), 'hex'),
            1,
            'PENDING',
            clock_timestamp(),
            clock_timestamp()
        );
    EXCEPTION
        WHEN unique_violation THEN
            duplicate_rejected := true;
    END;

    IF NOT duplicate_rejected THEN
        RAISE EXCEPTION 'same-key MFA AEAD nonce reuse was accepted';
    END IF;

    BEGIN
        INSERT INTO auth.user_mfa_methods (
            id, user_id, method_type, secret_ciphertext, secret_nonce,
            secret_key_version, status, created_at, updated_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000a12',
            '00000000-0000-7000-8000-000000000904',
            'TOTP',
            decode(repeat('ac', 48), 'hex'),
            decode(repeat('01', 12), 'hex'),
            1,
            'REVOKED',
            clock_timestamp(),
            clock_timestamp()
        );
    EXCEPTION
        WHEN unique_violation THEN
            revoked_duplicate_rejected := true;
    END;

    IF NOT revoked_duplicate_rejected THEN
        RAISE EXCEPTION 'revoked same-key MFA AEAD nonce reuse was accepted';
    END IF;

    BEGIN
        INSERT INTO auth.user_mfa_methods (
            id, user_id, method_type, secret_ciphertext, secret_nonce,
            secret_key_version, status, created_at, updated_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000a16',
            '00000000-0000-7000-8000-000000000904',
            'TOTP', decode(repeat('ad', 48), 'hex'),
            decode(repeat('16', 11), 'hex'), 1, 'PENDING',
            clock_timestamp(), clock_timestamp()
        );
    EXCEPTION
        WHEN check_violation THEN
            invalid_length_count := invalid_length_count + 1;
    END;

    BEGIN
        INSERT INTO auth.user_mfa_methods (
            id, user_id, method_type, secret_ciphertext, secret_nonce,
            secret_key_version, status, created_at, updated_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000a17',
            '00000000-0000-7000-8000-000000000904',
            'TOTP', decode(repeat('ae', 35), 'hex'),
            decode(repeat('17', 12), 'hex'), 1, 'PENDING',
            clock_timestamp(), clock_timestamp()
        );
    EXCEPTION
        WHEN check_violation THEN
            invalid_length_count := invalid_length_count + 1;
    END;

    BEGIN
        INSERT INTO auth.user_mfa_methods (
            id, user_id, method_type, secret_ciphertext, secret_nonce,
            secret_key_version, status, created_at, updated_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000000a18',
            '00000000-0000-7000-8000-000000000904',
            'TOTP', decode(repeat('af', 81), 'hex'),
            decode(repeat('18', 12), 'hex'), 1, 'PENDING',
            clock_timestamp(), clock_timestamp()
        );
    EXCEPTION
        WHEN check_violation THEN
            invalid_length_count := invalid_length_count + 1;
    END;

    IF invalid_length_count <> 3 THEN
        RAISE EXCEPTION
            'MFA secret length constraints rejected only % of 3 cases',
            invalid_length_count;
    END IF;

    INSERT INTO auth.user_mfa_methods (
        id, user_id, method_type, secret_ciphertext, secret_nonce,
        secret_key_version, status, created_at, updated_at
    )
    VALUES
        (
            '00000000-0000-7000-8000-000000000a20',
            '00000000-0000-7000-8000-000000000904',
            'TOTP', decode(repeat('c1', 36), 'hex'),
            decode(repeat('20', 12), 'hex'), 1, 'REVOKED',
            clock_timestamp(), clock_timestamp()
        ),
        (
            '00000000-0000-7000-8000-000000000a21',
            '00000000-0000-7000-8000-000000000904',
            'TOTP', decode(repeat('c2', 80), 'hex'),
            decode(repeat('21', 12), 'hex'), 1, 'REVOKED',
            clock_timestamp(), clock_timestamp()
        );
END
$test$;

-- Explicit expired and wrong-purpose fixtures exercise fail-closed loading.
INSERT INTO auth.mfa_challenges (
    id,
    user_id,
    purpose,
    action_code,
    status,
    attempt_count,
    max_attempts,
    expires_at,
    created_at,
    mfa_method_id,
    credential_version,
    created_ip
)
VALUES
    (
        '00000000-0000-7000-8000-000000000b01',
        '00000000-0000-7000-8000-000000000901',
        'LOGIN',
        'ADMIN_LOGIN',
        'PENDING',
        0,
        5,
        clock_timestamp() - interval '1 minute',
        clock_timestamp() - interval '2 minutes',
        '00000000-0000-7000-8000-000000000a01',
        1,
        '192.0.2.100'
    ),
    (
        '00000000-0000-7000-8000-000000000b02',
        '00000000-0000-7000-8000-000000000901',
        'STEP_UP',
        'invoice.manual_confirm',
        'PENDING',
        0,
        5,
        clock_timestamp() + interval '5 minutes',
        clock_timestamp(),
        '00000000-0000-7000-8000-000000000a01',
        1,
        '192.0.2.100'
    );

CREATE TEMP TABLE credential_race_ids (
    kind text PRIMARY KEY,
    challenge_id uuid NOT NULL,
    consumed_at timestamptz
) ON COMMIT DROP;
GRANT SELECT, INSERT ON credential_race_ids
    TO w2cpay_api, w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_api;

DO $test$
DECLARE
    denied_count integer := 0;
    exposed bytea;
BEGIN
    BEGIN
        SELECT secret_ciphertext
        INTO exposed
        FROM auth.user_mfa_methods
        LIMIT 1;
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        PERFORM 1 FROM auth.mfa_challenges LIMIT 1;
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        PERFORM 1 FROM auth.mfa_used_timesteps LIMIT 1;
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        INSERT INTO auth.user_mfa_methods (
            user_id, method_type, secret_ciphertext, secret_nonce,
            secret_key_version
        )
        VALUES (
            '00000000-0000-7000-8000-000000000901',
            'TOTP', decode(repeat('ff', 48), 'hex'),
            decode(repeat('ff', 12), 'hex'), 1
        );
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        UPDATE auth.mfa_challenges
        SET status = 'CONSUMED'
        WHERE id = '00000000-0000-7000-8000-000000000b01';
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        INSERT INTO auth.mfa_used_timesteps (
            user_id, mfa_method_id, totp_time_step
        )
        VALUES (
            '00000000-0000-7000-8000-000000000901',
            '00000000-0000-7000-8000-000000000a01',
            1
        );
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    BEGIN
        INSERT INTO auth.auth_security_events (event_type)
        VALUES ('forged.event');
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied_count := denied_count + 1;
    END;

    IF denied_count <> 7 OR exposed IS NOT NULL THEN
        RAISE EXCEPTION
            'direct MFA table boundary was bypassed: % denials',
            denied_count;
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
    v_challenge_id uuid;
    v_method_id uuid;
    v_expires_at timestamptz;
BEGIN
    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000903',
        1,
        '192.0.2.100',
        180,
        3
    ) AS c;
    IF v_status <> 'MFA_NOT_ENABLED' THEN
        RAISE EXCEPTION 'non-MFA account created challenge: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000904',
        1,
        '192.0.2.100',
        180,
        3
    ) AS c;
    IF v_status <> 'MFA_METHOD_UNAVAILABLE' THEN
        RAISE EXCEPTION 'account without active method created challenge: %',
            v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000905',
        1,
        '192.0.2.100',
        180,
        3
    ) AS c;
    IF v_status <> 'USER_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'locked account created challenge: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000906',
        1,
        '192.0.2.100',
        180,
        3
    ) AS c;
    IF v_status <> 'USER_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'disabled account created challenge: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000907',
        1,
        '192.0.2.100',
        180,
        3
    ) AS c;
    IF v_status <> 'MFA_METHOD_UNAVAILABLE' THEN
        RAISE EXCEPTION 'revoked-only method created challenge: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000999',
        1,
        '192.0.2.100',
        180,
        3
    ) AS c;
    IF v_status <> 'USER_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'unknown account created challenge: %', v_status;
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000901',
        1,
        '192.0.2.0/24'::inet,
        180,
        3
    ) AS c;
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'non-host challenge IP was accepted';
    END IF;

    SELECT c.result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000901',
        1,
        '192.0.2.100',
        59,
        3
    ) AS c;
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'short challenge TTL was accepted';
    END IF;

    SELECT
        c.result_status,
        c.result_challenge_id,
        c.result_mfa_method_id,
        c.result_expires_at
    INTO v_status, v_challenge_id, v_method_id, v_expires_at
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000901',
        1,
        '192.0.2.100',
        180,
        2
    ) AS c;

    IF v_status <> 'CREATED'
       OR v_challenge_id::text !~
          '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       OR v_method_id <> '00000000-0000-7000-8000-000000000a01'
       OR v_expires_at NOT BETWEEN
            statement_timestamp() + interval '179 seconds'
            AND statement_timestamp() + interval '181 seconds' THEN
        RAISE EXCEPTION
            'valid challenge creation failed: %, %, %, %',
            v_status, v_challenge_id, v_method_id, v_expires_at;
    END IF;
END
$test$;

-- Test loading, binding, expiry, and wrong-purpose rejection without exposing
-- user_id or method_id in the function inputs.
DO $test$
DECLARE
    v_status text;
    v_user_id uuid;
    v_method_id uuid;
    v_ciphertext bytea;
    v_nonce bytea;
    v_key_version integer;
    v_attempt_count integer;
    v_max_attempts integer;
    v_credential_version bigint;
    v_challenge_id uuid;
BEGIN
    SELECT c.id
    INTO v_challenge_id
    FROM (
        SELECT result_challenge_id AS id
        FROM auth.create_admin_login_mfa_challenge(
            '00000000-0000-7000-8000-000000000901',
            1,
            '192.0.2.101',
            180,
            2
        )
    ) AS c;

    SELECT
        l.result_status,
        l.result_user_id,
        l.result_mfa_method_id,
        l.result_secret_ciphertext,
        l.result_secret_nonce,
        l.result_secret_key_version,
        l.result_attempt_count,
        l.result_max_attempts,
        l.result_credential_version
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_ciphertext,
        v_nonce,
        v_key_version,
        v_attempt_count,
        v_max_attempts,
        v_credential_version
    FROM auth.load_admin_login_mfa_challenge(
        v_challenge_id,
        '192.0.2.102'
    ) AS l;

    IF v_status <> 'BINDING_MISMATCH'
       OR v_user_id IS NOT NULL
       OR v_method_id IS NOT NULL
       OR v_ciphertext IS NOT NULL
       OR v_nonce IS NOT NULL THEN
        RAISE EXCEPTION 'wrong IP received bound MFA material';
    END IF;

    SELECT
        l.result_status,
        l.result_user_id,
        l.result_mfa_method_id,
        l.result_secret_ciphertext,
        l.result_secret_nonce,
        l.result_secret_key_version,
        l.result_attempt_count,
        l.result_max_attempts,
        l.result_credential_version
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_ciphertext,
        v_nonce,
        v_key_version,
        v_attempt_count,
        v_max_attempts,
        v_credential_version
    FROM auth.load_admin_login_mfa_challenge(
        v_challenge_id,
        '192.0.2.101'
    ) AS l;

    IF v_status <> 'READY'
       OR v_user_id <> '00000000-0000-7000-8000-000000000901'
       OR v_method_id <> '00000000-0000-7000-8000-000000000a01'
       OR v_ciphertext <> decode(repeat('a1', 48), 'hex')
       OR v_nonce <> decode(repeat('01', 12), 'hex')
       OR v_key_version <> 1
       OR v_attempt_count <> 0
       OR v_max_attempts <> 2
       OR v_credential_version <> 1 THEN
        RAISE EXCEPTION 'valid challenge load returned incorrect material';
    END IF;

    SELECT l.result_status
    INTO v_status
    FROM auth.load_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000b01',
        '192.0.2.100'
    ) AS l;
    IF v_status <> 'CHALLENGE_EXPIRED' THEN
        RAISE EXCEPTION 'expired challenge loaded: %', v_status;
    END IF;

    SELECT l.result_status
    INTO v_status
    FROM auth.load_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000b02',
        '192.0.2.100'
    ) AS l;
    IF v_status <> 'BINDING_MISMATCH' THEN
        RAISE EXCEPTION 'wrong-purpose challenge loaded: %', v_status;
    END IF;

    SELECT l.result_status
    INTO v_status
    FROM auth.load_admin_login_mfa_challenge(
        '00000000-0000-6000-8000-000000000000',
        '192.0.2.100'
    ) AS l;
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'non-UUIDv7 challenge input was accepted';
    END IF;
END
$test$;

-- Wrong codes consume the attempt budget atomically and terminal failure
-- cannot be revived.
DO $test$
DECLARE
    v_status text;
    v_attempt_count integer;
    v_challenge_id uuid;
BEGIN
    SELECT result_challenge_id
    INTO v_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000901',
        1,
        '192.0.2.103',
        180,
        2
    );

    SELECT *
    INTO v_status, v_attempt_count
    FROM auth.record_admin_login_mfa_failure(
        v_challenge_id,
        '192.0.2.103'
    );
    IF v_status <> 'ATTEMPT_RECORDED' OR v_attempt_count <> 1 THEN
        RAISE EXCEPTION 'first MFA failure was not recorded atomically';
    END IF;

    SELECT *
    INTO v_status, v_attempt_count
    FROM auth.record_admin_login_mfa_failure(
        v_challenge_id,
        '192.0.2.103'
    );
    IF v_status <> 'ATTEMPTS_EXHAUSTED' OR v_attempt_count <> 2 THEN
        RAISE EXCEPTION 'MFA attempt budget was not exhausted';
    END IF;

    SELECT *
    INTO v_status, v_attempt_count
    FROM auth.record_admin_login_mfa_failure(
        v_challenge_id,
        '192.0.2.103'
    );
    IF v_status <> 'CHALLENGE_FAILED' OR v_attempt_count <> 2 THEN
        RAISE EXCEPTION 'terminal MFA challenge was revived';
    END IF;
END
$test$;

-- One valid consume writes exactly one replay fence. Reusing that time step
-- with a new challenge is detected as REPLAY and fails the new challenge.
DO $test$
DECLARE
    v_status text;
    v_user_id uuid;
    v_method_id uuid;
    v_consumed_at timestamptz;
    v_verified_at timestamptz;
    v_credential_version bigint;
    v_session_status text;
    v_session_id uuid;
    v_refresh_token_id uuid;
    v_first_challenge_id uuid;
    v_replay_challenge_id uuid;
    v_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT result_challenge_id
    INTO v_first_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000902',
        1,
        '2001:db8::102',
        180,
        3
    );

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_consumed_at,
        v_credential_version
    FROM auth.consume_admin_login_mfa_challenge(
        v_first_challenge_id,
        v_step,
        '2001:db8::102'
    );
    IF v_status <> 'VERIFIED'
       OR v_user_id <> '00000000-0000-7000-8000-000000000902'
       OR v_method_id <> '00000000-0000-7000-8000-000000000a02'
       OR v_consumed_at IS NULL
       OR v_credential_version <> 1 THEN
        RAISE EXCEPTION 'valid MFA challenge was not consumed';
    END IF;
    v_verified_at := v_consumed_at;

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_consumed_at,
        v_credential_version
    FROM auth.consume_admin_login_mfa_challenge(
        v_first_challenge_id,
        v_step,
        '2001:db8::102'
    );
    IF v_status <> 'CHALLENGE_CONSUMED'
       OR v_user_id IS NOT NULL
       OR v_method_id IS NOT NULL
       OR v_consumed_at IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'double consume did not fail closed';
    END IF;

    SELECT *
    INTO v_session_status, v_session_id, v_refresh_token_id
    FROM auth.create_admin_auth_session(
        '00000000-0000-7000-8000-000000000902',
        1,
        v_first_challenge_id,
        '00000000-0000-7000-8000-000000000c02',
        '00000000-0000-7000-8000-000000000d02',
        '00000000-0000-7000-8000-000000000e02',
        decode(repeat('22', 32), 'hex'),
        '2001:db8::102',
        NULL,
        decode(repeat('32', 32), 'hex'),
        v_verified_at,
        statement_timestamp() + interval '2 hours',
        statement_timestamp() + interval '90 minutes'
    );
    IF v_session_status <> 'CREATED'
       OR v_session_id <> '00000000-0000-7000-8000-000000000c02'
       OR v_refresh_token_id <>
          '00000000-0000-7000-8000-000000000e02' THEN
        RAISE EXCEPTION
            'consumed MFA challenge did not create a bound session: %, %, %',
            v_session_status, v_session_id, v_refresh_token_id;
    END IF;

    SELECT *
    INTO v_session_status, v_session_id, v_refresh_token_id
    FROM auth.create_admin_auth_session(
        '00000000-0000-7000-8000-000000000902',
        1,
        v_first_challenge_id,
        '00000000-0000-7000-8000-000000000c12',
        '00000000-0000-7000-8000-000000000d12',
        '00000000-0000-7000-8000-000000000e12',
        decode(repeat('23', 32), 'hex'),
        '2001:db8::102',
        NULL,
        decode(repeat('33', 32), 'hex'),
        v_verified_at,
        statement_timestamp() + interval '2 hours',
        statement_timestamp() + interval '90 minutes'
    );
    IF v_session_status <> 'CHALLENGE_NOT_CONSUMED'
       OR v_session_id IS NOT NULL
       OR v_refresh_token_id IS NOT NULL THEN
        RAISE EXCEPTION 'one consumed challenge created two sessions';
    END IF;

    SELECT result_challenge_id
    INTO v_replay_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000902',
        1,
        '2001:db8::102',
        180,
        3
    );

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_consumed_at,
        v_credential_version
    FROM auth.consume_admin_login_mfa_challenge(
        v_replay_challenge_id,
        v_step,
        '2001:db8::102'
    );
    IF v_status <> 'REPLAY'
       OR v_user_id IS NOT NULL
       OR v_method_id IS NOT NULL
       OR v_consumed_at IS NOT NULL
       OR v_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'TOTP replay was accepted';
    END IF;
END
$test$;

-- Password rotation between password verification, TOTP verification, and
-- session creation invalidates every stale continuation.
DO $test$
DECLARE
    v_status text;
    v_user_id uuid;
    v_method_id uuid;
    v_consumed_at timestamptz;
    v_credential_version bigint;
    v_challenge_id uuid;
    v_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT result_challenge_id
    INTO v_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000911',
        1,
        '192.0.2.111',
        180,
        3
    );
    INSERT INTO credential_race_ids (kind, challenge_id)
    VALUES ('load', v_challenge_id);

    SELECT result_challenge_id
    INTO v_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000912',
        1,
        '192.0.2.112',
        180,
        3
    );
    INSERT INTO credential_race_ids (kind, challenge_id)
    VALUES ('consume', v_challenge_id);

    SELECT result_challenge_id
    INTO v_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000914',
        1,
        '192.0.2.114',
        180,
        3
    );
    INSERT INTO credential_race_ids (kind, challenge_id)
    VALUES ('failure', v_challenge_id);

    SELECT result_challenge_id
    INTO v_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000913',
        1,
        '192.0.2.113',
        180,
        3
    );

    SELECT *
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_consumed_at,
        v_credential_version
    FROM auth.consume_admin_login_mfa_challenge(
        v_challenge_id,
        v_step,
        '192.0.2.113'
    );
    IF v_status <> 'VERIFIED'
       OR v_user_id <> '00000000-0000-7000-8000-000000000913'
       OR v_method_id <> '00000000-0000-7000-8000-000000000a15'
       OR v_consumed_at IS NULL
       OR v_credential_version <> 1 THEN
        RAISE EXCEPTION 'stale-session fixture could not consume MFA';
    END IF;

    INSERT INTO credential_race_ids (kind, challenge_id, consumed_at)
    VALUES ('session', v_challenge_id, v_consumed_at);
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.users
SET
    password_hash =
        '$argon2id$v=19$m=65536,t=3,p=2$d123456789abcdef$d123456789abcdef0123456789abcdef',
    credential_version = credential_version + 1,
    updated_at = clock_timestamp()
WHERE id IN (
    '00000000-0000-7000-8000-000000000911',
    '00000000-0000-7000-8000-000000000912',
    '00000000-0000-7000-8000-000000000913',
    '00000000-0000-7000-8000-000000000914'
);

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
    v_user_id uuid;
    v_method_id uuid;
    v_ciphertext bytea;
    v_nonce bytea;
    v_returned_credential_version bigint;
    v_session_id uuid;
    v_refresh_token_id uuid;
    v_challenge_id uuid;
    v_consumed_at timestamptz;
    v_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT challenge_id INTO v_challenge_id
    FROM credential_race_ids WHERE kind = 'load';

    SELECT
        result_status,
        result_user_id,
        result_mfa_method_id,
        result_secret_ciphertext,
        result_secret_nonce,
        result_credential_version
    INTO
        v_status,
        v_user_id,
        v_method_id,
        v_ciphertext,
        v_nonce,
        v_returned_credential_version
    FROM auth.load_admin_login_mfa_challenge(
        v_challenge_id,
        '192.0.2.111'
    );
    IF v_status <> 'STALE_CREDENTIAL'
       OR v_user_id IS NOT NULL
       OR v_method_id IS NOT NULL
       OR v_ciphertext IS NOT NULL
       OR v_nonce IS NOT NULL
       OR v_returned_credential_version IS NOT NULL THEN
        RAISE EXCEPTION 'stale credential loaded MFA material: %', v_status;
    END IF;

    SELECT result_status
    INTO v_status
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000911',
        1,
        '192.0.2.111',
        180,
        3
    );
    IF v_status <> 'STALE_CREDENTIAL' THEN
        RAISE EXCEPTION 'stale password snapshot created challenge: %',
            v_status;
    END IF;

    SELECT challenge_id INTO v_challenge_id
    FROM credential_race_ids WHERE kind = 'consume';

    SELECT result_status
    INTO v_status
    FROM auth.consume_admin_login_mfa_challenge(
        v_challenge_id,
        v_step,
        '192.0.2.112'
    );
    IF v_status <> 'STALE_CREDENTIAL' THEN
        RAISE EXCEPTION 'stale credential consumed challenge: %', v_status;
    END IF;

    SELECT challenge_id INTO v_challenge_id
    FROM credential_race_ids WHERE kind = 'failure';

    SELECT result_status
    INTO v_status
    FROM auth.record_admin_login_mfa_failure(
        v_challenge_id,
        '192.0.2.114'
    );
    IF v_status <> 'STALE_CREDENTIAL' THEN
        RAISE EXCEPTION 'stale credential recorded MFA failure: %', v_status;
    END IF;

    SELECT challenge_id, consumed_at
    INTO v_challenge_id, v_consumed_at
    FROM credential_race_ids WHERE kind = 'session';

    SELECT *
    INTO v_status, v_session_id, v_refresh_token_id
    FROM auth.create_admin_auth_session(
        '00000000-0000-7000-8000-000000000913',
        1,
        v_challenge_id,
        '00000000-0000-7000-8000-000000000c13',
        '00000000-0000-7000-8000-000000000d13',
        '00000000-0000-7000-8000-000000000e13',
        decode(repeat('24', 32), 'hex'),
        '192.0.2.113',
        NULL,
        decode(repeat('34', 32), 'hex'),
        v_consumed_at,
        statement_timestamp() + interval '2 hours',
        statement_timestamp() + interval '90 minutes'
    );
    IF v_status <> 'STALE_CREDENTIAL'
       OR v_session_id IS NOT NULL
       OR v_refresh_token_id IS NOT NULL THEN
        RAISE EXCEPTION 'stale credential created admin session';
    END IF;
END
$test$;

-- Issuing a second challenge invalidates the first one.
DO $test$
DECLARE
    v_status text;
    v_first_challenge_id uuid;
    v_second_challenge_id uuid;
BEGIN
    SELECT result_challenge_id
    INTO v_first_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000910',
        1,
        '192.0.2.110',
        180,
        3
    );

    SELECT result_challenge_id
    INTO v_second_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000910',
        1,
        '192.0.2.110',
        180,
        3
    );

    IF v_first_challenge_id = v_second_challenge_id THEN
        RAISE EXCEPTION 'challenge UUIDv7 collision';
    END IF;

    SELECT result_status
    INTO v_status
    FROM auth.load_admin_login_mfa_challenge(
        v_first_challenge_id,
        '192.0.2.110'
    );
    IF v_status <> 'CHALLENGE_FAILED' THEN
        RAISE EXCEPTION 'superseded challenge remained usable: %', v_status;
    END IF;
END
$test$;

-- Create two challenges whose account/method is invalidated before loading.
DO $test$
DECLARE
    v_method_challenge_id uuid;
    v_user_challenge_id uuid;
BEGIN
    SELECT result_challenge_id
    INTO v_method_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000908',
        1,
        '192.0.2.108',
        180,
        3
    );

    SELECT result_challenge_id
    INTO v_user_challenge_id
    FROM auth.create_admin_login_mfa_challenge(
        '00000000-0000-7000-8000-000000000909',
        1,
        '192.0.2.109',
        180,
        3
    );

    CREATE TEMP TABLE mfa_invalidation_ids (
        kind text PRIMARY KEY,
        challenge_id uuid NOT NULL
    ) ON COMMIT DROP;
    INSERT INTO mfa_invalidation_ids
    VALUES
        ('method', v_method_challenge_id),
        ('user', v_user_challenge_id);
    GRANT SELECT ON mfa_invalidation_ids TO w2cpay_api;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

UPDATE auth.user_mfa_methods
SET status = 'REVOKED', updated_at = clock_timestamp()
WHERE id = '00000000-0000-7000-8000-000000000a08';

UPDATE auth.users
SET status = 'DISABLED', updated_at = clock_timestamp()
WHERE id = '00000000-0000-7000-8000-000000000909';

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $test$
DECLARE
    v_status text;
    v_method_challenge_id uuid;
    v_user_challenge_id uuid;
BEGIN
    SELECT challenge_id INTO v_method_challenge_id
    FROM mfa_invalidation_ids WHERE kind = 'method';
    SELECT challenge_id INTO v_user_challenge_id
    FROM mfa_invalidation_ids WHERE kind = 'user';

    SELECT result_status
    INTO v_status
    FROM auth.load_admin_login_mfa_challenge(
        v_method_challenge_id,
        '192.0.2.108'
    );
    IF v_status <> 'METHOD_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'revoked method remained usable: %', v_status;
    END IF;

    SELECT result_status
    INTO v_status
    FROM auth.load_admin_login_mfa_challenge(
        v_user_challenge_id,
        '192.0.2.109'
    );
    IF v_status <> 'USER_NOT_ACTIVE' THEN
        RAISE EXCEPTION 'disabled user challenge remained usable: %', v_status;
    END IF;
END
$test$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $test$
DECLARE
    v_verified_count integer;
    v_replay_count integer;
    v_failure_count integer;
BEGIN
    SELECT count(*)
    INTO v_verified_count
    FROM auth.auth_security_events
    WHERE event_type = 'auth.mfa.login.verified'
      AND user_id IN (
          '00000000-0000-7000-8000-000000000902',
          '00000000-0000-7000-8000-000000000913'
      );

    SELECT count(*)
    INTO v_replay_count
    FROM auth.auth_security_events
    WHERE event_type = 'auth.mfa.login.replay_detected'
      AND user_id = '00000000-0000-7000-8000-000000000902';

    SELECT count(*)
    INTO v_failure_count
    FROM auth.auth_security_events
    WHERE event_type = 'auth.mfa.login.verification_failed'
      AND user_id = '00000000-0000-7000-8000-000000000901';

    IF v_verified_count <> 2
       OR v_replay_count <> 1
       OR v_failure_count <> 2
       OR EXISTS (
           SELECT 1
           FROM auth.auth_security_events AS e
           WHERE e.event_type LIKE 'auth.mfa.%'
             AND e.user_id BETWEEN
                 '00000000-0000-7000-8000-000000000901'::uuid
                 AND '00000000-0000-7000-8000-000000000914'::uuid
             AND (
                 e.details ? 'code'
                 OR e.details ? 'secret'
                 OR e.details ? 'secret_ciphertext'
                 OR e.details ? 'secret_nonce'
                 OR e.details::text LIKE '%a1a1a1a1a1a1a1a1%'
             )
       ) THEN
        RAISE EXCEPTION
            'MFA security event counts or redaction are invalid: %, %, %',
            v_verified_count, v_replay_count, v_failure_count;
    END IF;

    IF (
        SELECT count(*)
        FROM auth.mfa_used_timesteps
        WHERE user_id = '00000000-0000-7000-8000-000000000902'
    ) <> 1 OR NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE user_id = '00000000-0000-7000-8000-000000000902'
          AND status = 'FAILED'
    ) THEN
        RAISE EXCEPTION 'replay fence or terminal replay state is missing';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE user_id = '00000000-0000-7000-8000-000000000902'
          AND session_id = '00000000-0000-7000-8000-000000000c02'
          AND status = 'CONSUMED'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000000c02'
          AND user_id = '00000000-0000-7000-8000-000000000902'
          AND status = 'ACTIVE'
    ) OR EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000000c13'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000000902'
          AND failed_login_count = 0
          AND locked_until IS NULL
          AND last_login_ip = '2001:db8::102'::inet
          AND last_login_at IS NOT NULL
    ) OR (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE user_id = '00000000-0000-7000-8000-000000000902'
          AND session_id = '00000000-0000-7000-8000-000000000c02'
          AND event_type = 'auth.login.succeeded'
          AND details->>'challenge_id' IS NOT NULL
    ) <> 1 THEN
        RAISE EXCEPTION
            'session/challenge binding or atomic login-success bookkeeping failed';
    END IF;
END
$test$;

RESET ROLE;

ROLLBACK;

\echo '008_admin_mfa_challenge_security.sql: PASS'
