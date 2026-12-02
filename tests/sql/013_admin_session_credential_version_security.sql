\set ON_ERROR_STOP on

-- Session credential-version binding and narrow access-validator tests.
-- Run against an isolated database migrated through 000015.

BEGIN;

DO $test$
DECLARE
    session_column record;
    function_row record;
    validation_function regprocedure :=
        'auth.validate_admin_access_session(uuid,uuid)'::regprocedure;
BEGIN
    SELECT
        attribute.attnotnull,
        pg_catalog.format_type(attribute.atttypid, attribute.atttypmod) AS data_type
    INTO session_column
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'auth.auth_sessions'::regclass
      AND attribute.attname = 'credential_version'
      AND NOT attribute.attisdropped;

    IF NOT FOUND
       OR NOT session_column.attnotnull
       OR session_column.data_type <> 'bigint' THEN
        RAISE EXCEPTION
            'auth_sessions credential_version column is missing or weak';
    END IF;

    SELECT
        procedure.proowner,
        procedure.prosecdef,
        procedure.provolatile,
        procedure.proconfig
    INTO function_row
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid = validation_function;

    IF function_row.proowner <> 'w2cpay_state_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM true
       OR function_row.provolatile <> 's'
       OR NOT (
           function_row.proconfig @>
           ARRAY['search_path=pg_catalog, auth, pg_temp']::text[]
       )
       OR NOT (
           function_row.proconfig @>
           ARRAY['row_security=on']::text[]
       ) THEN
        RAISE EXCEPTION 'unsafe administrator access validation function';
    END IF;

    IF NOT has_function_privilege(
        'w2cpay_api',
        validation_function,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_auth',
        validation_function,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_watcher',
        validation_function,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_worker',
        validation_function,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_readonly',
        validation_function,
        'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_backup',
        validation_function,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'administrator access validation ACL is unsafe';
    END IF;

    IF has_column_privilege(
        'w2cpay_api',
        'auth.users',
        'credential_version',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api',
        'auth.auth_sessions',
        'SELECT'
    ) OR has_any_column_privilege(
        'w2cpay_api',
        'auth.auth_sessions',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api',
        'auth.auth_refresh_tokens',
        'SELECT'
    ) OR has_any_column_privilege(
        'w2cpay_api',
        'auth.auth_refresh_tokens',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_api',
        'auth.auth_security_events',
        'SELECT'
    ) OR has_any_column_privilege(
        'w2cpay_api',
        'auth.auth_security_events',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_auth',
        'auth.auth_sessions',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'credential or authentication table boundary widened';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger
        WHERE trigger.tgrelid = 'auth.auth_sessions'::regclass
          AND trigger.tgname =
              'trg_auth_sessions_stamp_credential_version'
          AND trigger.tgenabled = 'O'
          AND NOT trigger.tgisinternal
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger
        WHERE trigger.tgrelid = 'auth.auth_sessions'::regclass
          AND trigger.tgname =
              'trg_auth_sessions_guard_credential_version_immutable'
          AND trigger.tgenabled = 'O'
          AND NOT trigger.tgisinternal
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger
        WHERE trigger.tgrelid = 'auth.auth_refresh_tokens'::regclass
          AND trigger.tgname =
              'trg_auth_refresh_tokens_guard_credential_version'
          AND trigger.tgenabled = 'O'
          AND NOT trigger.tgisinternal
    ) THEN
        RAISE EXCEPTION 'credential-version trigger boundary is missing';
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
    credential_version
)
VALUES (
    '019fa900-0000-7000-8000-000000000001'::uuid,
    'credential_guard_test',
    'credential-guard@example.invalid',
    repeat('x', 32),
    'ACTIVE',
    true,
    3
);

INSERT INTO auth.user_mfa_methods (
    id,
    user_id,
    method_type,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    status,
    verified_at
)
VALUES (
    '019fa900-0000-7000-8000-000000000002'::uuid,
    '019fa900-0000-7000-8000-000000000001'::uuid,
    'TOTP',
    decode(repeat('11', 36), 'hex'),
    decode(repeat('22', 12), 'hex'),
    1,
    'ACTIVE',
    statement_timestamp()
);

INSERT INTO auth.auth_sessions (
    id,
    user_id,
    family_id,
    status,
    mfa_satisfied_at,
    expires_at,
    credential_version
)
VALUES (
    '019fa900-0000-7000-8000-000000000003'::uuid,
    '019fa900-0000-7000-8000-000000000001'::uuid,
    '019fa900-0000-7000-8000-000000000004'::uuid,
    'ACTIVE',
    statement_timestamp(),
    statement_timestamp() + interval '1 hour',
    999
);

INSERT INTO auth.auth_refresh_tokens (
    id,
    session_id,
    family_id,
    token_hash,
    status,
    expires_at
)
VALUES (
    '019fa900-0000-7000-8000-000000000005'::uuid,
    '019fa900-0000-7000-8000-000000000003'::uuid,
    '019fa900-0000-7000-8000-000000000004'::uuid,
    decode(repeat('33', 32), 'hex'),
    'ACTIVE',
    statement_timestamp() + interval '30 minutes'
);

RESET ROLE;

DO $test$
DECLARE
    stamped_version bigint;
    active_count integer;
BEGIN
    SELECT session.credential_version
    INTO stamped_version
    FROM auth.auth_sessions AS session
    WHERE session.id =
        '019fa900-0000-7000-8000-000000000003'::uuid;

    IF stamped_version <> 3 THEN
        RAISE EXCEPTION
            'Session trigger retained caller version: %',
            stamped_version;
    END IF;

    SELECT count(*)::integer
    INTO active_count
    FROM auth.validate_admin_access_session(
        '019fa900-0000-7000-8000-000000000001'::uuid,
        '019fa900-0000-7000-8000-000000000003'::uuid
    );

    IF active_count <> 1 THEN
        RAISE EXCEPTION 'current credential-bound Session was rejected';
    END IF;
END
$test$;

SET ROLE w2cpay_table_owner;

UPDATE auth.users
SET credential_version = credential_version + 1
WHERE id = '019fa900-0000-7000-8000-000000000001'::uuid;

RESET ROLE;

DO $test$
DECLARE
    active_count integer;
BEGIN
    SELECT count(*)::integer
    INTO active_count
    FROM auth.validate_admin_access_session(
        '019fa900-0000-7000-8000-000000000001'::uuid,
        '019fa900-0000-7000-8000-000000000003'::uuid
    );

    IF active_count <> 0 THEN
        RAISE EXCEPTION 'stale credential-bound Session remained active';
    END IF;
END
$test$;

SET ROLE w2cpay_table_owner;

DO $test$
DECLARE
    raised_constraint text;
BEGIN
    BEGIN
        UPDATE auth.auth_sessions
        SET credential_version = credential_version + 1
        WHERE id =
            '019fa900-0000-7000-8000-000000000003'::uuid;
        RAISE EXCEPTION
            'Session credential version was mutable';
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                raised_constraint = CONSTRAINT_NAME;
            IF raised_constraint <>
               'ck_auth_sessions_credential_version_immutable' THEN
                RAISE;
            END IF;
    END;
END
$test$;

DO $test$
DECLARE
    raised_constraint text;
BEGIN
    BEGIN
        INSERT INTO auth.auth_refresh_tokens (
            id,
            session_id,
            family_id,
            token_hash,
            status,
            expires_at
        )
        VALUES (
            '019fa900-0000-7000-8000-000000000006'::uuid,
            '019fa900-0000-7000-8000-000000000003'::uuid,
            '019fa900-0000-7000-8000-000000000004'::uuid,
            decode(repeat('44', 32), 'hex'),
            'ACTIVE',
            statement_timestamp() + interval '30 minutes'
        );
        RAISE EXCEPTION
            'stale Session issued a replacement refresh token';
    EXCEPTION
        WHEN check_violation THEN
            GET STACKED DIAGNOSTICS
                raised_constraint = CONSTRAINT_NAME;
            IF raised_constraint <>
               'ck_auth_refresh_session_credential_current' THEN
                RAISE;
            END IF;
    END;
END
$test$;

RESET ROLE;

ROLLBACK;
