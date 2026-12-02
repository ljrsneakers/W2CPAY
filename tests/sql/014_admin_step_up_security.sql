\set ON_ERROR_STOP on

-- Administrator STEP_UP challenge and one-time grant security tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000016.

BEGIN;

DO $metadata$
DECLARE
    auth_functions regprocedure[] := ARRAY[
        'auth.create_admin_step_up_challenge(uuid,uuid,character varying,character varying,uuid,bytea,bytea,bytea,inet,integer,integer)'::regprocedure,
        'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.record_admin_step_up_failure(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)'::regprocedure
    ];
    owner_consumer regprocedure :=
        'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure;
    complete_auth_allowlist regprocedure[] := ARRAY[
        'auth.lookup_admin_login_credential(text)'::regprocedure,
        'auth.record_admin_login_failure(text,inet)'::regprocedure,
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure,
        'auth.load_admin_login_mfa_preauth(bytea,bytea,inet)'::regprocedure,
        'auth.record_admin_login_mfa_preauth_failure(bytea,bytea,inet)'::regprocedure,
        'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure,
        'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::regprocedure,
        'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'::regprocedure,
        'auth.create_admin_step_up_challenge(uuid,uuid,character varying,character varying,uuid,bytea,bytea,bytea,inet,integer,integer)'::regprocedure,
        'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.record_admin_step_up_failure(bytea,bytea,uuid,uuid,inet)'::regprocedure,
        'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)'::regprocedure
    ];
    function_oid regprocedure;
    function_row record;
    role_name text;
    required_constraints text[] := ARRAY[
        'uq_admin_step_up_grants_challenge',
        'uq_admin_step_up_grants_token_hash',
        'fk_admin_step_up_grants_challenge',
        'fk_admin_step_up_grants_user',
        'fk_admin_step_up_grants_session',
        'fk_admin_step_up_grants_method',
        'ck_admin_step_up_grants_credential_version',
        'ck_admin_step_up_grants_registry',
        'ck_admin_step_up_grants_hashes',
        'ck_admin_step_up_grants_created_ip_host',
        'ck_admin_step_up_grants_status',
        'ck_admin_step_up_grants_lifetime',
        'ck_admin_step_up_grants_state'
    ];
BEGIN
    IF to_regclass('auth.admin_step_up_grants') IS NULL
       OR to_regclass('auth.ix_admin_step_up_grants_session_active') IS NULL
       OR (
           SELECT tableowner
           FROM pg_catalog.pg_tables
           WHERE schemaname = 'auth'
             AND tablename = 'admin_step_up_grants'
       ) IS DISTINCT FROM 'w2cpay_table_owner' THEN
        RAISE EXCEPTION 'STEP_UP grant relation metadata is missing or unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(required_constraints) AS required(name)
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_constraint AS constraint_row
            WHERE constraint_row.conrelid =
                  'auth.admin_step_up_grants'::regclass
              AND constraint_row.conname = required.name
              AND constraint_row.convalidated
        )
    ) THEN
        RAISE EXCEPTION 'STEP_UP grant constraints are incomplete';
    END IF;

    IF NOT has_table_privilege(
        'w2cpay_state_owner',
        'auth.admin_step_up_grants',
        'SELECT,INSERT'
    )
       OR has_table_privilege(
           'w2cpay_state_owner',
           'auth.admin_step_up_grants',
           'UPDATE,DELETE,TRUNCATE'
       )
       OR NOT has_column_privilege(
           'w2cpay_state_owner',
           'auth.admin_step_up_grants',
           'status',
           'UPDATE'
       )
       OR NOT has_column_privilege(
           'w2cpay_state_owner',
           'auth.admin_step_up_grants',
           'consumed_at',
           'UPDATE'
       )
       OR has_column_privilege(
           'w2cpay_state_owner',
           'auth.admin_step_up_grants',
           'grant_token_hash',
           'UPDATE'
       )
       OR NOT has_table_privilege(
           'w2cpay_backup',
           'auth.admin_step_up_grants',
           'SELECT'
       ) THEN
        RAISE EXCEPTION 'STEP_UP grant owner/backup ACL is not exact';
    END IF;

    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_readonly'
    ]
    LOOP
        IF has_table_privilege(
            role_name,
            'auth.admin_step_up_grants',
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'
        )
           OR has_any_column_privilege(
               role_name,
               'auth.admin_step_up_grants',
               'SELECT,INSERT,UPDATE'
           ) THEN
            RAISE EXCEPTION
                'runtime role % has direct STEP_UP grant access',
                role_name;
        END IF;
    END LOOP;

    FOREACH function_oid IN ARRAY auth_functions
    LOOP
        SELECT
            procedure.proowner,
            procedure.prosecdef,
            procedure.proconfig
        INTO function_row
        FROM pg_catalog.pg_proc AS procedure
        WHERE procedure.oid = function_oid;

        IF NOT FOUND
           OR function_row.proowner <>
              'w2cpay_state_owner'::regrole
           OR function_row.prosecdef IS DISTINCT FROM true
           OR function_row.proconfig IS DISTINCT FROM ARRAY[
               'search_path=pg_catalog, auth, pg_temp',
               'row_security=on'
           ]::text[]
           OR NOT has_function_privilege(
               'w2cpay_auth',
               function_oid,
               'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_api',
               function_oid,
               'EXECUTE'
           )
           OR EXISTS (
               SELECT 1
               FROM pg_catalog.pg_proc AS procedure_acl
               CROSS JOIN LATERAL pg_catalog.aclexplode(
                   COALESCE(
                       procedure_acl.proacl,
                       pg_catalog.acldefault(
                           'f',
                           procedure_acl.proowner
                       )
                   )
               ) AS privilege
               WHERE procedure_acl.oid = function_oid
                 AND privilege.is_grantable
                 AND privilege.grantee <>
                     procedure_acl.proowner
           ) THEN
            RAISE EXCEPTION
                'unsafe STEP_UP Auth function metadata or ACL: %',
                function_oid;
        END IF;
    END LOOP;

    SELECT
        procedure.proowner,
        procedure.prosecdef,
        procedure.proconfig
    INTO function_row
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid = owner_consumer;

    IF NOT FOUND
       OR function_row.proowner <> 'w2cpay_state_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM true
       OR function_row.proconfig IS DISTINCT FROM ARRAY[
           'search_path=pg_catalog, auth, pg_temp',
           'row_security=on'
       ]::text[]
       OR has_function_privilege(
           'w2cpay_auth',
           owner_consumer,
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api',
           owner_consumer,
           'EXECUTE'
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_proc AS procedure_acl
           CROSS JOIN LATERAL pg_catalog.aclexplode(
               COALESCE(
                   procedure_acl.proacl,
                   pg_catalog.acldefault('f', procedure_acl.proowner)
               )
           ) AS privilege
           WHERE procedure_acl.oid = owner_consumer
             AND privilege.grantee <> procedure_acl.proowner
             AND privilege.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'owner-only STEP_UP grant consumer ACL is unsafe';
    END IF;

    IF lower(pg_catalog.pg_get_function_result(
        'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure
    )) <> lower(
        'TABLE(' ||
        'result_status text, ' ||
        'result_user_id uuid, ' ||
        'result_session_id uuid, ' ||
        'result_mfa_method_id uuid, ' ||
        'result_secret_ciphertext bytea, ' ||
        'result_secret_nonce bytea, ' ||
        'result_secret_key_version integer, ' ||
        'result_expires_at timestamp with time zone, ' ||
        'result_attempt_count integer, ' ||
        'result_max_attempts integer, ' ||
        'result_credential_version bigint)'
    ) THEN
        RAISE EXCEPTION 'STEP_UP load identity envelope order drifted';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = procedure.pronamespace
        WHERE namespace.nspname = 'auth'
          AND has_function_privilege(
              'w2cpay_auth',
              procedure.oid,
              'EXECUTE'
          )
          AND NOT procedure.oid::regprocedure =
              ANY(complete_auth_allowlist)
    ) OR (
        SELECT count(*)
        FROM pg_catalog.pg_proc AS procedure
        WHERE procedure.oid = ANY(complete_auth_allowlist)
          AND has_function_privilege(
              'w2cpay_auth',
              procedure.oid,
              'EXECUTE'
          )
    ) <> cardinality(complete_auth_allowlist) THEN
        RAISE EXCEPTION 'v16 Auth function allowlist is not exact';
    END IF;

    IF has_function_privilege(
        'w2cpay_api',
        'payments.resolve_manual_review_no_valid_payment(uuid,bigint,uuid,uuid,character varying,text)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'legacy manual-review resolver remains executable by API';
    END IF;
END
$metadata$;

-- Deterministic v7 fixtures.
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO auth.users (
    id,
    username,
    email,
    password_hash,
    status,
    two_factor_enabled,
    failed_login_count,
    credential_version,
    created_at,
    updated_at
)
VALUES (
    '00000000-0000-7000-8000-000000001601',
    'step-up-security-admin',
    'step-up-security-admin@example.invalid',
    repeat('p', 60),
    'ACTIVE',
    true,
    0,
    7,
    clock_timestamp(),
    clock_timestamp()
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
VALUES (
    '00000000-0000-7000-8000-000000001602',
    '00000000-0000-7000-8000-000000001601',
    'TOTP',
    decode(repeat('a6', 36), 'hex'),
    decode(repeat('b6', 12), 'hex'),
    1,
    'ACTIVE',
    clock_timestamp(),
    clock_timestamp(),
    clock_timestamp()
);

INSERT INTO auth.auth_sessions (
    id,
    user_id,
    family_id,
    status,
    created_ip,
    last_seen_ip,
    mfa_satisfied_at,
    expires_at,
    created_at,
    updated_at
)
VALUES (
    '00000000-0000-7000-8000-000000001603',
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001604',
    'ACTIVE',
    '192.0.2.16',
    '192.0.2.16',
    clock_timestamp(),
    clock_timestamp() + interval '1 hour',
    clock_timestamp(),
    clock_timestamp()
);

RESET ROLE;

CREATE TEMP TABLE step_up_results (
    label text PRIMARY KEY,
    result_status text NOT NULL,
    result_time timestamptz,
    result_count integer
) ON COMMIT DROP;

CREATE TEMP TABLE step_up_load_envelopes (
    label text PRIMARY KEY,
    result_status text NOT NULL,
    result_user_id uuid,
    result_session_id uuid,
    result_mfa_method_id uuid,
    result_secret_ciphertext bytea,
    result_secret_nonce bytea,
    result_secret_key_version integer,
    result_expires_at timestamptz,
    result_attempt_count integer,
    result_max_attempts integer,
    result_credential_version bigint
) ON COMMIT DROP;

GRANT SELECT, INSERT, UPDATE, DELETE ON step_up_results
    TO w2cpay_auth, w2cpay_state_owner;
GRANT SELECT, INSERT, UPDATE, DELETE ON step_up_load_envelopes
    TO w2cpay_auth, w2cpay_state_owner;

-- Invalid registry and lifetime values fail before any state is created.
SET ROLE w2cpay_auth;

INSERT INTO step_up_results (label, result_status, result_time)
SELECT
    'invalid_registry',
    result_status,
    result_expires_at
FROM auth.create_admin_step_up_challenge(
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.manual_confirm',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('10', 32), 'hex'),
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '192.0.2.16',
    300,
    3
);

INSERT INTO step_up_results (label, result_status, result_time)
SELECT
    'invalid_challenge_ttl',
    result_status,
    result_expires_at
FROM auth.create_admin_step_up_challenge(
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('10', 32), 'hex'),
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '192.0.2.16',
    301,
    3
);

INSERT INTO step_up_results (label, result_status, result_time)
SELECT
    'created',
    result_status,
    result_expires_at
FROM auth.create_admin_step_up_challenge(
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('10', 32), 'hex'),
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '192.0.2.16',
    300,
    3
);

INSERT INTO step_up_load_envelopes
SELECT 'wrong_binding', loaded.*
FROM auth.load_admin_step_up_challenge(
    decode(repeat('20', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16'
) AS loaded;

INSERT INTO step_up_load_envelopes
SELECT 'ready', loaded.*
FROM auth.load_admin_step_up_challenge(
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16'
) AS loaded;

INSERT INTO step_up_results (label, result_status, result_count)
SELECT 'failure', result_status, result_attempt_count
FROM auth.record_admin_step_up_failure(
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16'
);

INSERT INTO step_up_results (label, result_status, result_time)
SELECT
    'invalid_grant_ttl',
    result_status,
    result_grant_expires_at
FROM auth.complete_admin_step_up_challenge(
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16',
    floor(extract(epoch FROM statement_timestamp()) / 30)::bigint,
    decode(repeat('40', 32), 'hex'),
    121
);

INSERT INTO step_up_results (label, result_status, result_time)
SELECT
    'completed',
    result_status,
    result_grant_expires_at
FROM auth.complete_admin_step_up_challenge(
    decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16',
    floor(extract(epoch FROM statement_timestamp()) / 30)::bigint,
    decode(repeat('40', 32), 'hex'),
    120
);

RESET ROLE;

INSERT INTO step_up_results (
    label,
    result_status,
    result_time,
    result_count
)
SELECT
    envelope.label,
    envelope.result_status,
    envelope.result_expires_at,
    envelope.result_attempt_count
FROM step_up_load_envelopes AS envelope;

DO $assert_initial_flow$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM step_up_results
        WHERE label IN ('invalid_registry', 'invalid_challenge_ttl')
          AND result_status <> 'INVALID_INPUT'
    ) OR (
        SELECT result_status
        FROM step_up_results
        WHERE label = 'created'
    ) <> 'CREATED'
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'wrong_binding'
       ) <> 'REJECTED'
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'ready'
       ) <> 'READY'
       OR (
           SELECT result_count
           FROM step_up_results
           WHERE label = 'ready'
       ) <> 0
       OR EXISTS (
           SELECT 1
           FROM step_up_load_envelopes
           WHERE label = 'wrong_binding'
             AND (
                 result_user_id IS NOT NULL
                 OR result_session_id IS NOT NULL
                 OR result_mfa_method_id IS NOT NULL
                 OR result_secret_ciphertext IS NOT NULL
                 OR result_secret_nonce IS NOT NULL
                 OR result_secret_key_version IS NOT NULL
                 OR result_expires_at IS NOT NULL
                 OR result_attempt_count IS NOT NULL
                 OR result_max_attempts IS NOT NULL
                 OR result_credential_version IS NOT NULL
             )
       )
       OR NOT EXISTS (
           SELECT 1
           FROM step_up_load_envelopes
           WHERE label = 'ready'
             AND result_user_id =
                 '00000000-0000-7000-8000-000000001601'
             AND result_session_id =
                 '00000000-0000-7000-8000-000000001603'
             AND result_mfa_method_id =
                 '00000000-0000-7000-8000-000000001602'
             AND result_secret_ciphertext =
                 decode(repeat('a6', 36), 'hex')
             AND result_secret_nonce =
                 decode(repeat('b6', 12), 'hex')
             AND result_secret_key_version = 1
             AND result_credential_version = 7
       )
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'failure'
       ) <> 'ATTEMPT_RECORDED'
       OR (
           SELECT result_count
           FROM step_up_results
           WHERE label = 'failure'
       ) <> 1
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'invalid_grant_ttl'
       ) <> 'INVALID_INPUT'
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'completed'
       ) <> 'COMPLETED' THEN
        RAISE EXCEPTION 'STEP_UP create/load/failure/complete flow failed';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges AS challenge
        JOIN auth.admin_step_up_grants AS grant_row
          ON grant_row.challenge_id = challenge.id
        WHERE challenge.preauth_token_hash =
              decode(repeat('20', 32), 'hex')
          AND challenge.client_binding_hash =
              decode(repeat('30', 32), 'hex')
          AND challenge.status = 'CONSUMED'
          AND challenge.attempt_count = 1
          AND challenge.consumed_at IS NOT NULL
          AND grant_row.grant_token_hash =
              decode(repeat('40', 32), 'hex')
          AND grant_row.client_binding_hash =
              decode(repeat('30', 32), 'hex')
          AND grant_row.request_hash =
              decode(repeat('10', 32), 'hex')
          AND grant_row.status = 'ACTIVE'
          AND grant_row.issued_at = challenge.consumed_at
    ) THEN
        RAISE EXCEPTION
            'TOTP completion did not atomically create a bound ACTIVE grant';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.mfa_used_timesteps
        WHERE user_id =
              '00000000-0000-7000-8000-000000001601'
    ) <> 1 THEN
        RAISE EXCEPTION 'TOTP timestep was not consumed exactly once';
    END IF;
END
$assert_initial_flow$;

-- A second challenge cannot reuse the already-consumed user timestep.
CREATE TEMP TABLE step_up_used_timestep (
    value bigint PRIMARY KEY
) ON COMMIT DROP;

INSERT INTO step_up_used_timestep (value)
SELECT totp_time_step
FROM auth.mfa_used_timesteps
WHERE user_id = '00000000-0000-7000-8000-000000001601';

GRANT SELECT ON step_up_used_timestep TO w2cpay_auth;

SET ROLE w2cpay_auth;

INSERT INTO step_up_results (label, result_status, result_time)
SELECT 'replay_created', result_status, result_expires_at
FROM auth.create_admin_step_up_challenge(
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('11', 32), 'hex'),
    decode(repeat('21', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    '192.0.2.16',
    300,
    3
);

INSERT INTO step_up_results (label, result_status, result_time)
SELECT
    'replay_complete',
    result_status,
    result_grant_expires_at
FROM auth.complete_admin_step_up_challenge(
    decode(repeat('21', 32), 'hex'),
    decode(repeat('31', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16',
    (
        SELECT value
        FROM step_up_used_timestep
    ),
    decode(repeat('41', 32), 'hex'),
    120
);

RESET ROLE;

DO $assert_replay$
BEGIN
    IF (
        SELECT result_status
        FROM step_up_results
        WHERE label = 'replay_created'
    ) <> 'CREATED'
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'replay_complete'
       ) <> 'TOTP_REPLAY'
       OR NOT EXISTS (
           SELECT 1
           FROM auth.mfa_challenges
           WHERE preauth_token_hash =
                 decode(repeat('21', 32), 'hex')
             AND status = 'FAILED'
             AND consumed_at IS NULL
       )
       OR EXISTS (
           SELECT 1
           FROM auth.admin_step_up_grants
           WHERE grant_token_hash =
                 decode(repeat('41', 32), 'hex')
       ) THEN
        RAISE EXCEPTION 'TOTP replay did not fail atomically';
    END IF;
END
$assert_replay$;

-- A one-attempt challenge becomes terminal after one recorded failure.
SET ROLE w2cpay_auth;

INSERT INTO step_up_results (label, result_status, result_time)
SELECT 'exhaust_created', result_status, result_expires_at
FROM auth.create_admin_step_up_challenge(
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001702',
    decode(repeat('12', 32), 'hex'),
    decode(repeat('22', 32), 'hex'),
    decode(repeat('32', 32), 'hex'),
    '192.0.2.16',
    300,
    1
);

INSERT INTO step_up_results (label, result_status, result_count)
SELECT 'exhausted', result_status, result_attempt_count
FROM auth.record_admin_step_up_failure(
    decode(repeat('22', 32), 'hex'),
    decode(repeat('32', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16'
);

RESET ROLE;

DO $assert_exhausted$
BEGIN
    IF (
        SELECT result_status
        FROM step_up_results
        WHERE label = 'exhausted'
    ) <> 'ATTEMPTS_EXHAUSTED'
       OR (
           SELECT result_count
           FROM step_up_results
           WHERE label = 'exhausted'
       ) <> 1
       OR NOT EXISTS (
           SELECT 1
           FROM auth.mfa_challenges
           WHERE preauth_token_hash =
                 decode(repeat('22', 32), 'hex')
             AND status = 'FAILED'
             AND attempt_count = max_attempts
       ) THEN
        RAISE EXCEPTION 'STEP_UP attempt budget did not fail closed';
    END IF;
END
$assert_exhausted$;

-- Grant binding mismatch must not consume the valid grant.
SET ROLE w2cpay_state_owner;

INSERT INTO step_up_results (label, result_status, result_time)
SELECT 'claim_wrong_request', result_status, result_consumed_at
FROM auth.consume_admin_step_up_grant(
    decode(repeat('40', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('ff', 32), 'hex'),
    '192.0.2.16'
);

RESET ROLE;

DO $assert_wrong_request$
BEGIN
    IF (
        SELECT result_status
        FROM step_up_results
        WHERE label = 'claim_wrong_request'
    ) <> 'REJECTED'
       OR NOT EXISTS (
           SELECT 1
           FROM auth.admin_step_up_grants
           WHERE grant_token_hash =
                 decode(repeat('40', 32), 'hex')
             AND status = 'ACTIVE'
             AND consumed_at IS NULL
       ) THEN
        RAISE EXCEPTION 'grant request-hash mismatch consumed state';
    END IF;
END
$assert_wrong_request$;

-- The claim is part of the caller transaction. Rolling the caller back makes
-- the exact grant available for the same request again.
SAVEPOINT before_rolled_back_claim;

SET ROLE w2cpay_state_owner;

DO $claim_then_rollback$
DECLARE
    v_status text;
BEGIN
    SELECT consumed.result_status
    INTO v_status
    FROM auth.consume_admin_step_up_grant(
        decode(repeat('40', 32), 'hex'),
        decode(repeat('30', 32), 'hex'),
        '00000000-0000-7000-8000-000000001601',
        '00000000-0000-7000-8000-000000001603',
        'invoice.resolve_no_valid_payment',
        'INVOICE',
        '00000000-0000-7000-8000-000000001701',
        decode(repeat('10', 32), 'hex'),
        '192.0.2.16'
    ) AS consumed;

    IF v_status <> 'AUTHORIZED'
       OR NOT EXISTS (
           SELECT 1
           FROM auth.admin_step_up_grants
           WHERE grant_token_hash =
                 decode(repeat('40', 32), 'hex')
             AND status = 'CONSUMED'
             AND consumed_at IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'grant was not consumed inside savepoint';
    END IF;
END
$claim_then_rollback$;

RESET ROLE;

ROLLBACK TO SAVEPOINT before_rolled_back_claim;

DO $assert_claim_rollback$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM auth.admin_step_up_grants
        WHERE grant_token_hash = decode(repeat('40', 32), 'hex')
          AND status = 'ACTIVE'
          AND consumed_at IS NULL
    ) THEN
        RAISE EXCEPTION 'grant claim did not roll back with caller transaction';
    END IF;
END
$assert_claim_rollback$;

SET ROLE w2cpay_state_owner;

INSERT INTO step_up_results (label, result_status, result_time)
SELECT 'claim_committed', result_status, result_consumed_at
FROM auth.consume_admin_step_up_grant(
    decode(repeat('40', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('10', 32), 'hex'),
    '192.0.2.16'
);

INSERT INTO step_up_results (label, result_status, result_time)
SELECT 'claim_replay', result_status, result_consumed_at
FROM auth.consume_admin_step_up_grant(
    decode(repeat('40', 32), 'hex'),
    decode(repeat('30', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001701',
    decode(repeat('10', 32), 'hex'),
    '192.0.2.16'
);

RESET ROLE;

DO $assert_single_use$
BEGIN
    IF (
        SELECT result_status
        FROM step_up_results
        WHERE label = 'claim_committed'
    ) <> 'AUTHORIZED'
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'claim_replay'
       ) <> 'REJECTED'
       OR NOT EXISTS (
           SELECT 1
           FROM auth.admin_step_up_grants
           WHERE grant_token_hash =
                 decode(repeat('40', 32), 'hex')
             AND status = 'CONSUMED'
             AND consumed_at IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'grant was not exactly single-use';
    END IF;
END
$assert_single_use$;

-- Current credential changes invalidate a pending challenge immediately.
SET ROLE w2cpay_auth;

INSERT INTO step_up_results (label, result_status, result_time)
SELECT 'stale_created', result_status, result_expires_at
FROM auth.create_admin_step_up_challenge(
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    'invoice.resolve_no_valid_payment',
    'INVOICE',
    '00000000-0000-7000-8000-000000001703',
    decode(repeat('13', 32), 'hex'),
    decode(repeat('23', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    '192.0.2.16',
    300,
    3
);

RESET ROLE;
SET LOCAL ROLE w2cpay_table_owner;

UPDATE auth.users
SET
    credential_version = credential_version + 1,
    updated_at = clock_timestamp()
WHERE id = '00000000-0000-7000-8000-000000001601';

RESET ROLE;
SET ROLE w2cpay_auth;

INSERT INTO step_up_results (label, result_status)
SELECT 'stale_load', result_status
FROM auth.load_admin_step_up_challenge(
    decode(repeat('23', 32), 'hex'),
    decode(repeat('33', 32), 'hex'),
    '00000000-0000-7000-8000-000000001601',
    '00000000-0000-7000-8000-000000001603',
    '192.0.2.16'
);

RESET ROLE;

DO $assert_stale_credential$
BEGIN
    IF (
        SELECT result_status
        FROM step_up_results
        WHERE label = 'stale_created'
    ) <> 'CREATED'
       OR (
           SELECT result_status
           FROM step_up_results
           WHERE label = 'stale_load'
       ) <> 'REJECTED'
       OR NOT EXISTS (
           SELECT 1
           FROM auth.mfa_challenges
           WHERE preauth_token_hash =
                 decode(repeat('23', 32), 'hex')
             AND status = 'FAILED'
       ) THEN
        RAISE EXCEPTION 'stale credential did not invalidate STEP_UP';
    END IF;
END
$assert_stale_credential$;

-- Check constraints reject an overlong grant lifetime even for the table
-- owner, and runtime capabilities cannot bypass either table or function ACL.
SET LOCAL ROLE w2cpay_table_owner;

DO $constraint_negative$
DECLARE
    denied boolean := false;
BEGIN
    BEGIN
        UPDATE auth.admin_step_up_grants
        SET expires_at = issued_at + interval '3 minutes'
        WHERE grant_token_hash = decode(repeat('40', 32), 'hex');
    EXCEPTION
        WHEN check_violation THEN
            denied := true;
    END;

    IF NOT denied THEN
        RAISE EXCEPTION 'grant lifetime constraint accepted more than 2 minutes';
    END IF;
END
$constraint_negative$;

RESET ROLE;
SET ROLE w2cpay_auth;

DO $auth_direct_access_negative$
DECLARE
    table_denied boolean := false;
    consumer_denied boolean := false;
BEGIN
    BEGIN
        PERFORM 1 FROM auth.admin_step_up_grants LIMIT 1;
    EXCEPTION
        WHEN insufficient_privilege THEN
            table_denied := true;
    END;

    BEGIN
        PERFORM *
        FROM auth.consume_admin_step_up_grant(
            decode(repeat('40', 32), 'hex'),
            decode(repeat('30', 32), 'hex'),
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001603',
            'invoice.resolve_no_valid_payment',
            'INVOICE',
            '00000000-0000-7000-8000-000000001701',
            decode(repeat('10', 32), 'hex'),
            '192.0.2.16'
        );
    EXCEPTION
        WHEN insufficient_privilege THEN
            consumer_denied := true;
    END;

    IF NOT table_denied OR NOT consumer_denied THEN
        RAISE EXCEPTION 'Auth capability bypassed STEP_UP ACL';
    END IF;
END
$auth_direct_access_negative$;

RESET ROLE;
SET ROLE w2cpay_api;

DO $legacy_resolver_negative$
DECLARE
    denied boolean := false;
BEGIN
    BEGIN
        PERFORM *
        FROM payments.resolve_manual_review_no_valid_payment(
            NULL::uuid,
            NULL::bigint,
            NULL::uuid,
            NULL::uuid,
            NULL::varchar,
            NULL::text
        );
    EXCEPTION
        WHEN insufficient_privilege THEN
            denied := true;
    END;

    IF NOT denied THEN
        RAISE EXCEPTION
            'legacy manual-review resolver remained callable by API';
    END IF;
END
$legacy_resolver_negative$;

RESET ROLE;

ROLLBACK;

\echo '014_admin_step_up_security.sql: PASS'
