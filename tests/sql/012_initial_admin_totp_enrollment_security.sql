\set ON_ERROR_STOP on

-- Offline initial-administrator TOTP enrollment boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000014.

BEGIN;

DO $metadata$
DECLARE
    load_function regprocedure :=
        'auth.load_initial_super_admin_totp_enrollment()'::regprocedure;
    activate_function regprocedure :=
        'auth.activate_initial_super_admin_totp(uuid,bigint,bytea,bytea,integer,bigint)'::regprocedure;
    guard_function regprocedure :=
        'auth.guard_initial_admin_mfa_enrollment_immutable()'::regprocedure;
    function_row record;
    definition text;
    session_lock_position integer;
    token_write_position integer;
BEGIN
    SELECT
        p.proowner,
        p.prosecdef,
        p.proconfig,
        p.pronargs,
        pg_catalog.oidvectortypes(p.proargtypes) AS argument_types,
        lower(pg_catalog.pg_get_function_result(p.oid)) AS result_type
    INTO function_row
    FROM pg_catalog.pg_proc AS p
    WHERE p.oid = load_function;

    IF NOT FOUND
       OR function_row.proowner <> 'w2cpay_state_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM true
       OR function_row.proconfig IS DISTINCT FROM
          ARRAY['search_path=pg_catalog, auth, pg_temp']::text[]
       OR function_row.pronargs <> 0
       OR function_row.argument_types <> ''
       OR function_row.result_type <>
          'table(result_status text, result_user_id uuid, result_email text, result_credential_version bigint)' THEN
        RAISE EXCEPTION
            'initial-admin TOTP load function metadata is unsafe';
    END IF;

    SELECT
        p.proowner,
        p.prosecdef,
        p.proconfig,
        p.pronargs,
        pg_catalog.oidvectortypes(p.proargtypes) AS argument_types,
        lower(pg_catalog.pg_get_function_result(p.oid)) AS result_type
    INTO function_row
    FROM pg_catalog.pg_proc AS p
    WHERE p.oid = activate_function;

    IF NOT FOUND
       OR function_row.proowner <> 'w2cpay_state_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM true
       OR function_row.proconfig IS DISTINCT FROM
          ARRAY[
              'search_path=pg_catalog, auth, audit, pg_temp'
          ]::text[]
       OR function_row.pronargs <> 6
       OR function_row.argument_types <>
          'uuid, bigint, bytea, bytea, integer, bigint'
       OR function_row.result_type <>
          'table(result_status text, result_user_id uuid, result_method_id uuid, result_credential_version bigint, result_activated_at timestamp with time zone)' THEN
        RAISE EXCEPTION
            'initial-admin TOTP activation function metadata is unsafe';
    END IF;

    SELECT p.proowner, p.prosecdef, p.proconfig
    INTO function_row
    FROM pg_catalog.pg_proc AS p
    WHERE p.oid = guard_function;

    IF NOT FOUND
       OR function_row.proowner <> 'w2cpay_table_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM false
       OR function_row.proconfig IS DISTINCT FROM
          ARRAY['search_path=pg_catalog']::text[] THEN
        RAISE EXCEPTION
            'initial-admin enrollment immutability guard metadata is unsafe';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger
        WHERE trigger.tgrelid =
              'auth.initial_admin_mfa_enrollments'::regclass
          AND trigger.tgname =
              'trg_initial_admin_mfa_enrollment_immutable'
          AND trigger.tgenabled = 'A'
          AND NOT trigger.tgisinternal
    ) THEN
        RAISE EXCEPTION
            'initial-admin enrollment marker trigger is not ALWAYS enabled';
    END IF;

    IF EXISTS (
        WITH actual_acl AS (
            SELECT
                p.oid::regprocedure AS function_oid,
                privilege.grantee,
                privilege.privilege_type,
                privilege.is_grantable
            FROM pg_catalog.pg_proc AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    p.proacl,
                    pg_catalog.acldefault('f', p.proowner)
                )
            ) AS privilege
            WHERE p.oid IN (
                load_function,
                activate_function,
                guard_function
            )
              AND privilege.grantee <> p.proowner
        ),
        expected_acl (
            function_oid,
            grantee,
            privilege_type,
            is_grantable
        ) AS (
            VALUES
                (
                    load_function,
                    'w2cpay_bootstrap'::regrole::oid,
                    'EXECUTE'::text,
                    false
                ),
                (
                    activate_function,
                    'w2cpay_bootstrap'::regrole::oid,
                    'EXECUTE'::text,
                    false
                )
        )
        SELECT 1
        FROM (
            (
                SELECT * FROM actual_acl
                EXCEPT
                SELECT * FROM expected_acl
            )
            UNION ALL
            (
                SELECT * FROM expected_acl
                EXCEPT
                SELECT * FROM actual_acl
            )
        ) AS acl_mismatch
    ) THEN
        RAISE EXCEPTION
            'initial-admin TOTP function ACL set or grant option is not exact';
    END IF;

    IF NOT has_function_privilege(
        'w2cpay_bootstrap', load_function, 'EXECUTE'
    ) OR NOT has_function_privilege(
        'w2cpay_bootstrap', activate_function, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api', load_function, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api', activate_function, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_auth', load_function, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_auth', activate_function, 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'initial-admin TOTP execution capability boundary is unsafe';
    END IF;

    IF EXISTS (
        WITH actual_acl AS (
            SELECT
                privilege.grantee,
                privilege.privilege_type,
                privilege.is_grantable
            FROM pg_catalog.pg_class AS relation
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    relation.relacl,
                    pg_catalog.acldefault('r', relation.relowner)
                )
            ) AS privilege
            WHERE relation.oid =
                  'auth.initial_admin_mfa_enrollments'::regclass
              AND privilege.grantee <> relation.relowner
        ),
        expected_acl (
            grantee,
            privilege_type,
            is_grantable
        ) AS (
            VALUES
                (
                    'w2cpay_state_owner'::regrole::oid,
                    'SELECT'::text,
                    false
                ),
                (
                    'w2cpay_state_owner'::regrole::oid,
                    'INSERT'::text,
                    false
                ),
                (
                    'w2cpay_backup'::regrole::oid,
                    'SELECT'::text,
                    false
                )
        )
        SELECT 1
        FROM (
            (
                SELECT * FROM actual_acl
                EXCEPT
                SELECT * FROM expected_acl
            )
            UNION ALL
            (
                SELECT * FROM expected_acl
                EXCEPT
                SELECT * FROM actual_acl
            )
        ) AS acl_mismatch
    ) THEN
        RAISE EXCEPTION
            'initial-admin enrollment marker table ACL is not exact';
    END IF;

    IF NOT has_column_privilege(
        'w2cpay_state_owner',
        'auth.initial_admin_mfa_enrollments',
        'recorded_at',
        'UPDATE'
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            attribute.attacl
        ) AS privilege
        WHERE attribute.attrelid =
              'auth.initial_admin_mfa_enrollments'::regclass
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
          AND (
              privilege.grantee <>
                  'w2cpay_state_owner'::regrole::oid
              OR privilege.privilege_type <> 'UPDATE'
              OR privilege.is_grantable
              OR attribute.attname <> 'recorded_at'
          )
    ) THEN
        RAISE EXCEPTION
            'initial-admin enrollment marker column ACL is not exact';
    END IF;

    IF has_table_privilege(
        'w2cpay_bootstrap',
        'auth.initial_admin_mfa_enrollments',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.user_mfa_methods',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.mfa_used_timesteps',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.users',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.auth_sessions',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.auth_refresh_tokens',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.mfa_challenges',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'auth.auth_security_events',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap',
        'audit.audit_logs',
        'SELECT,INSERT,UPDATE,DELETE'
    ) THEN
        RAISE EXCEPTION
            'bootstrap capability has direct authentication-table privileges';
    END IF;

    definition :=
        upper(pg_catalog.pg_get_functiondef(activate_function));
    session_lock_position := position(
        'FROM AUTH.AUTH_SESSIONS AS SESSION' IN definition
    );
    token_write_position := position(
        'UPDATE AUTH.AUTH_REFRESH_TOKENS AS TOKEN' IN definition
    );

    IF position('PG_ADVISORY_XACT_LOCK' IN definition) = 0
       OR position(
           'FROM AUTH.BOOTSTRAP_INITIALIZATION AS INITIALIZATION'
           IN definition
       ) = 0
       OR position(
           'FROM AUTH.INITIAL_ADMIN_MFA_ENROLLMENTS AS MARKER'
           IN definition
       ) = 0
       OR position('FROM AUTH.USERS AS U' IN definition) = 0
       OR (
           length(definition) -
           length(replace(definition, 'FOR UPDATE', ''))
       ) / length('FOR UPDATE') < 3
       OR session_lock_position = 0
       OR token_write_position = 0
       OR session_lock_position >= token_write_position
       OR position(
           'P_VERIFIED_TIMESTEP NOT BETWEEN' IN definition
       ) = 0
       OR position(
           'V_CURRENT_TIMESTEP - 1 AND V_CURRENT_TIMESTEP + 1'
           IN definition
       ) = 0
       OR position('IDEMPOTENCY_CONFLICT' IN definition) = 0
       OR position('V_PERSISTED_CIPHERTEXT' IN definition) = 0
       OR position('V_PERSISTED_NONCE' IN definition) = 0
       OR position('V_PERSISTED_KEY_VERSION' IN definition) = 0
       OR position(
           'P_SECRET_CIPHERTEXT IS DISTINCT FROM'
           IN definition
       ) = 0
       OR position(
           'P_SECRET_NONCE IS DISTINCT FROM'
           IN definition
       ) = 0
       OR position('INET_CLIENT_ADDR()' IN definition) = 0
       OR position(
           'CURRENT_SETTING(''APPLICATION_NAME'', TRUE)'
           IN definition
       ) = 0 THEN
        RAISE EXCEPTION
            'activation lacks locks, timestep validation, or envelope-bound idempotency';
    END IF;
END
$metadata$;

SELECT EXISTS (
    SELECT 1
    FROM auth.initial_admin_mfa_enrollments
    WHERE evidence_source IN (
        'MIGRATION_ACTIVE_TOTP',
        'MIGRATION_HISTORY_MFA_DISABLED'
    )
) AS has_migration_backfill
\gset

\if :has_migration_backfill

DO $migration_backfill_state$
DECLARE
    marker record;
    imported_event record;
    imported_audit record;
    v_user_mfa_enabled boolean;
    v_user_credential_version bigint;
    v_method_status varchar(20);
    v_method_verified_at timestamptz;
    v_expected_application text;
BEGIN
    SELECT *
    INTO marker
    FROM auth.initial_admin_mfa_enrollments
    WHERE singleton;

    SELECT u.two_factor_enabled, u.credential_version
    INTO v_user_mfa_enabled, v_user_credential_version
    FROM auth.users AS u
    WHERE u.id = marker.initial_user_id;

    SELECT method.status, method.verified_at
    INTO v_method_status, v_method_verified_at
    FROM auth.user_mfa_methods AS method
    WHERE method.id = marker.mfa_method_id
      AND method.user_id = marker.initial_user_id
      AND method.method_type = 'TOTP';

    IF NOT FOUND
       OR marker.evidence_source NOT IN (
           'MIGRATION_ACTIVE_TOTP',
           'MIGRATION_HISTORY_MFA_DISABLED'
       )
       OR (
           marker.evidence_source = 'MIGRATION_ACTIVE_TOTP'
           AND (
               NOT v_user_mfa_enabled
               OR v_method_status <> 'ACTIVE'
               OR v_method_verified_at IS NULL
               OR marker.activated_at IS NULL
           )
       )
       OR (
           marker.evidence_source =
               'MIGRATION_HISTORY_MFA_DISABLED'
           AND (
               v_user_mfa_enabled
               OR marker.activated_at IS NOT NULL
           )
       ) THEN
        RAISE EXCEPTION
            'migration backfill marker does not preserve the source MFA state';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.mfa_challenges AS challenge
        WHERE challenge.user_id = marker.initial_user_id
          AND challenge.purpose = 'LOGIN'
          AND challenge.status = 'PENDING'
    ) OR EXISTS (
        SELECT 1
        FROM auth.auth_sessions AS session
        WHERE session.user_id = marker.initial_user_id
          AND session.status = 'ACTIVE'
    ) OR EXISTS (
        SELECT 1
        FROM auth.auth_sessions AS session
        JOIN auth.auth_refresh_tokens AS token
          ON token.session_id = session.id
        WHERE session.user_id = marker.initial_user_id
          AND token.status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION
            'migration backfill left a login challenge, session, or refresh token active';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.auth_security_events AS event
        WHERE event.user_id = marker.initial_user_id
          AND event.event_type =
              'auth.initial_admin.mfa_boundary_imported'
    ) <> 1 OR (
        SELECT count(*)
        FROM audit.audit_logs AS audit
        WHERE audit.user_id = marker.initial_user_id
          AND audit.action =
              'auth.initial_admin.mfa_boundary_imported'
    ) <> 1 THEN
        RAISE EXCEPTION
            'migration backfill event/audit cardinality is not exactly one';
    END IF;

    SELECT event.*
    INTO imported_event
    FROM auth.auth_security_events AS event
    WHERE event.user_id = marker.initial_user_id
      AND event.event_type =
          'auth.initial_admin.mfa_boundary_imported';

    SELECT audit.*
    INTO imported_audit
    FROM audit.audit_logs AS audit
    WHERE audit.user_id = marker.initial_user_id
      AND audit.action =
          'auth.initial_admin.mfa_boundary_imported';

    v_expected_application :=
        imported_event.details->>'client_application';

    IF imported_event.details->>'migration' <> '000014'
       OR imported_event.details->>'evidence_source' <>
          marker.evidence_source
       OR (imported_event.details->>'previous_credential_version')::bigint
          + 1 <>
          (imported_event.details->>'new_credential_version')::bigint
       OR (imported_event.details->>'new_credential_version')::bigint
          <> v_user_credential_version
       OR imported_event.details->>'mfa_enabled_before' <>
          v_user_mfa_enabled::text
       OR imported_event.details->>'mfa_enabled_after' <>
          v_user_mfa_enabled::text
       OR imported_event.ip_address IS DISTINCT FROM
          imported_audit.ip_address
       OR v_expected_application IS NULL
       OR char_length(v_expected_application) NOT BETWEEN 1 AND 128
       OR imported_audit.user_agent IS DISTINCT FROM
          v_expected_application
       OR imported_audit.old_data->>'mfa_enabled' <>
          v_user_mfa_enabled::text
       OR imported_audit.new_data->>'mfa_enabled' <>
          v_user_mfa_enabled::text
       OR (imported_audit.old_data->>'credential_version')::bigint
          + 1 <>
          (imported_audit.new_data->>'credential_version')::bigint
       OR (imported_audit.new_data->>'credential_version')::bigint
          <> v_user_credential_version
       OR imported_audit.new_data->>'evidence_source' <>
          marker.evidence_source
       OR marker.evidence->>'previous_credential_version' <>
          imported_event.details->>'previous_credential_version'
       OR marker.evidence->>'new_credential_version' <>
          imported_event.details->>'new_credential_version'
       OR marker.evidence->>'failed_login_challenge_count' <>
          imported_event.details->>'failed_login_challenge_count'
       OR marker.evidence->>'revoked_session_count' <>
          imported_event.details->>'revoked_session_count'
       OR marker.evidence->>'revoked_refresh_token_count' <>
          imported_event.details->>'revoked_refresh_token_count' THEN
        RAISE EXCEPTION
            'migration backfill forensic evidence or credential fence is inconsistent';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.auth_security_events AS event
        WHERE event.user_id = marker.initial_user_id
          AND event.event_type = 'auth.session.revoked'
          AND event.details->>'reason' =
              'INITIAL_ADMIN_MFA_BOUNDARY_IMPORT'
    ) <> (imported_event.details->>'revoked_session_count')::integer THEN
        RAISE EXCEPTION
            'migration backfill session revocation evidence count is inconsistent';
    END IF;

    IF imported_event.details ?| ARRAY[
           'secret',
           'secret_ciphertext',
           'secret_nonce',
           'ciphertext',
           'nonce',
           'timestep',
           'verified_timestep'
       ]
       OR COALESCE(imported_audit.old_data, '{}'::jsonb) ?| ARRAY[
           'secret',
           'secret_ciphertext',
           'secret_nonce',
           'ciphertext',
           'nonce',
           'timestep',
           'verified_timestep'
       ]
       OR COALESCE(imported_audit.new_data, '{}'::jsonb) ?| ARRAY[
           'secret',
           'secret_ciphertext',
           'secret_nonce',
           'ciphertext',
           'nonce',
           'timestep',
           'verified_timestep'
       ]
       OR marker.evidence ?| ARRAY[
           'secret',
           'secret_ciphertext',
           'secret_nonce',
           'ciphertext',
           'nonce',
           'timestep',
           'verified_timestep'
       ] THEN
        RAISE EXCEPTION
            'migration backfill forensic evidence contains secret material or timestep';
    END IF;
END
$migration_backfill_state$;

ROLLBACK;

\echo '012_initial_admin_totp_enrollment_security.sql: PASS (migration backfill)'
\quit

\endif

-- API and Auth must fail at PostgreSQL permission checking, not merely return a
-- business status from the privileged implementation.
SET ROLE w2cpay_api;

DO $api_denied$
BEGIN
    BEGIN
        PERFORM *
        FROM auth.load_initial_super_admin_totp_enrollment();
        RAISE EXCEPTION 'API unexpectedly executed enrollment load';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        PERFORM *
        FROM auth.activate_initial_super_admin_totp(
            '00000000-0000-7000-8000-000000001701',
            1,
            decode(repeat('aa', 36), 'hex'),
            decode(repeat('bb', 12), 'hex'),
            1,
            floor(extract(epoch FROM statement_timestamp()) / 30)::bigint
        );
        RAISE EXCEPTION 'API unexpectedly executed enrollment activation';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$api_denied$;

RESET ROLE;
SET ROLE w2cpay_auth;

DO $auth_denied$
BEGIN
    BEGIN
        PERFORM *
        FROM auth.load_initial_super_admin_totp_enrollment();
        RAISE EXCEPTION 'Auth unexpectedly executed enrollment load';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        PERFORM *
        FROM auth.activate_initial_super_admin_totp(
            '00000000-0000-7000-8000-000000001701',
            1,
            decode(repeat('aa', 36), 'hex'),
            decode(repeat('bb', 12), 'hex'),
            1,
            floor(extract(epoch FROM statement_timestamp()) / 30)::bigint
        );
        RAISE EXCEPTION 'Auth unexpectedly executed enrollment activation';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$auth_denied$;

RESET ROLE;
SET ROLE w2cpay_bootstrap;

DO $bootstrap_direct_table_denied$
BEGIN
    BEGIN
        PERFORM 1 FROM auth.initial_admin_mfa_enrollments;
        RAISE EXCEPTION
            'bootstrap unexpectedly read the permanent enrollment marker';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        PERFORM 1 FROM auth.user_mfa_methods;
        RAISE EXCEPTION
            'bootstrap unexpectedly read MFA methods directly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$bootstrap_direct_table_denied$;

DO $uninitialized_load$
DECLARE
    v_status text;
BEGIN
    SELECT result_status
    INTO v_status
    FROM auth.load_initial_super_admin_totp_enrollment();

    IF v_status <> 'INITIAL_ADMIN_UNAVAILABLE' THEN
        RAISE EXCEPTION
            'load did not fail closed before initial-admin bootstrap: %',
            v_status;
    END IF;
END
$uninitialized_load$;

SELECT auth.bootstrap_initial_super_admin(
    '00000000-0000-7000-8000-000000001700',
    'initial-totp-security',
    'initial-totp-security@example.com',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789012345678901$01234567890123456789012345678901'
);

DO $ready_load$
DECLARE
    loaded record;
BEGIN
    SELECT *
    INTO loaded
    FROM auth.load_initial_super_admin_totp_enrollment();

    IF loaded.result_status <> 'READY'
       OR loaded.result_user_id <>
          '00000000-0000-7000-8000-000000001700'::uuid
       OR loaded.result_email <>
          'initial-totp-security@example.com'
       OR loaded.result_credential_version <> 1 THEN
        RAISE EXCEPTION
            'load did not return the immutable initial-admin target: %',
            loaded;
    END IF;
END
$ready_load$;

RESET ROLE;

-- A marker reconstructed from pre-v14 state cannot prove that the caller's
-- supplied envelope is the original one. Even the same method UUID therefore
-- remains closed rather than returning an idempotent activation receipt.
SAVEPOINT migration_marker_behavior;
SET ROLE w2cpay_table_owner;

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
    '00000000-0000-7000-8000-000000001709',
    '00000000-0000-7000-8000-000000001700',
    'TOTP',
    decode(repeat('e1', 36), 'hex'),
    decode(repeat('e2', 12), 'hex'),
    3,
    'ACTIVE',
    statement_timestamp()
);

UPDATE auth.users
SET two_factor_enabled = true
WHERE id = '00000000-0000-7000-8000-000000001700';

INSERT INTO auth.initial_admin_mfa_enrollments (
    singleton,
    initial_user_id,
    mfa_method_id,
    enrollment_method,
    activated_at,
    evidence_source,
    evidence
)
VALUES (
    true,
    '00000000-0000-7000-8000-000000001700',
    '00000000-0000-7000-8000-000000001709',
    'TOTP',
    statement_timestamp(),
    'MIGRATION_ACTIVE_TOTP',
    jsonb_build_object('migration', '000014')
);

RESET ROLE;
SET ROLE w2cpay_bootstrap;

DO $migration_marker_has_no_idempotent_receipt$
DECLARE
    v_status text;
BEGIN
    SELECT result_status
    INTO v_status
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001709',
        1,
        decode(repeat('e1', 36), 'hex'),
        decode(repeat('e2', 12), 'hex'),
        3,
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint
    );

    IF v_status <> 'ALREADY_ENROLLED' THEN
        RAISE EXCEPTION
            'migration-backfilled marker fabricated an idempotent receipt: %',
            v_status;
    END IF;
END
$migration_marker_has_no_idempotent_receipt$;

RESET ROLE;
ROLLBACK TO SAVEPOINT migration_marker_behavior;

SET ROLE w2cpay_table_owner;

-- Build pre-activation state that must either survive a rejected call in full
-- or be invalidated atomically by successful activation.
INSERT INTO auth.users (
    id,
    username,
    email,
    password_hash,
    status,
    two_factor_enabled,
    failed_login_count,
    created_at,
    updated_at
)
VALUES (
    '00000000-0000-7000-8000-000000001710',
    'nonce-conflict-owner',
    'nonce-conflict-owner@example.com',
    '$argon2id$v=19$m=65536,t=3,p=2$1123456789012345678901$11234567890123456789012345678901',
    'ACTIVE',
    false,
    0,
    statement_timestamp(),
    statement_timestamp()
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
    '00000000-0000-7000-8000-000000001711',
    '00000000-0000-7000-8000-000000001710',
    'TOTP',
    decode(repeat('91', 36), 'hex'),
    decode(repeat('11', 12), 'hex'),
    7,
    'ACTIVE',
    statement_timestamp(),
    statement_timestamp(),
    statement_timestamp()
);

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
    credential_version,
    created_ip
)
VALUES (
    '00000000-0000-7000-8000-000000001720',
    '00000000-0000-7000-8000-000000001700',
    'LOGIN',
    'INITIAL_MFA_PENDING_TEST',
    'PENDING',
    0,
    5,
    statement_timestamp() + interval '5 minutes',
    statement_timestamp(),
    1,
    '192.0.2.10'::inet
);

INSERT INTO auth.auth_sessions (
    id,
    user_id,
    family_id,
    status,
    created_ip,
    expires_at,
    created_at,
    updated_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000001730',
        '00000000-0000-7000-8000-000000001700',
        '00000000-0000-7000-8000-000000001731',
        'ACTIVE',
        '192.0.2.10'::inet,
        statement_timestamp() + interval '1 day',
        statement_timestamp(),
        statement_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001740',
        '00000000-0000-7000-8000-000000001700',
        '00000000-0000-7000-8000-000000001741',
        'REVOKED',
        '192.0.2.10'::inet,
        statement_timestamp() + interval '1 day',
        statement_timestamp(),
        statement_timestamp()
    );

INSERT INTO auth.auth_refresh_tokens (
    id,
    session_id,
    family_id,
    token_hash,
    status,
    issued_at,
    expires_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000001732',
        '00000000-0000-7000-8000-000000001730',
        '00000000-0000-7000-8000-000000001731',
        decode(repeat('31', 32), 'hex'),
        'ACTIVE',
        statement_timestamp(),
        statement_timestamp() + interval '1 day'
    ),
    (
        '00000000-0000-7000-8000-000000001733',
        '00000000-0000-7000-8000-000000001730',
        '00000000-0000-7000-8000-000000001731',
        decode(repeat('32', 32), 'hex'),
        'USED',
        statement_timestamp(),
        statement_timestamp() + interval '1 day'
    ),
    (
        '00000000-0000-7000-8000-000000001742',
        '00000000-0000-7000-8000-000000001740',
        '00000000-0000-7000-8000-000000001741',
        decode(repeat('41', 32), 'hex'),
        'ACTIVE',
        statement_timestamp(),
        statement_timestamp() + interval '1 day'
    );

-- Remove the authoritative platform binding to prove that legacy users.role is
-- never accepted as a substitute.
DELETE FROM auth.user_role_bindings AS binding
USING auth.roles AS role
WHERE binding.user_id =
      '00000000-0000-7000-8000-000000001700'
  AND binding.role_id = role.id
  AND binding.merchant_id IS NULL
  AND role.code = 'SUPER_ADMIN'
  AND role.scope_type = 'PLATFORM'
  AND role.is_system;

RESET ROLE;
SET ROLE w2cpay_bootstrap;

DO $binding_rejected$
DECLARE
    v_status text;
BEGIN
    SELECT result_status
    INTO v_status
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint
    );

    IF v_status <> 'BINDING_INVALID' THEN
        RAISE EXCEPTION
            'activation accepted a legacy role without system binding: %',
            v_status;
    END IF;
END
$binding_rejected$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $rejected_call_is_read_only$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM auth.user_mfa_methods
        WHERE id = '00000000-0000-7000-8000-000000001701'
    ) OR EXISTS (
        SELECT 1
        FROM auth.initial_admin_mfa_enrollments
    ) OR (
        SELECT two_factor_enabled
        FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000001700'
    ) OR (
        SELECT credential_version
        FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000001700'
    ) <> 1 THEN
        RAISE EXCEPTION
            'binding rejection retained partial activation state';
    END IF;
END
$rejected_call_is_read_only$;

INSERT INTO auth.user_role_bindings (
    user_id,
    role_id,
    merchant_id,
    scope
)
SELECT
    '00000000-0000-7000-8000-000000001700',
    role.id,
    NULL,
    '{}'::jsonb
FROM auth.roles AS role
WHERE role.code = 'SUPER_ADMIN'
  AND role.scope_type = 'PLATFORM'
  AND role.is_system;

RESET ROLE;
SET ROLE w2cpay_bootstrap;

DO $input_and_atomicity$
DECLARE
    v_status text;
    v_current_timestep bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT result_status
    INTO v_status
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-4000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        v_current_timestep
    );
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'non-v7 method id was accepted: %', v_status;
    END IF;

    SELECT result_status
    INTO v_status
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        v_current_timestep - 2
    );
    IF v_status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION 'stale enrollment timestep was accepted: %',
            v_status;
    END IF;

    SELECT result_status
    INTO v_status
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        2,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        v_current_timestep
    );
    IF v_status <> 'STALE_CREDENTIAL_VERSION' THEN
        RAISE EXCEPTION 'stale credential snapshot was accepted: %',
            v_status;
    END IF;

    -- The other user's key-version/nonce pair forces the expected unique
    -- conflict after method insertion begins.
    SELECT result_status
    INTO v_status
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('11', 12), 'hex'),
        7,
        v_current_timestep
    );
    IF v_status <> 'CONFLICT' THEN
        RAISE EXCEPTION 'nonce conflict was not fail closed: %', v_status;
    END IF;
END
$input_and_atomicity$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $conflict_rolled_back$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM auth.user_mfa_methods
        WHERE id = '00000000-0000-7000-8000-000000001701'
    ) OR EXISTS (
        SELECT 1
        FROM auth.mfa_used_timesteps
        WHERE user_id = '00000000-0000-7000-8000-000000001700'
    ) OR EXISTS (
        SELECT 1
        FROM auth.initial_admin_mfa_enrollments
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE id = '00000000-0000-7000-8000-000000001720'
          AND status = 'PENDING'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001730'
          AND status = 'ACTIVE'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001732'
          AND status = 'ACTIVE'
    ) OR (
        SELECT two_factor_enabled
        FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000001700'
    ) OR (
        SELECT credential_version
        FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000001700'
    ) <> 1 THEN
        RAISE EXCEPTION
            'activation conflict retained a partial method/timestep/revocation/user write';
    END IF;
END
$conflict_rolled_back$;

RESET ROLE;
SET ROLE w2cpay_bootstrap;

DO $activate_and_repeat$
DECLARE
    activated record;
    conflicting record;
    repeated record;
    other_repeat record;
    v_current_timestep bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT *
    INTO activated
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        v_current_timestep
    );

    IF activated.result_status <> 'ACTIVATED'
       OR activated.result_user_id <>
          '00000000-0000-7000-8000-000000001700'::uuid
       OR activated.result_method_id <>
          '00000000-0000-7000-8000-000000001701'::uuid
       OR activated.result_credential_version <> 2
       OR activated.result_activated_at IS NULL THEN
        RAISE EXCEPTION 'first activation receipt is invalid: %', activated;
    END IF;

    SELECT *
    INTO conflicting
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('ac', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        v_current_timestep
    );

    IF conflicting.result_status <> 'IDEMPOTENCY_CONFLICT'
       OR conflicting.result_method_id <>
          '00000000-0000-7000-8000-000000001701'::uuid
       OR conflicting.result_credential_version <> 2
       OR conflicting.result_activated_at IS DISTINCT FROM
          activated.result_activated_at THEN
        RAISE EXCEPTION
            'same-method/different-ciphertext retry was confirmed: %',
            conflicting;
    END IF;

    SELECT *
    INTO conflicting
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('24', 12), 'hex'),
        7,
        v_current_timestep
    );

    IF conflicting.result_status <> 'IDEMPOTENCY_CONFLICT' THEN
        RAISE EXCEPTION
            'same-method/different-nonce retry was confirmed: %',
            conflicting;
    END IF;

    SELECT *
    INTO conflicting
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        8,
        v_current_timestep
    );

    IF conflicting.result_status <> 'IDEMPOTENCY_CONFLICT' THEN
        RAISE EXCEPTION
            'same-method/different-key-version retry was confirmed: %',
            conflicting;
    END IF;

    -- Idempotent uncertainty retry must remain successful even when its old
    -- timestep and credential snapshot are no longer current.
    SELECT *
    INTO repeated
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001701',
        1,
        decode(repeat('aa', 36), 'hex'),
        decode(repeat('22', 12), 'hex'),
        7,
        v_current_timestep - 100
    );

    IF repeated.result_status <> 'ALREADY_ACTIVATED'
       OR repeated.result_method_id <>
          '00000000-0000-7000-8000-000000001701'::uuid
       OR repeated.result_credential_version <> 2
       OR repeated.result_activated_at IS DISTINCT FROM
          activated.result_activated_at THEN
        RAISE EXCEPTION
            'same-method activation retry is not idempotent: %',
            repeated;
    END IF;

    SELECT *
    INTO other_repeat
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001702',
        2,
        decode(repeat('ab', 36), 'hex'),
        decode(repeat('23', 12), 'hex'),
        8,
        v_current_timestep
    );

    IF other_repeat.result_status <> 'ALREADY_ENROLLED'
       OR other_repeat.result_method_id <>
          '00000000-0000-7000-8000-000000001701'::uuid THEN
        RAISE EXCEPTION
            'different-method repeat did not remain closed: %',
            other_repeat;
    END IF;
END
$activate_and_repeat$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $persisted_activation$
DECLARE
    v_current_timestep bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
    v_application_name text := left(
        COALESCE(
            NULLIF(current_setting('application_name', true), ''),
            'unknown'
        ),
        128
    );
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM auth.users
        WHERE id = '00000000-0000-7000-8000-000000001700'
          AND two_factor_enabled
          AND credential_version = 2
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.user_mfa_methods
        WHERE id = '00000000-0000-7000-8000-000000001701'
          AND user_id = '00000000-0000-7000-8000-000000001700'
          AND method_type = 'TOTP'
          AND status = 'ACTIVE'
          AND verified_at IS NOT NULL
          AND secret_ciphertext = decode(repeat('aa', 36), 'hex')
          AND secret_nonce = decode(repeat('22', 12), 'hex')
          AND secret_key_version = 7
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.mfa_used_timesteps
        WHERE user_id = '00000000-0000-7000-8000-000000001700'
          AND mfa_method_id =
              '00000000-0000-7000-8000-000000001701'
          AND totp_time_step = v_current_timestep
          AND challenge_id IS NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.initial_admin_mfa_enrollments
        WHERE singleton
          AND initial_user_id =
              '00000000-0000-7000-8000-000000001700'
          AND mfa_method_id =
              '00000000-0000-7000-8000-000000001701'
          AND enrollment_method = 'TOTP'
          AND activated_at IS NOT NULL
          AND evidence_source = 'OFFLINE_BOOTSTRAP'
          AND evidence->>'previous_credential_version' = '1'
          AND evidence->>'new_credential_version' = '2'
    ) THEN
        RAISE EXCEPTION
            'activation did not persist the method, replay fence, user state, and marker atomically';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE id = '00000000-0000-7000-8000-000000001720'
          AND status = 'FAILED'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001730'
          AND status = 'REVOKED'
          AND revoked_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001732'
          AND status = 'REVOKED'
          AND revoked_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001733'
          AND status = 'USED'
          AND revoked_at IS NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001740'
          AND status = 'REVOKED'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001742'
          AND status = 'REVOKED'
          AND revoked_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION
            'activation did not fail challenges or revoke session then token state safely';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE user_id = '00000000-0000-7000-8000-000000001700'
          AND event_type = 'auth.initial_admin.mfa_activated'
    ) <> 1 OR (
        SELECT count(*)
        FROM audit.audit_logs
        WHERE user_id = '00000000-0000-7000-8000-000000001700'
          AND action = 'auth.initial_admin.mfa_activated'
    ) <> 1 THEN
        RAISE EXCEPTION
            'activation audit/security event cardinality is not exactly one';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_security_events AS event
        JOIN audit.audit_logs AS audit
          ON audit.user_id = event.user_id
         AND audit.action = 'auth.initial_admin.mfa_activated'
        JOIN auth.initial_admin_mfa_enrollments AS marker
          ON marker.initial_user_id = event.user_id
         AND marker.singleton
        WHERE event.user_id =
              '00000000-0000-7000-8000-000000001700'
          AND event.event_type = 'auth.initial_admin.mfa_activated'
          AND event.ip_address IS NOT DISTINCT FROM
              inet_client_addr()
          AND audit.ip_address IS NOT DISTINCT FROM
              inet_client_addr()
          AND event.details->>'client_application' =
              v_application_name
          AND audit.user_agent = v_application_name
          AND audit.new_data->>'client_application' =
              v_application_name
          AND marker.evidence->>'client_application' =
              v_application_name
    ) THEN
        RAISE EXCEPTION
            'activation forensic IP/application evidence is not DB sourced';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE user_id = '00000000-0000-7000-8000-000000001700'
          AND event_type = 'auth.initial_admin.mfa_activated'
          AND (
              details ?| ARRAY[
                  'secret',
                  'secret_ciphertext',
                  'secret_nonce',
                  'ciphertext',
                  'nonce',
                  'timestep',
                  'verified_timestep'
              ]
              OR details::text ILIKE '%' || repeat('aa', 36) || '%'
              OR details::text ILIKE '%' || repeat('22', 12) || '%'
          )
    ) OR EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE user_id = '00000000-0000-7000-8000-000000001700'
          AND action = 'auth.initial_admin.mfa_activated'
          AND (
              COALESCE(old_data, '{}'::jsonb) ?| ARRAY[
                  'secret',
                  'secret_ciphertext',
                  'secret_nonce',
                  'ciphertext',
                  'nonce',
                  'timestep',
                  'verified_timestep'
              ]
              OR COALESCE(new_data, '{}'::jsonb) ?| ARRAY[
                  'secret',
                  'secret_ciphertext',
                  'secret_nonce',
                  'ciphertext',
                  'nonce',
                  'timestep',
                  'verified_timestep'
              ]
              OR COALESCE(old_data, '{}'::jsonb)::text
                 ILIKE '%' || repeat('aa', 36) || '%'
              OR COALESCE(new_data, '{}'::jsonb)::text
                 ILIKE '%' || repeat('aa', 36) || '%'
              OR COALESCE(old_data, '{}'::jsonb)::text
                 ILIKE '%' || repeat('22', 12) || '%'
              OR COALESCE(new_data, '{}'::jsonb)::text
                 ILIKE '%' || repeat('22', 12) || '%'
          )
    ) THEN
        RAISE EXCEPTION
            'activation audit/security evidence contains secret material or timestep';
    END IF;
END
$persisted_activation$;

DO $marker_immutable$
BEGIN
    BEGIN
        UPDATE auth.initial_admin_mfa_enrollments
        SET recorded_at = recorded_at
        WHERE singleton;
        RAISE EXCEPTION 'permanent marker UPDATE unexpectedly succeeded';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        DELETE FROM auth.initial_admin_mfa_enrollments
        WHERE singleton;
        RAISE EXCEPTION 'permanent marker DELETE unexpectedly succeeded';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;
END
$marker_immutable$;

-- Later revocation and MFA disablement must not recreate bootstrap eligibility.
UPDATE auth.user_mfa_methods
SET
    status = 'REVOKED',
    updated_at = statement_timestamp()
WHERE id = '00000000-0000-7000-8000-000000001701';

UPDATE auth.users
SET
    two_factor_enabled = false,
    updated_at = statement_timestamp()
WHERE id = '00000000-0000-7000-8000-000000001700';

RESET ROLE;
SET ROLE w2cpay_bootstrap;

DO $marker_never_reopens$
DECLARE
    loaded record;
    repeated record;
BEGIN
    SELECT *
    INTO loaded
    FROM auth.load_initial_super_admin_totp_enrollment();

    IF loaded.result_status <> 'ALREADY_ACTIVATED' THEN
        RAISE EXCEPTION
            'revoked method reopened enrollment through load: %',
            loaded;
    END IF;

    SELECT *
    INTO repeated
    FROM auth.activate_initial_super_admin_totp(
        '00000000-0000-7000-8000-000000001702',
        2,
        decode(repeat('ab', 36), 'hex'),
        decode(repeat('23', 12), 'hex'),
        8,
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint
    );

    IF repeated.result_status <> 'ALREADY_ENROLLED' THEN
        RAISE EXCEPTION
            'revoked method reopened activation: %',
            repeated;
    END IF;
END
$marker_never_reopens$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

-- SQL cannot execute the down migration concurrently inside this transaction.
-- Assert the exact relation-lock pair and order used by down; the integration
-- test exercises the two-connection race.
LOCK TABLE auth.bootstrap_initialization IN ACCESS EXCLUSIVE MODE;
LOCK TABLE auth.initial_admin_mfa_enrollments IN ACCESS EXCLUSIVE MODE;

DO $down_lock_contract$
BEGIN
    IF (
        SELECT count(*)
        FROM pg_catalog.pg_locks AS lock
        WHERE lock.pid = pg_catalog.pg_backend_pid()
          AND lock.locktype = 'relation'
          AND lock.mode = 'AccessExclusiveLock'
          AND lock.granted
          AND lock.relation IN (
              'auth.bootstrap_initialization'::regclass,
              'auth.initial_admin_mfa_enrollments'::regclass
          )
    ) <> 2 THEN
        RAISE EXCEPTION
            'down lock contract does not cover both bootstrap singletons';
    END IF;
END
$down_lock_contract$;

RESET ROLE;

ROLLBACK;

\echo '012_initial_admin_totp_enrollment_security.sql: PASS'
