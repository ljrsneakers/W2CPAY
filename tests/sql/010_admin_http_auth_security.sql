\set ON_ERROR_STOP on

-- Hash-only administrator HTTP refresh boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000012 or
-- later and provisioned with the dedicated w2cpay_auth LOGIN capability.

BEGIN;

DO $metadata$
DECLARE
    function_oid regprocedure :=
        'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::regprocedure;
    preauth_function_oid regprocedure :=
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure;
    legacy_function_oid regprocedure :=
        'auth.rotate_auth_refresh_token(uuid,uuid,bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::regprocedure;
    hash_logout_function regprocedure :=
        to_regprocedure(
            'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'
        );
    step_up_create_function regprocedure :=
        to_regprocedure(
            'auth.create_admin_step_up_challenge(' ||
            'uuid,uuid,character varying,character varying,uuid,' ||
            'bytea,bytea,bytea,inet,integer,integer)'
        );
    legacy_logout_function regprocedure :=
        'auth.revoke_auth_session(uuid,uuid,uuid,text,inet,bytea)'::regprocedure;
    boundary_functions regprocedure[] := ARRAY[
        preauth_function_oid,
        function_oid,
        legacy_function_oid
    ];
    function_row record;
    definition text;
    preauth_definition text;
    role_name text;
    allowed_functions regprocedure[] := ARRAY[
        'auth.lookup_admin_login_credential(text)'::regprocedure,
        'auth.record_admin_login_failure(text,inet)'::regprocedure,
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure,
        'auth.load_admin_login_mfa_preauth(bytea,bytea,inet)'::regprocedure,
        'auth.record_admin_login_mfa_preauth_failure(bytea,bytea,inet)'::regprocedure,
        'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure,
        'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::regprocedure
    ];
BEGIN
    IF hash_logout_function IS NULL THEN
        allowed_functions :=
            array_append(allowed_functions, legacy_logout_function);
    ELSE
        allowed_functions :=
            array_append(allowed_functions, hash_logout_function);

        IF has_function_privilege(
            'w2cpay_auth', legacy_logout_function, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_api', legacy_logout_function, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION
                'v13 runtime role can execute caller-scoped logout primitive';
        END IF;
    END IF;

    IF step_up_create_function IS NOT NULL THEN
        allowed_functions := allowed_functions || ARRAY[
            step_up_create_function,
            'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)'::regprocedure,
            'auth.record_admin_step_up_failure(bytea,bytea,uuid,uuid,inet)'::regprocedure,
            'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)'::regprocedure
        ];
    END IF;

    SELECT
        p.proowner,
        p.prosecdef,
        p.proconfig,
        p.pronargs,
        pg_catalog.oidvectortypes(p.proargtypes) AS argument_types,
        pg_catalog.pg_get_function_result(p.oid) AS result_type
    INTO function_row
    FROM pg_catalog.pg_proc AS p
    WHERE p.oid = function_oid;

    IF NOT FOUND
       OR function_row.proowner <> 'w2cpay_state_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM true
       OR function_row.proconfig IS DISTINCT FROM
          ARRAY['search_path=pg_catalog, auth, pg_temp']::text[]
       OR function_row.pronargs <> 6
       OR function_row.argument_types <>
          'bytea, uuid, bytea, timestamp with time zone, inet, bytea'
       OR position(
           'result_user_id uuid' IN lower(function_row.result_type)
       ) = 0
       OR position(
           'result_session_id uuid' IN lower(function_row.result_type)
       ) = 0
       OR position(
           'result_family_id uuid' IN lower(function_row.result_type)
       ) = 0
       OR position(
           'result_refresh_token_id uuid' IN
               lower(function_row.result_type)
       ) = 0
       OR position(
           'result_refresh_expires_at timestamp with time zone' IN
               lower(function_row.result_type)
       ) = 0 THEN
        RAISE EXCEPTION
            'hash-only refresh signature, owner, or SECURITY DEFINER metadata is unsafe';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid = ANY(boundary_functions)
    ) <> cardinality(boundary_functions) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid = ANY(boundary_functions)
          AND (
              p.proowner <> 'w2cpay_state_owner'::regrole
              OR p.prosecdef IS DISTINCT FROM true
              OR p.proconfig IS DISTINCT FROM
                 ARRAY[
                     'search_path=pg_catalog, auth, pg_temp'
                 ]::text[]
          )
    ) THEN
        RAISE EXCEPTION
            'auth boundary function owner or SECURITY DEFINER search_path is unsafe';
    END IF;

    IF NOT has_function_privilege(
        'w2cpay_auth', function_oid, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api', function_oid, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_auth', legacy_function_oid, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api', legacy_function_oid, 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'hash-only/legacy refresh EXECUTE boundary is unsafe';
    END IF;

    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF has_function_privilege(role_name, function_oid, 'EXECUTE') THEN
            RAISE EXCEPTION
                'unrelated role % can execute hash-only refresh',
                role_name;
        END IF;
    END LOOP;

    -- Compare every explicit/effective non-owner ACL entry, not just a known
    -- role list. This catches PUBLIC, rogue roles, extra privileges, and
    -- EXECUTE WITH GRANT OPTION.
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
            WHERE p.oid = ANY(boundary_functions)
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
                    preauth_function_oid,
                    'w2cpay_auth'::regrole::oid,
                    'EXECUTE'::text,
                    false
                ),
                (
                    function_oid,
                    'w2cpay_auth'::regrole::oid,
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
            'auth boundary function ACL set or grant option is not exact';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS p
        JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
        WHERE n.nspname = 'auth'
          AND has_function_privilege(
              'w2cpay_auth', p.oid, 'EXECUTE'
          )
          AND NOT p.oid::regprocedure = ANY(allowed_functions)
    ) OR (
        SELECT count(*)
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid = ANY(allowed_functions)
          AND has_function_privilege(
              'w2cpay_auth', p.oid, 'EXECUTE'
          )
    ) <> cardinality(allowed_functions) THEN
        RAISE EXCEPTION
            'v12 Auth function allowlist is not exact';
    END IF;

    IF has_schema_privilege('w2cpay_auth', 'auth', 'CREATE')
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.auth_sessions',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.auth_refresh_tokens',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.auth_security_events',
           'SELECT,INSERT,UPDATE,DELETE'
       ) THEN
        RAISE EXCEPTION
            'Auth capability has direct refresh-aggregate access';
    END IF;

    preauth_definition := upper(pg_catalog.pg_get_functiondef(
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure
    ));
    IF position(
        'DATE_TRUNC(''SECOND'', V_EXPIRES_AT)' IN preauth_definition
    ) = 0 OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'auth.mfa_challenges',
        'expires_at',
        'UPDATE'
    ) THEN
        RAISE EXCEPTION
            'pre-auth expiry is not normalized by its narrow owner boundary';
    END IF;

    definition := upper(pg_catalog.pg_get_functiondef(function_oid));
    IF position(
           'WHERE TOKEN.TOKEN_HASH = P_PRESENTED_TOKEN_HASH' IN definition
       ) = 0
       OR (
           length(definition) -
           length(replace(definition, 'FOR UPDATE', ''))
       ) / length('FOR UPDATE') < 2
       OR position('FROM AUTH.ROTATE_AUTH_REFRESH_TOKEN' IN definition) = 0
       OR position('REUSE_DETECTED' IN definition) = 0
       OR position('COMPROMISED' IN definition) = 0
       OR position(
           'V_EFFECTIVE_REFRESH_EXPIRES_AT := DATE_TRUNC' IN definition
       ) = 0
       OR position(
           'V_EFFECTIVE_REFRESH_EXPIRES_AT <' IN definition
       ) = 0
       OR position(
           'TOKEN.EXPIRES_AT' IN definition
       ) = 0
       OR position(
           'V_TOKEN_EXPIRES_AT <= V_NOW' IN definition
       ) = 0 THEN
        RAISE EXCEPTION
            'hash-only refresh definition lacks lookup, locking, or replay compromise';
    END IF;
END
$metadata$;

SET ROLE w2cpay_table_owner;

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
    '00000000-0000-7000-8000-000000001500',
    'http-refresh-security',
    'http-refresh-security@example.com',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
    'ACTIVE',
    true,
    0,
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
    '00000000-0000-7000-8000-000000001505',
    '00000000-0000-7000-8000-000000001500',
    'TOTP',
    decode(repeat('e5', 48), 'hex'),
    decode(repeat('e6', 12), 'hex'),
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
    user_agent_hash,
    mfa_satisfied_at,
    expires_at,
    created_at,
    updated_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000001501',
        '00000000-0000-7000-8000-000000001500',
        '00000000-0000-7000-8000-000000001502',
        'ACTIVE', '192.0.2.10', '192.0.2.10',
        decode(repeat('a1', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '90 minutes',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001511',
        '00000000-0000-7000-8000-000000001500',
        '00000000-0000-7000-8000-000000001512',
        'ACTIVE', '192.0.2.11', '192.0.2.11',
        decode(repeat('a2', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001521',
        '00000000-0000-7000-8000-000000001500',
        '00000000-0000-7000-8000-000000001522',
        'ACTIVE', '192.0.2.12', '192.0.2.12',
        decode(repeat('a3', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001531',
        '00000000-0000-7000-8000-000000001500',
        '00000000-0000-7000-8000-000000001532',
        'ACTIVE', '192.0.2.13', '192.0.2.13',
        decode(repeat('a4', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001541',
        '00000000-0000-7000-8000-000000001500',
        '00000000-0000-7000-8000-000000001542',
        'ACTIVE', '192.0.2.14', '192.0.2.14',
        decode(repeat('a5', 32), 'hex'),
        clock_timestamp(),
        date_trunc('second', statement_timestamp())
            + interval '60.999 seconds',
        clock_timestamp(),
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001551',
        '00000000-0000-7000-8000-000000001500',
        '00000000-0000-7000-8000-000000001552',
        'ACTIVE', '192.0.2.15', '192.0.2.15',
        decode(repeat('a6', 32), 'hex'),
        clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(),
        clock_timestamp()
    );

INSERT INTO auth.auth_refresh_tokens (
    id,
    session_id,
    family_id,
    parent_token_id,
    token_hash,
    status,
    issued_at,
    expires_at,
    revoked_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000001503',
        '00000000-0000-7000-8000-000000001501',
        '00000000-0000-7000-8000-000000001502',
        NULL, decode(repeat('11', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '60 minutes', NULL
    ),
    (
        '00000000-0000-7000-8000-000000001513',
        '00000000-0000-7000-8000-000000001511',
        '00000000-0000-7000-8000-000000001512',
        NULL, decode(repeat('21', 32), 'hex'), 'REVOKED',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001514',
        '00000000-0000-7000-8000-000000001511',
        '00000000-0000-7000-8000-000000001512',
        '00000000-0000-7000-8000-000000001513',
        decode(repeat('22', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours', NULL
    ),
    (
        '00000000-0000-7000-8000-000000001523',
        '00000000-0000-7000-8000-000000001521',
        '00000000-0000-7000-8000-000000001522',
        NULL, decode(repeat('31', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours', NULL
    ),
    (
        '00000000-0000-7000-8000-000000001524',
        '00000000-0000-7000-8000-000000001521',
        '00000000-0000-7000-8000-000000001522',
        '00000000-0000-7000-8000-000000001523',
        decode(repeat('32', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours', NULL
    ),
    (
        '00000000-0000-7000-8000-000000001533',
        '00000000-0000-7000-8000-000000001531',
        '00000000-0000-7000-8000-000000001532',
        NULL, decode(repeat('41', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours', NULL
    ),
    (
        '00000000-0000-7000-8000-000000001543',
        '00000000-0000-7000-8000-000000001541',
        '00000000-0000-7000-8000-000000001542',
        NULL, decode(repeat('51', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '60.999 seconds',
        NULL
    ),
    (
        '00000000-0000-7000-8000-000000001553',
        '00000000-0000-7000-8000-000000001551',
        '00000000-0000-7000-8000-000000001552',
        NULL, decode(repeat('61', 32), 'hex'), 'ACTIVE',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour',
        NULL
    );

-- Deliberately model replacement evidence whose status was not finalized.
-- The hash-only boundary must treat the evidence itself as replay.
UPDATE auth.auth_refresh_tokens
SET replacement_token_id =
    '00000000-0000-7000-8000-000000001524'
WHERE id = '00000000-0000-7000-8000-000000001523';

RESET ROLE;
SET ROLE w2cpay_auth;

DO $hash_only_lifecycle$
DECLARE
    status text;
    returned_user uuid;
    returned_session uuid;
    returned_family uuid;
    returned_refresh uuid;
    returned_refresh_expires_at timestamptz;
    preauth_expires_at timestamptz;
    denied boolean := false;
BEGIN
    SELECT result_status, result_expires_at
    INTO status, preauth_expires_at
    FROM auth.create_admin_login_mfa_preauth(
        '00000000-0000-7000-8000-000000001500',
        1,
        '192.0.2.89',
        decode(repeat('e1', 32), 'hex'),
        decode(repeat('e2', 32), 'hex'),
        300,
        5
    );
    IF status <> 'CREATED'
       OR preauth_expires_at IS NULL
       OR preauth_expires_at <>
          date_trunc('second', preauth_expires_at) THEN
        RAISE EXCEPTION
            'pre-auth returned a noncanonical cookie expiry: %, %',
            status,
            preauth_expires_at;
    END IF;

    -- A malformed browser carrier is converted by Go into a fixed 32-byte
    -- dummy digest. The database therefore executes the same indexed miss as
    -- any unknown well-formed token.
    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('ff', 32), 'hex'),
        '00000000-0000-7000-8000-000000001590',
        decode(repeat('f1', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.90',
        decode(repeat('f2', 32), 'hex')
    );
    IF status <> 'TOKEN_NOT_FOUND'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'dummy/unknown digest path leaked identity: %',
            status;
    END IF;

    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('ff', 31), 'hex'),
        '00000000-0000-7000-8000-000000001591',
        decode(repeat('f3', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.91',
        decode(repeat('f4', 32), 'hex')
    );
    IF status <> 'INVALID_INPUT'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'invalid hash length did not fail closed';
    END IF;

    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('51', 32), 'hex'),
        '00000000-0000-7000-8000-000000001544',
        decode(repeat('52', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.92',
        decode(repeat('f5', 32), 'hex')
    );
    IF status <> 'SESSION_EXPIRED'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'post-truncation minimum refresh window was accepted: %',
            status;
    END IF;

    -- An ACTIVE carrier whose absolute expiry has passed transitions exactly
    -- once. Re-presenting the resulting EXPIRED carrier remains read-only and
    -- must not reveal its internal aggregate identifiers.
    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('61', 32), 'hex'),
        '00000000-0000-7000-8000-000000001554',
        decode(repeat('62', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.93',
        decode(repeat('f6', 32), 'hex')
    );
    IF status <> 'TOKEN_EXPIRED'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'first expired-token presentation was unsafe: %',
            status;
    END IF;

    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('61', 32), 'hex'),
        '00000000-0000-7000-8000-000000001555',
        decode(repeat('63', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.94',
        decode(repeat('f7', 32), 'hex')
    );
    IF status <> 'TOKEN_EXPIRED'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'repeated expired-token presentation was not read-only: %',
            status;
    END IF;

    BEGIN
        PERFORM auth.rotate_auth_refresh_token(
            '00000000-0000-7000-8000-000000001501',
            '00000000-0000-7000-8000-000000001502',
            decode(repeat('11', 32), 'hex'),
            '00000000-0000-7000-8000-000000001599',
            decode(repeat('99', 32), 'hex'),
            statement_timestamp() + interval '2 hours',
            '192.0.2.99',
            decode(repeat('98', 32), 'hex')
        );
    EXCEPTION
        WHEN insufficient_privilege THEN denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION
            'Auth capability called legacy caller-scoped refresh';
    END IF;

    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('11', 32), 'hex'),
        '00000000-0000-7000-8000-000000001504',
        decode(repeat('12', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.100',
        decode(repeat('b1', 32), 'hex')
    );
    IF status <> 'ROTATED'
       OR returned_user <>
          '00000000-0000-7000-8000-000000001500'
       OR returned_session <>
          '00000000-0000-7000-8000-000000001501'
       OR returned_family <>
          '00000000-0000-7000-8000-000000001502'
       OR returned_refresh <>
          '00000000-0000-7000-8000-000000001504'
       OR returned_refresh_expires_at <>
          date_trunc('second', returned_refresh_expires_at)
       OR returned_refresh_expires_at NOT BETWEEN
          statement_timestamp() + interval '89 minutes'
          AND statement_timestamp() + interval '91 minutes' THEN
        RAISE EXCEPTION
            'valid hash-only rotation returned unsafe identity: %',
            status;
    END IF;

    -- A revoked token is replay, not a harmless TOKEN_REVOKED result.
    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('21', 32), 'hex'),
        '00000000-0000-7000-8000-000000001515',
        decode(repeat('23', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.101',
        decode(repeat('b2', 32), 'hex')
    );
    IF status <> 'REUSE_DETECTED'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'revoked-token replay did not fail closed: %',
            status;
    END IF;

    -- Replacement evidence is replay even if a corrupted status still says
    -- ACTIVE.
    SELECT result_status
    INTO status
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('31', 32), 'hex'),
        '00000000-0000-7000-8000-000000001525',
        decode(repeat('33', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.102',
        decode(repeat('b3', 32), 'hex')
    );
    IF status <> 'REUSE_DETECTED' THEN
        RAISE EXCEPTION
            'replacement evidence did not compromise the family: %',
            status;
    END IF;

    -- Deterministic two-caller race semantics: the first caller rotates; the
    -- next caller presenting the same predecessor compromises the family.
    -- Session/token FOR UPDATE locks serialize the same outcome under actual
    -- concurrent connections.
    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('41', 32), 'hex'),
        '00000000-0000-7000-8000-000000001534',
        decode(repeat('42', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.103',
        decode(repeat('b4', 32), 'hex')
    );
    IF status <> 'ROTATED'
       OR returned_session <>
          '00000000-0000-7000-8000-000000001531'
       OR returned_refresh <>
          '00000000-0000-7000-8000-000000001534'
       OR returned_refresh_expires_at IS NULL THEN
        RAISE EXCEPTION
            'first racing rotation failed: %',
            status;
    END IF;

    SELECT *
    INTO
        status,
        returned_user,
        returned_session,
        returned_family,
        returned_refresh,
        returned_refresh_expires_at
    FROM auth.rotate_admin_refresh_token(
        decode(repeat('41', 32), 'hex'),
        '00000000-0000-7000-8000-000000001535',
        decode(repeat('43', 32), 'hex'),
        statement_timestamp() + interval '2 hours',
        '192.0.2.104',
        decode(repeat('b5', 32), 'hex')
    );
    IF status <> 'REUSE_DETECTED'
       OR returned_user IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_family IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_refresh_expires_at IS NOT NULL THEN
        RAISE EXCEPTION
            'second racing rotation did not compromise family: %',
            status;
    END IF;
END
$hash_only_lifecycle$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $persisted_state$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE preauth_token_hash = decode(repeat('e1', 32), 'hex')
          AND client_binding_hash = decode(repeat('e2', 32), 'hex')
          AND status = 'PENDING'
          AND expires_at = date_trunc('second', expires_at)
    ) THEN
        RAISE EXCEPTION
            'stored pre-auth expiry is not canonical';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001501'
          AND status = 'ACTIVE'
          AND last_seen_ip = '192.0.2.100'::inet
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001503'
          AND status = 'USED'
          AND replacement_token_id =
              '00000000-0000-7000-8000-000000001504'
          AND used_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens AS token
        JOIN auth.auth_sessions AS session
          ON session.id = token.session_id
        WHERE token.id =
              '00000000-0000-7000-8000-000000001504'
          AND token.status = 'ACTIVE'
          AND token.parent_token_id =
              '00000000-0000-7000-8000-000000001503'
          AND token.expires_at =
              date_trunc('second', session.expires_at)
    ) THEN
        RAISE EXCEPTION
            'successful hash-only rotation aggregate is incomplete';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id IN (
            '00000000-0000-7000-8000-000000001511',
            '00000000-0000-7000-8000-000000001521',
            '00000000-0000-7000-8000-000000001531'
        )
          AND (
              status <> 'COMPROMISED'
              OR compromised_at IS NULL
          )
    ) OR (
        SELECT count(*)
        FROM auth.auth_sessions
        WHERE id IN (
            '00000000-0000-7000-8000-000000001511',
            '00000000-0000-7000-8000-000000001521',
            '00000000-0000-7000-8000-000000001531'
        )
    ) <> 3 THEN
        RAISE EXCEPTION
            'replayed session families were not compromised';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE session_id IN (
            '00000000-0000-7000-8000-000000001511',
            '00000000-0000-7000-8000-000000001521',
            '00000000-0000-7000-8000-000000001531'
        )
          AND status = 'ACTIVE'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001513'
          AND reuse_detected_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001523'
          AND reuse_detected_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001533'
          AND status = 'USED'
          AND reuse_detected_at IS NOT NULL
    ) OR EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001535'
    ) THEN
        RAISE EXCEPTION
            'replayed token family was not atomically revoked';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE event_type = 'auth.refresh_token.reuse_detected'
          AND session_id IN (
              '00000000-0000-7000-8000-000000001511',
              '00000000-0000-7000-8000-000000001521',
              '00000000-0000-7000-8000-000000001531'
          )
    ) <> 3 OR EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE session_id IN (
            '00000000-0000-7000-8000-000000001501',
            '00000000-0000-7000-8000-000000001511',
            '00000000-0000-7000-8000-000000001521',
            '00000000-0000-7000-8000-000000001531',
            '00000000-0000-7000-8000-000000001551'
        )
          AND (
              details ? 'token_hash'
              OR details ? 'presented_token_hash'
              OR details::text ILIKE '%' || repeat('11', 32) || '%'
               OR details::text ILIKE '%' || repeat('21', 32) || '%'
               OR details::text ILIKE '%' || repeat('31', 32) || '%'
               OR details::text ILIKE '%' || repeat('41', 32) || '%'
               OR details::text ILIKE '%' || repeat('61', 32) || '%'
           )
    ) THEN
        RAISE EXCEPTION
            'refresh security events are missing or leak token digests';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001541'
          AND status = 'EXPIRED'
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001543'
          AND status = 'EXPIRED'
    ) OR (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE session_id =
              '00000000-0000-7000-8000-000000001541'
          AND event_type = 'auth.session.expired'
          AND details->>'source' = 'refresh_minimum_window'
    ) <> 1 THEN
        RAISE EXCEPTION
            'post-truncation minimum window did not expire the aggregate';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001553'
          AND status = 'EXPIRED'
    ) OR EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id IN (
            '00000000-0000-7000-8000-000000001554',
            '00000000-0000-7000-8000-000000001555'
        )
    ) OR (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE session_id =
              '00000000-0000-7000-8000-000000001551'
          AND event_type = 'auth.refresh_token.expired'
          AND details->>'refresh_token_id' =
              '00000000-0000-7000-8000-000000001553'
    ) <> 1 THEN
        RAISE EXCEPTION
            'expired-token transition or event cardinality is not idempotent';
    END IF;
END
$persisted_state$;

RESET ROLE;

ROLLBACK;

\echo '010_admin_http_auth_security.sql: PASS'
