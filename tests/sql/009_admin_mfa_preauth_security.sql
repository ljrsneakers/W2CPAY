\set ON_ERROR_STOP on

-- Hash-only administrator MFA pre-auth boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000011 or
-- later and provisioned with the dedicated w2cpay_auth LOGIN capability. The
-- exact allowlist is version-aware: v11 exposes scoped refresh/logout, v12
-- replaces refresh, and v13 replaces logout with hash-only HTTP boundaries.

BEGIN;

DO $metadata$
DECLARE
    function_oid regprocedure;
    function_row record;
    role_name text;
    default_acl_count integer;
    legacy_refresh_function regprocedure :=
        to_regprocedure(
            'auth.rotate_auth_refresh_token(' ||
            'uuid,uuid,bytea,uuid,bytea,' ||
            'timestamp with time zone,inet,bytea)'
        );
    hash_refresh_function regprocedure :=
        to_regprocedure(
            'auth.rotate_admin_refresh_token(' ||
            'bytea,uuid,bytea,timestamp with time zone,inet,bytea)'
        );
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
    allowed_functions regprocedure[] := ARRAY[
        'auth.lookup_admin_login_credential(text)'::regprocedure,
        'auth.record_admin_login_failure(text,inet)'::regprocedure,
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure,
        'auth.load_admin_login_mfa_preauth(bytea,bytea,inet)'::regprocedure,
        'auth.record_admin_login_mfa_preauth_failure(bytea,bytea,inet)'::regprocedure,
        'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure
    ];
    forbidden_primitives regprocedure[] := ARRAY[
        'auth.create_admin_login_mfa_challenge(uuid,bigint,inet,integer,integer)'::regprocedure,
        'auth.load_admin_login_mfa_challenge(uuid,inet)'::regprocedure,
        'auth.record_admin_login_mfa_failure(uuid,inet)'::regprocedure,
        'auth.consume_admin_login_mfa_challenge(uuid,bigint,inet)'::regprocedure,
        'auth.create_admin_auth_session(uuid,bigint,uuid,uuid,uuid,uuid,bytea,inet,bytea,bytea,timestamp with time zone,timestamp with time zone,timestamp with time zone)'::regprocedure
    ];
BEGIN
    IF legacy_refresh_function IS NULL THEN
        RAISE EXCEPTION
            'owner-only refresh primitive is missing';
    END IF;

    IF hash_refresh_function IS NULL THEN
        allowed_functions :=
            array_append(allowed_functions, legacy_refresh_function);
    ELSE
        allowed_functions :=
            array_append(allowed_functions, hash_refresh_function);

        IF has_function_privilege(
            'w2cpay_auth', legacy_refresh_function, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_api', legacy_refresh_function, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION
                'v12 runtime role can execute caller-scoped refresh primitive';
        END IF;
    END IF;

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

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_auth'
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
        RAISE EXCEPTION 'w2cpay_auth role is missing or unsafe';
    END IF;

    FOREACH function_oid IN ARRAY allowed_functions
    LOOP
        SELECT p.proowner, p.prosecdef, p.proconfig
        INTO function_row
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid = function_oid;

        IF function_row.proowner <> 'w2cpay_state_owner'::regrole
           OR function_row.prosecdef IS DISTINCT FROM true
           OR NOT (
               function_row.proconfig @>
               ARRAY['search_path=pg_catalog, auth, pg_temp']::text[]
           )
           OR NOT has_function_privilege(
               'w2cpay_auth', function_oid, 'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_api', function_oid, 'EXECUTE'
           ) THEN
            RAISE EXCEPTION
                'unsafe owner, search_path, or API/Auth ACL: %',
                function_oid;
        END IF;

        FOREACH role_name IN ARRAY ARRAY[
            'w2cpay_watcher',
            'w2cpay_worker',
            'w2cpay_readonly',
            'w2cpay_backup',
            'w2cpay_bootstrap'
        ]
        LOOP
            IF has_function_privilege(
                role_name, function_oid, 'EXECUTE'
            ) THEN
                RAISE EXCEPTION
                    'unrelated role % can execute %',
                    role_name,
                    function_oid;
            END IF;
        END LOOP;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS p
        JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
        WHERE n.nspname = 'auth'
          AND has_function_privilege(
              'w2cpay_auth', p.oid, 'EXECUTE'
          )
          AND NOT p.oid::regprocedure = ANY(allowed_functions)
    ) THEN
        RAISE EXCEPTION
            'w2cpay_auth can execute a function outside its exact allowlist';
    END IF;

    FOREACH function_oid IN ARRAY forbidden_primitives
    LOOP
        IF has_function_privilege(
            'w2cpay_auth', function_oid, 'EXECUTE'
        ) OR has_function_privilege(
            'w2cpay_api', function_oid, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION
                'runtime role can execute UUID/session primitive: %',
                function_oid;
        END IF;
    END LOOP;

    IF has_schema_privilege('w2cpay_auth', 'auth', 'CREATE')
       OR NOT has_schema_privilege('w2cpay_auth', 'auth', 'USAGE')
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.users',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.user_mfa_methods',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.mfa_challenges',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
           'w2cpay_auth',
           'auth.mfa_used_timesteps',
           'SELECT,INSERT,UPDATE,DELETE'
       )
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
       OR has_any_column_privilege(
           'w2cpay_auth', 'auth.users', 'SELECT,INSERT,UPDATE'
       )
       OR has_any_column_privilege(
           'w2cpay_auth',
           'auth.mfa_challenges',
           'SELECT,INSERT,UPDATE'
       ) THEN
        RAISE EXCEPTION
            'w2cpay_auth has schema CREATE or direct table/column access';
    END IF;

    function_oid :=
        'auth.enforce_admin_login_preauth_binding()'::regprocedure;
    SELECT p.proowner, p.prosecdef, p.proconfig
    INTO function_row
    FROM pg_catalog.pg_proc AS p
    WHERE p.oid = function_oid;
    IF function_row.proowner <> 'w2cpay_table_owner'::regrole
       OR function_row.prosecdef IS DISTINCT FROM true
       OR function_row.proconfig IS DISTINCT FROM
          ARRAY['search_path=pg_catalog, auth, pg_temp']::text[]
       OR has_function_privilege('w2cpay_auth', function_oid, 'EXECUTE')
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_proc AS p
           CROSS JOIN LATERAL pg_catalog.aclexplode(
               COALESCE(
                   p.proacl,
                   pg_catalog.acldefault('f', p.proowner)
               )
           ) AS privilege
           WHERE p.oid = function_oid
             AND privilege.grantee = 0
             AND privilege.privilege_type = 'EXECUTE'
       )
    THEN
        RAISE EXCEPTION 'pre-auth constraint trigger function ACL is unsafe';
    END IF;

    SELECT count(*)
    INTO default_acl_count
    FROM pg_catalog.pg_default_acl AS d
    WHERE d.defaclrole IN (
        'w2cpay_table_owner'::regrole,
        'w2cpay_state_owner'::regrole
    )
      AND d.defaclnamespace = 0
      AND d.defaclobjtype = 'f';
    IF default_acl_count <> 2 OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl AS d
        CROSS JOIN LATERAL
            pg_catalog.aclexplode(d.defaclacl) AS privilege
        WHERE d.defaclrole IN (
            'w2cpay_table_owner'::regrole,
            'w2cpay_state_owner'::regrole
        )
          AND d.defaclnamespace = 0
          AND d.defaclobjtype = 'f'
          AND privilege.grantee = 0
          AND privilege.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'function-owner global default ACL does not deny PUBLIC';
    END IF;

    IF position(
        'challenge' IN lower(pg_get_function_result(
            'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure
        ))
    ) > 0 OR position(
        'mfa_method' IN lower(pg_get_function_result(
            'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure
        ))
    ) > 0 THEN
        RAISE EXCEPTION
            'public completion result exposes internal challenge identity';
    END IF;

    IF position(
        'WHEN CHECK_VIOLATION' IN upper(pg_get_functiondef(
            'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure
        ))
    ) > 0 THEN
        RAISE EXCEPTION
            'create wrapper hides invariant failures as digest conflicts';
    END IF;

    IF position(
        'FOR UPDATE' IN upper(pg_get_functiondef(
            'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure
        ))
    ) = 0 OR position(
        'FOR UPDATE' IN upper(pg_get_functiondef(
            'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure
        ))
    ) > position(
        'FROM AUTH.CONSUME_ADMIN_LOGIN_MFA_CHALLENGE' IN upper(pg_get_functiondef(
            'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure
        ))
    ) THEN
        RAISE EXCEPTION
            'completion does not acquire user UPDATE lock before consume';
    END IF;
END
$metadata$;

DO $schema$
DECLARE
    index_name text;
    constraint_name text;
    trigger_row record;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'auth'
          AND table_name = 'mfa_challenges'
          AND column_name = 'preauth_token_hash'
          AND data_type = 'bytea'
    ) OR NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'auth'
          AND table_name = 'mfa_challenges'
          AND column_name = 'client_binding_hash'
          AND data_type = 'bytea'
    ) THEN
        RAISE EXCEPTION 'pre-auth digest columns are missing';
    END IF;

    FOREACH index_name IN ARRAY ARRAY[
        'uq_mfa_challenges_preauth_token_hash',
        'uq_mfa_challenges_client_binding_hash'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_index AS i
            JOIN pg_catalog.pg_class AS c ON c.oid = i.indexrelid
            JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
            WHERE n.nspname = 'auth'
              AND c.relname = index_name
              AND i.indisunique
              AND i.indisvalid
              AND i.indisready
              AND i.indpred IS NULL
        ) THEN
            RAISE EXCEPTION 'global digest unique index is unsafe: %',
                index_name;
        END IF;
    END LOOP;

    FOREACH constraint_name IN ARRAY ARRAY[
        'ck_mfa_challenges_preauth_hash_pair',
        'ck_mfa_challenges_preauth_token_hash',
        'ck_mfa_challenges_client_binding_hash'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_constraint
            WHERE conrelid = 'auth.mfa_challenges'::regclass
              AND conname = constraint_name
              AND contype = 'c'
              AND convalidated
        ) THEN
            RAISE EXCEPTION 'digest constraint is missing: %',
                constraint_name;
        END IF;
    END LOOP;

    SELECT
        t.tgenabled,
        c.condeferrable,
        c.condeferred
    INTO trigger_row
    FROM pg_catalog.pg_trigger AS t
    JOIN pg_catalog.pg_constraint AS c ON c.oid = t.tgconstraint
    WHERE t.tgrelid = 'auth.mfa_challenges'::regclass
      AND t.tgname = 'ct_admin_login_preauth_binding'
      AND NOT t.tgisinternal;
    IF NOT FOUND
       OR trigger_row.tgenabled <> 'O'
       OR trigger_row.condeferrable IS DISTINCT FROM true
       OR trigger_row.condeferred IS DISTINCT FROM true THEN
        RAISE EXCEPTION
            'administrator-login binding constraint trigger is unsafe';
    END IF;
END
$schema$;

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
    '00000000-0000-7000-8000-000000001101',
    'preauth-security',
    'preauth-security@example.com',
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
    '00000000-0000-7000-8000-000000001102',
    '00000000-0000-7000-8000-000000001101',
    'TOTP',
    decode(repeat('a1', 48), 'hex'),
    decode(repeat('a2', 12), 'hex'),
    1,
    'ACTIVE',
    clock_timestamp(),
    clock_timestamp(),
    clock_timestamp()
);

DO $constraints$
DECLARE
    rejected integer := 0;
BEGIN
    BEGIN
        INSERT INTO auth.mfa_challenges (
            id, user_id, mfa_method_id, purpose, action_code,
            credential_version, created_ip, status, expires_at,
            preauth_token_hash, client_binding_hash
        )
        VALUES (
            '00000000-0000-7000-8000-000000001110',
            '00000000-0000-7000-8000-000000001101',
            '00000000-0000-7000-8000-000000001102',
            'LOGIN', 'ADMIN_LOGIN', 1, '192.0.2.110', 'FAILED',
            clock_timestamp() + interval '5 minutes',
            decode(repeat('10', 32), 'hex'), NULL
        );
    EXCEPTION
        WHEN check_violation THEN rejected := rejected + 1;
    END;

    BEGIN
        INSERT INTO auth.mfa_challenges (
            id, user_id, mfa_method_id, purpose, action_code,
            credential_version, created_ip, status, expires_at,
            preauth_token_hash, client_binding_hash
        )
        VALUES (
            '00000000-0000-7000-8000-000000001111',
            '00000000-0000-7000-8000-000000001101',
            '00000000-0000-7000-8000-000000001102',
            'LOGIN', 'ADMIN_LOGIN', 1, '192.0.2.111', 'FAILED',
            clock_timestamp() + interval '5 minutes',
            decode(repeat('11', 31), 'hex'),
            decode(repeat('12', 32), 'hex')
        );
    EXCEPTION
        WHEN check_violation THEN rejected := rejected + 1;
    END;

    BEGIN
        INSERT INTO auth.mfa_challenges (
            id, user_id, mfa_method_id, purpose, action_code,
            credential_version, created_ip, status, expires_at,
            preauth_token_hash, client_binding_hash
        )
        VALUES (
            '00000000-0000-7000-8000-000000001112',
            '00000000-0000-7000-8000-000000001101',
            '00000000-0000-7000-8000-000000001102',
            'LOGIN', 'ADMIN_LOGIN', 1, '192.0.2.112', 'FAILED',
            clock_timestamp() + interval '5 minutes',
            decode(repeat('00', 32), 'hex'),
            decode(repeat('13', 32), 'hex')
        );
    EXCEPTION
        WHEN check_violation THEN rejected := rejected + 1;
    END;

    BEGIN
        INSERT INTO auth.mfa_challenges (
            id, user_id, mfa_method_id, purpose, action_code,
            credential_version, created_ip, status, expires_at
        )
        VALUES (
            '00000000-0000-7000-8000-000000001113',
            '00000000-0000-7000-8000-000000001101',
            '00000000-0000-7000-8000-000000001102',
            'LOGIN', 'ADMIN_LOGIN', 1, '192.0.2.113', 'PENDING',
            clock_timestamp() + interval '5 minutes'
        );
        SET CONSTRAINTS auth.ct_admin_login_preauth_binding IMMEDIATE;
    EXCEPTION
        WHEN check_violation THEN rejected := rejected + 1;
    END;
    SET CONSTRAINTS auth.ct_admin_login_preauth_binding DEFERRED;

    IF rejected <> 4 THEN
        RAISE EXCEPTION
            'only % of 4 malformed/unbound challenge writes were rejected',
            rejected;
    END IF;

    INSERT INTO auth.mfa_challenges (
        id, user_id, mfa_method_id, purpose, action_code,
        credential_version, created_ip, status, expires_at
    )
    VALUES (
        '00000000-0000-7000-8000-000000001114',
        '00000000-0000-7000-8000-000000001101',
        '00000000-0000-7000-8000-000000001102',
        'LOGIN', 'ADMIN_LOGIN', 1, '192.0.2.114', 'FAILED',
        clock_timestamp() + interval '5 minutes'
    );
END
$constraints$;

RESET ROLE;
SET ROLE w2cpay_auth;

DO $lifecycle$
DECLARE
    status text;
    expires_at timestamptz;
    loaded_user uuid;
    loaded_method uuid;
    loaded_ciphertext bytea;
    loaded_nonce bytea;
    loaded_key_version integer;
    loaded_attempt_count integer;
    loaded_max_attempts integer;
    loaded_credential_version bigint;
BEGIN
    SELECT result_status, result_expires_at
    INTO status, expires_at
    FROM auth.create_admin_login_mfa_preauth(
        '00000000-0000-7000-8000-000000001101',
        1,
        '192.0.2.1',
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        300,
        5
    );
    IF status <> 'CREATED' OR expires_at IS NULL THEN
        RAISE EXCEPTION 'pre-auth creation failed: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.load_admin_login_mfa_preauth(
        decode(repeat('00', 32), 'hex'),
        decode(repeat('00', 32), 'hex'),
        '192.0.2.1'
    );
    IF status <> 'CHALLENGE_NOT_FOUND' THEN
        RAISE EXCEPTION 'reserved zero lookup was not uniform: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.load_admin_login_mfa_preauth(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('00', 32), 'hex'),
        '192.0.2.1'
    );
    IF status <> 'BINDING_MISMATCH' THEN
        RAISE EXCEPTION 'reserved zero binding matched: %', status;
    END IF;

    SELECT
        result_status,
        result_user_id,
        result_mfa_method_id,
        result_secret_ciphertext,
        result_secret_nonce,
        result_secret_key_version,
        result_attempt_count,
        result_max_attempts,
        result_credential_version
    INTO
        status,
        loaded_user,
        loaded_method,
        loaded_ciphertext,
        loaded_nonce,
        loaded_key_version,
        loaded_attempt_count,
        loaded_max_attempts,
        loaded_credential_version
    FROM auth.load_admin_login_mfa_preauth(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        '192.0.2.1'
    );
    IF status <> 'READY'
       OR loaded_user <>
          '00000000-0000-7000-8000-000000001101'
       OR loaded_method <>
          '00000000-0000-7000-8000-000000001102'
       OR octet_length(loaded_ciphertext) <> 48
       OR octet_length(loaded_nonce) <> 12
       OR loaded_key_version <> 1
       OR loaded_attempt_count <> 0
       OR loaded_max_attempts <> 5
       OR loaded_credential_version <> 1 THEN
        RAISE EXCEPTION 'bound pre-auth load failed: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.create_admin_login_mfa_preauth(
        '00000000-0000-7000-8000-000000001101',
        1,
        '192.0.2.1',
        decode(repeat('11', 32), 'hex'),
        decode(repeat('33', 32), 'hex'),
        300,
        5
    );
    IF status <> 'CONFLICT' THEN
        RAISE EXCEPTION 'duplicate pre-auth digest was accepted: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.create_admin_login_mfa_preauth(
        '00000000-0000-7000-8000-000000001101',
        1,
        '192.0.2.1',
        decode(repeat('44', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        300,
        5
    );
    IF status <> 'CONFLICT' THEN
        RAISE EXCEPTION 'duplicate client-binding digest was accepted: %',
            status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.record_admin_login_mfa_preauth_failure(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('23', 32), 'hex'),
        '192.0.2.1'
    );
    IF status <> 'BINDING_MISMATCH' THEN
        RAISE EXCEPTION 'wrong binding recorded a failure: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.record_admin_login_mfa_preauth_failure(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        '192.0.2.2'
    );
    IF status <> 'BINDING_MISMATCH' THEN
        RAISE EXCEPTION 'wrong IP recorded a failure: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.record_admin_login_mfa_preauth_failure(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        '192.0.2.1'
    );
    IF status <> 'ATTEMPT_RECORDED' THEN
        RAISE EXCEPTION 'valid failed code was not recorded: %', status;
    END IF;
END
$lifecycle$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $persisted_digest_check$
DECLARE
    challenge_row record;
BEGIN
    SELECT
        c.status,
        c.attempt_count,
        c.preauth_token_hash,
        c.client_binding_hash
    INTO challenge_row
    FROM auth.mfa_challenges AS c
    WHERE c.preauth_token_hash = decode(repeat('11', 32), 'hex');

    IF NOT FOUND
       OR challenge_row.status <> 'PENDING'
       OR challenge_row.attempt_count <> 1
       OR octet_length(challenge_row.preauth_token_hash) <> 32
       OR octet_length(challenge_row.client_binding_hash) <> 32 THEN
        RAISE EXCEPTION
            'collision/failure path changed the original bound challenge';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE details::text ILIKE '%preauth%'
           OR details::text ILIKE '%binding%'
           OR details::text ILIKE '%' || repeat('11', 32) || '%'
           OR details::text ILIKE '%' || repeat('22', 32) || '%'
    ) THEN
        RAISE EXCEPTION 'pre-auth material leaked into security events';
    END IF;
END
$persisted_digest_check$;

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
VALUES (
    '00000000-0000-7000-8000-000000001201',
    '00000000-0000-7000-8000-000000001101',
    '00000000-0000-7000-8000-000000001301',
    'ACTIVE',
    '192.0.2.1',
    '192.0.2.1',
    decode(repeat('a3', 32), 'hex'),
    clock_timestamp(),
    clock_timestamp() + interval '2 hours',
    clock_timestamp(),
    clock_timestamp()
);

RESET ROLE;
SET ROLE w2cpay_auth;

DO $collision_completion$
DECLARE
    status text;
    returned_user uuid;
    returned_version bigint;
    returned_session uuid;
    returned_refresh uuid;
    returned_mfa_at timestamptz;
    current_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT
        result_status,
        result_user_id,
        result_credential_version,
        result_session_id,
        result_refresh_token_id,
        result_mfa_satisfied_at
    INTO
        status,
        returned_user,
        returned_version,
        returned_session,
        returned_refresh,
        returned_mfa_at
    FROM auth.complete_admin_login_mfa_preauth(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        current_step,
        '192.0.2.1',
        '00000000-0000-7000-8000-000000001201',
        '00000000-0000-7000-8000-000000001302',
        '00000000-0000-7000-8000-000000001401',
        decode(repeat('51', 32), 'hex'),
        NULL,
        decode(repeat('52', 32), 'hex'),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    );
    IF status <> 'SESSION_REJECTED'
       OR returned_user IS NOT NULL
       OR returned_version IS NOT NULL
       OR returned_session IS NOT NULL
       OR returned_refresh IS NOT NULL
       OR returned_mfa_at IS NOT NULL THEN
        RAISE EXCEPTION 'session collision was not atomic: %', status;
    END IF;
END
$collision_completion$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $collision_rollback$
DECLARE
    current_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE preauth_token_hash = decode(repeat('11', 32), 'hex')
          AND status = 'PENDING'
          AND consumed_at IS NULL
          AND session_id IS NULL
    ) OR EXISTS (
        SELECT 1
        FROM auth.mfa_used_timesteps
        WHERE user_id =
              '00000000-0000-7000-8000-000000001101'
          AND totp_time_step = current_step
    ) OR EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE user_id =
              '00000000-0000-7000-8000-000000001101'
          AND event_type IN (
              'auth.mfa.login.verified',
              'auth.session.created'
          )
          AND created_at >= statement_timestamp() - interval '1 minute'
    ) THEN
        RAISE EXCEPTION
            'session collision consumed challenge, timestep, or success event';
    END IF;
END
$collision_rollback$;

RESET ROLE;
SET ROLE w2cpay_auth;

DO $successful_completion$
DECLARE
    status text;
    returned_user uuid;
    returned_version bigint;
    returned_session uuid;
    returned_refresh uuid;
    returned_mfa_at timestamptz;
    current_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    SELECT
        result_status,
        result_user_id,
        result_credential_version,
        result_session_id,
        result_refresh_token_id,
        result_mfa_satisfied_at
    INTO
        status,
        returned_user,
        returned_version,
        returned_session,
        returned_refresh,
        returned_mfa_at
    FROM auth.complete_admin_login_mfa_preauth(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        current_step,
        '192.0.2.1',
        '00000000-0000-7000-8000-000000001202',
        '00000000-0000-7000-8000-000000001303',
        '00000000-0000-7000-8000-000000001402',
        decode(repeat('53', 32), 'hex'),
        NULL,
        decode(repeat('54', 32), 'hex'),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    );
    IF status <> 'COMPLETED'
       OR returned_user <>
          '00000000-0000-7000-8000-000000001101'
       OR returned_version <> 1
       OR returned_session <>
          '00000000-0000-7000-8000-000000001202'
       OR returned_refresh <>
          '00000000-0000-7000-8000-000000001402'
       OR returned_mfa_at IS NULL THEN
        RAISE EXCEPTION 'valid pre-auth completion failed: %', status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.complete_admin_login_mfa_preauth(
        decode(repeat('11', 32), 'hex'),
        decode(repeat('22', 32), 'hex'),
        current_step,
        '192.0.2.1',
        '00000000-0000-7000-8000-000000001203',
        '00000000-0000-7000-8000-000000001304',
        '00000000-0000-7000-8000-000000001403',
        decode(repeat('55', 32), 'hex'),
        NULL,
        decode(repeat('56', 32), 'hex'),
        clock_timestamp() + interval '2 hours',
        clock_timestamp() + interval '90 minutes'
    );
    IF status NOT IN ('CHALLENGE_CONSUMED', 'BINDING_MISMATCH') THEN
        RAISE EXCEPTION 'consumed carrier was reusable: %', status;
    END IF;
END
$successful_completion$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $completion_state$
DECLARE
    current_step bigint :=
        floor(extract(epoch FROM statement_timestamp()) / 30)::bigint;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges
        WHERE preauth_token_hash = decode(repeat('11', 32), 'hex')
          AND client_binding_hash = decode(repeat('22', 32), 'hex')
          AND status = 'CONSUMED'
          AND session_id =
              '00000000-0000-7000-8000-000000001202'
          AND consumed_at IS NOT NULL
    ) OR (
        SELECT count(*)
        FROM auth.mfa_used_timesteps
        WHERE user_id =
              '00000000-0000-7000-8000-000000001101'
          AND totp_time_step = current_step
    ) <> 1 OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001202'
          AND status = 'ACTIVE'
          AND mfa_satisfied_at IS NOT NULL
    ) OR NOT EXISTS (
        SELECT 1
        FROM auth.auth_refresh_tokens
        WHERE id = '00000000-0000-7000-8000-000000001402'
          AND session_id =
              '00000000-0000-7000-8000-000000001202'
          AND status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION
            'successful completion aggregate is incomplete';
    END IF;
END
$completion_state$;

RESET ROLE;
ROLLBACK;

\echo 'Administrator MFA pre-auth SQL security tests passed.'
