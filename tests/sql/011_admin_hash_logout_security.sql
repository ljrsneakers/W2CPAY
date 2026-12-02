\set ON_ERROR_STOP on

-- Hash-only administrator logout boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000013.

BEGIN;

DO $metadata$
DECLARE
    function_oid regprocedure :=
        'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'::regprocedure;
    legacy_function_oid regprocedure :=
        'auth.revoke_auth_session(uuid,uuid,uuid,text,inet,bytea)'::regprocedure;
    function_row record;
    definition text;
    session_lock_position integer;
    token_lock_position integer;
    step_up_create_function regprocedure :=
        to_regprocedure(
            'auth.create_admin_step_up_challenge(' ||
            'uuid,uuid,character varying,character varying,uuid,' ||
            'bytea,bytea,bytea,inet,integer,integer)'
        );
    allowed_functions regprocedure[] := ARRAY[
        'auth.lookup_admin_login_credential(text)'::regprocedure,
        'auth.record_admin_login_failure(text,inet)'::regprocedure,
        'auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)'::regprocedure,
        'auth.load_admin_login_mfa_preauth(bytea,bytea,inet)'::regprocedure,
        'auth.record_admin_login_mfa_preauth_failure(bytea,bytea,inet)'::regprocedure,
        'auth.complete_admin_login_mfa_preauth(bytea,bytea,bigint,inet,uuid,uuid,uuid,bytea,bytea,bytea,timestamp with time zone,timestamp with time zone)'::regprocedure,
        'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamp with time zone,inet,bytea)'::regprocedure,
        'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'::regprocedure
    ];
BEGIN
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
       OR function_row.pronargs <> 3
       OR function_row.argument_types <> 'bytea, inet, bytea'
       OR lower(function_row.result_type) <>
          'table(result_status text)' THEN
        RAISE EXCEPTION
            'hash-only logout signature or SECURITY DEFINER metadata is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS p
        WHERE p.oid IN (function_oid, legacy_function_oid)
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
            'logout boundary owner or search_path is unsafe';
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
            WHERE p.oid IN (function_oid, legacy_function_oid)
              AND privilege.grantee <> p.proowner
        ),
        expected_acl (
            function_oid,
            grantee,
            privilege_type,
            is_grantable
        ) AS (
            VALUES (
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
            'logout function ACL set or grant option is not exact';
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
            'hash-only/scoped logout EXECUTE boundary is unsafe';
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
            'v13 Auth function allowlist is not exact';
    END IF;

    IF has_table_privilege(
        'w2cpay_auth',
        'auth.auth_sessions',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_auth',
        'auth.auth_refresh_tokens',
        'SELECT,INSERT,UPDATE,DELETE'
    ) OR has_table_privilege(
        'w2cpay_auth',
        'auth.auth_security_events',
        'SELECT,INSERT,UPDATE,DELETE'
    ) THEN
        RAISE EXCEPTION
            'Auth capability has direct logout-aggregate access';
    END IF;

    definition := upper(pg_catalog.pg_get_functiondef(function_oid));
    session_lock_position := position(
        'FROM AUTH.AUTH_SESSIONS AS LOCKED_SESSION' IN definition
    );
    token_lock_position := position(
        'FROM AUTH.AUTH_REFRESH_TOKENS AS LOCKED_TOKEN' IN definition
    );

    IF session_lock_position = 0
       OR token_lock_position = 0
       OR session_lock_position >= token_lock_position
       OR (
           length(definition) -
           length(replace(definition, 'FOR UPDATE', ''))
       ) / length('FOR UPDATE') < 2
       OR position(
           'FROM AUTH.REVOKE_AUTH_SESSION' IN definition
       ) = 0
       OR position('''LOGOUT''' IN definition) = 0
       OR position(
           'V_SESSION_STATUS = ''REVOKED''' IN definition
       ) = 0
       OR position(
           'V_SESSION_STATUS = ''EXPIRED''' IN definition
       ) = 0
       OR position(
           'V_SESSION_STATUS = ''COMPROMISED''' IN definition
       ) = 0 THEN
        RAISE EXCEPTION
            'hash-only logout lacks lock order, fixed reason, or idempotent terminal handling';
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
    '00000000-0000-7000-8000-000000001600',
    'hash-logout-security',
    'hash-logout-security@example.com',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
    'ACTIVE',
    true,
    0,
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
        '00000000-0000-7000-8000-000000001601',
        '00000000-0000-7000-8000-000000001600',
        '00000000-0000-7000-8000-000000001602',
        'ACTIVE', '192.0.2.10', '192.0.2.10',
        decode(repeat('a1', 32), 'hex'), clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001611',
        '00000000-0000-7000-8000-000000001600',
        '00000000-0000-7000-8000-000000001612',
        'ACTIVE', '192.0.2.11', '192.0.2.11',
        decode(repeat('a2', 32), 'hex'), clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001621',
        '00000000-0000-7000-8000-000000001600',
        '00000000-0000-7000-8000-000000001622',
        'ACTIVE', '192.0.2.12', '192.0.2.12',
        decode(repeat('a3', 32), 'hex'), clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001631',
        '00000000-0000-7000-8000-000000001600',
        '00000000-0000-7000-8000-000000001632',
        'ACTIVE', '192.0.2.13', '192.0.2.13',
        decode(repeat('a4', 32), 'hex'), clock_timestamp(),
        clock_timestamp() + interval '4 hours',
        clock_timestamp(), clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001641',
        '00000000-0000-7000-8000-000000001600',
        '00000000-0000-7000-8000-000000001642',
        'ACTIVE', '192.0.2.14', '192.0.2.14',
        decode(repeat('a5', 32), 'hex'),
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour',
        clock_timestamp() - interval '2 hours',
        clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001651',
        '00000000-0000-7000-8000-000000001600',
        '00000000-0000-7000-8000-000000001652',
        'EXPIRED', '192.0.2.15', '192.0.2.15',
        decode(repeat('a6', 32), 'hex'),
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour',
        clock_timestamp() - interval '2 hours',
        clock_timestamp()
    );

INSERT INTO auth.auth_refresh_tokens (
    id,
    session_id,
    family_id,
    token_hash,
    status,
    issued_at,
    expires_at,
    used_at,
    revoked_at
)
VALUES
    (
        '00000000-0000-7000-8000-000000001603',
        '00000000-0000-7000-8000-000000001601',
        '00000000-0000-7000-8000-000000001602',
        decode(repeat('11', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        NULL, NULL
    ),
    (
        '00000000-0000-7000-8000-000000001613',
        '00000000-0000-7000-8000-000000001611',
        '00000000-0000-7000-8000-000000001612',
        decode(repeat('21', 32), 'hex'), 'USED',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        clock_timestamp(), NULL
    ),
    (
        '00000000-0000-7000-8000-000000001614',
        '00000000-0000-7000-8000-000000001611',
        '00000000-0000-7000-8000-000000001612',
        decode(repeat('22', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        NULL, NULL
    ),
    (
        '00000000-0000-7000-8000-000000001623',
        '00000000-0000-7000-8000-000000001621',
        '00000000-0000-7000-8000-000000001622',
        decode(repeat('31', 32), 'hex'), 'REVOKED',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        NULL, clock_timestamp()
    ),
    (
        '00000000-0000-7000-8000-000000001624',
        '00000000-0000-7000-8000-000000001621',
        '00000000-0000-7000-8000-000000001622',
        decode(repeat('32', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        NULL, NULL
    ),
    (
        '00000000-0000-7000-8000-000000001633',
        '00000000-0000-7000-8000-000000001631',
        '00000000-0000-7000-8000-000000001632',
        decode(repeat('41', 32), 'hex'), 'EXPIRED',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour',
        NULL, NULL
    ),
    (
        '00000000-0000-7000-8000-000000001634',
        '00000000-0000-7000-8000-000000001631',
        '00000000-0000-7000-8000-000000001632',
        decode(repeat('42', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        NULL, NULL
    ),
    (
        '00000000-0000-7000-8000-000000001643',
        '00000000-0000-7000-8000-000000001641',
        '00000000-0000-7000-8000-000000001642',
        decode(repeat('51', 32), 'hex'), 'ACTIVE',
        clock_timestamp(), clock_timestamp() + interval '3 hours',
        NULL, NULL
    ),
    (
        '00000000-0000-7000-8000-000000001653',
        '00000000-0000-7000-8000-000000001651',
        '00000000-0000-7000-8000-000000001652',
        decode(repeat('61', 32), 'hex'), 'EXPIRED',
        clock_timestamp() - interval '2 hours',
        clock_timestamp() - interval '1 hour',
        NULL, NULL
    );

RESET ROLE;
SET ROLE w2cpay_auth;

DO $hash_logout_lifecycle$
DECLARE
    status text;
    denied boolean := false;
    test_case record;
BEGIN
    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('ff', 32), 'hex'),
        '192.0.2.90',
        decode(repeat('e1', 32), 'hex')
    );
    IF status <> 'TOKEN_NOT_FOUND' THEN
        RAISE EXCEPTION
            'unknown digest did not fail closed: %',
            status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('ff', 31), 'hex'),
        '192.0.2.90',
        decode(repeat('e1', 32), 'hex')
    );
    IF status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION
            'malformed digest was accepted: %',
            status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('00', 32), 'hex'),
        '192.0.2.90',
        decode(repeat('e1', 32), 'hex')
    );
    IF status <> 'INVALID_INPUT' THEN
        RAISE EXCEPTION
            'zero digest was accepted: %',
            status;
    END IF;

    BEGIN
        PERFORM auth.revoke_auth_session(
            '00000000-0000-7000-8000-000000001600',
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001602',
            'LOGOUT',
            '192.0.2.90',
            decode(repeat('e1', 32), 'hex')
        );
    EXCEPTION
        WHEN insufficient_privilege THEN denied := true;
    END;
    IF NOT denied THEN
        RAISE EXCEPTION
            'Auth capability called caller-scoped logout';
    END IF;

    FOR test_case IN
        SELECT *
        FROM (
            VALUES
                (decode(repeat('11', 32), 'hex'), 'ACTIVE'),
                (decode(repeat('21', 32), 'hex'), 'USED'),
                (decode(repeat('31', 32), 'hex'), 'REVOKED'),
                (decode(repeat('41', 32), 'hex'), 'EXPIRED')
        ) AS carrier(token_hash, original_status)
    LOOP
        SELECT result_status
        INTO status
        FROM auth.revoke_admin_session_by_refresh_hash(
            test_case.token_hash,
            '192.0.2.91',
            decode(repeat('e2', 32), 'hex')
        );
        IF status <> 'REVOKED' THEN
            RAISE EXCEPTION
                '% carrier did not revoke its session: %',
                test_case.original_status,
                status;
        END IF;

        SELECT result_status
        INTO status
        FROM auth.revoke_admin_session_by_refresh_hash(
            test_case.token_hash,
            '192.0.2.92',
            decode(repeat('e3', 32), 'hex')
        );
        IF status <> 'ALREADY_REVOKED' THEN
            RAISE EXCEPTION
                '% carrier repeat logout was not idempotent: %',
                test_case.original_status,
                status;
        END IF;
    END LOOP;

    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('51', 32), 'hex'),
        '192.0.2.93',
        decode(repeat('e4', 32), 'hex')
    );
    IF status <> 'SESSION_EXPIRED' THEN
        RAISE EXCEPTION
            'first expired-session logout returned %',
            status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('51', 32), 'hex'),
        '192.0.2.94',
        decode(repeat('e5', 32), 'hex')
    );
    IF status <> 'SESSION_EXPIRED' THEN
        RAISE EXCEPTION
            'repeated expired-session logout returned %',
            status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('61', 32), 'hex'),
        '192.0.2.95',
        decode(repeat('e6', 32), 'hex')
    );
    IF status <> 'SESSION_EXPIRED' THEN
        RAISE EXCEPTION
            'existing expired session returned %',
            status;
    END IF;

    SELECT result_status
    INTO status
    FROM auth.revoke_admin_session_by_refresh_hash(
        decode(repeat('61', 32), 'hex'),
        '192.0.2.96',
        decode(repeat('e7', 32), 'hex')
    );
    IF status <> 'SESSION_EXPIRED' THEN
        RAISE EXCEPTION
            'existing expired session repeat returned %',
            status;
    END IF;
END
$hash_logout_lifecycle$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $persisted_state$
BEGIN
    IF (
        SELECT count(*)
        FROM auth.auth_sessions
        WHERE id IN (
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001611',
            '00000000-0000-7000-8000-000000001621',
            '00000000-0000-7000-8000-000000001631'
        )
          AND status = 'REVOKED'
          AND revoked_at IS NOT NULL
          AND compromised_at IS NULL
    ) <> 4 OR EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id IN (
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001611',
            '00000000-0000-7000-8000-000000001621',
            '00000000-0000-7000-8000-000000001631',
            '00000000-0000-7000-8000-000000001641',
            '00000000-0000-7000-8000-000000001651'
        )
          AND status = 'COMPROMISED'
    ) THEN
        RAISE EXCEPTION
            'logout did not revoke sessions idempotently';
    END IF;

    IF (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE session_id IN (
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001611',
            '00000000-0000-7000-8000-000000001621',
            '00000000-0000-7000-8000-000000001631'
        )
          AND event_type = 'auth.session.revoked'
          AND details->>'reason' = 'LOGOUT'
    ) <> 4 OR (
        SELECT count(DISTINCT session_id)
        FROM auth.auth_security_events
        WHERE session_id IN (
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001611',
            '00000000-0000-7000-8000-000000001621',
            '00000000-0000-7000-8000-000000001631'
        )
          AND event_type = 'auth.session.revoked'
          AND details->>'reason' = 'LOGOUT'
    ) <> 4 THEN
        RAISE EXCEPTION
            'repeat logout amplified revocation events';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.auth_sessions
        WHERE id = '00000000-0000-7000-8000-000000001641'
          AND status = 'EXPIRED'
    ) OR (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE session_id =
              '00000000-0000-7000-8000-000000001641'
          AND event_type = 'auth.session.expired'
          AND details->>'source' = 'revocation_request'
    ) <> 1 OR (
        SELECT count(*)
        FROM auth.auth_security_events
        WHERE session_id =
              '00000000-0000-7000-8000-000000001651'
    ) <> 0 THEN
        RAISE EXCEPTION
            'expired-session logout event cardinality is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM auth.auth_security_events
        WHERE session_id IN (
            '00000000-0000-7000-8000-000000001601',
            '00000000-0000-7000-8000-000000001611',
            '00000000-0000-7000-8000-000000001621',
            '00000000-0000-7000-8000-000000001631',
            '00000000-0000-7000-8000-000000001641',
            '00000000-0000-7000-8000-000000001651'
        )
          AND (
              event_type = 'auth.refresh_token.reuse_detected'
              OR details ? 'token_hash'
              OR details ? 'presented_token_hash'
              OR details::text ILIKE '%' || repeat('11', 32) || '%'
              OR details::text ILIKE '%' || repeat('21', 32) || '%'
              OR details::text ILIKE '%' || repeat('31', 32) || '%'
              OR details::text ILIKE '%' || repeat('41', 32) || '%'
              OR details::text ILIKE '%' || repeat('51', 32) || '%'
              OR details::text ILIKE '%' || repeat('61', 32) || '%'
          )
    ) THEN
        RAISE EXCEPTION
            'logout events show replay escalation or token-digest leakage';
    END IF;

    IF (
        SELECT count(*)
        FROM (
            VALUES
                (
                    '00000000-0000-7000-8000-000000001603'::uuid,
                    'REVOKED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001613'::uuid,
                    'USED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001614'::uuid,
                    'REVOKED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001623'::uuid,
                    'REVOKED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001624'::uuid,
                    'REVOKED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001633'::uuid,
                    'EXPIRED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001634'::uuid,
                    'REVOKED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001643'::uuid,
                    'EXPIRED'::varchar
                ),
                (
                    '00000000-0000-7000-8000-000000001653'::uuid,
                    'EXPIRED'::varchar
                )
        ) AS expected(token_id, token_status)
        JOIN auth.auth_refresh_tokens AS token
          ON token.id = expected.token_id
         AND token.status = expected.token_status
    ) <> 9 THEN
        RAISE EXCEPTION
            'logout did not preserve terminal carriers or revoke active siblings';
    END IF;
END
$persisted_state$;

RESET ROLE;

ROLLBACK;

\echo '011_admin_hash_logout_security.sql: PASS'
