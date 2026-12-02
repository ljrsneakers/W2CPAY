\set ON_ERROR_STOP on

-- Merchant HMAC authentication and API Nonce boundary tests.
-- Run against an isolated PostgreSQL 16 database migrated through 000021.
--
-- The opaque envelope values below are synthetic ciphertext fixtures. No
-- plaintext API Secret appears in this file.

CREATE FUNCTION pg_temp.assert_true(
    p_condition boolean,
    p_message text
)
RETURNS void
LANGUAGE plpgsql
AS $function$
BEGIN
    IF p_condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION '%', p_message;
    END IF;
END
$function$;

DO $catalog_boundary$
DECLARE
    v_lookup regprocedure :=
        'merchant.load_api_hmac_credential(character varying,inet,bigint)'::regprocedure;
    v_consume regprocedure :=
        'auth.consume_api_hmac_nonce(uuid,uuid,uuid,bigint,bigint,bigint,character varying,inet,bigint,character varying,bytea)'::regprocedure;
    v_purge regprocedure :=
        'auth.purge_expired_api_nonces(integer)'::regprocedure;
    v_function regprocedure;
    v_role name;
    v_owner name;
    v_owner_can_login boolean;
    v_owner_inherit boolean;
    v_security_definer boolean;
    v_config text[];
    v_result_type text;
    v_definition text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[v_lookup, v_consume, v_purge]
    LOOP
        SELECT
            owner_role.rolname,
            owner_role.rolcanlogin,
            owner_role.rolinherit,
            procedure.prosecdef,
            procedure.proconfig,
            pg_catalog.pg_get_function_result(procedure.oid)
        INTO
            v_owner,
            v_owner_can_login,
            v_owner_inherit,
            v_security_definer,
            v_config,
            v_result_type
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner_role
          ON owner_role.oid = procedure.proowner
        WHERE procedure.oid = v_function;

        IF v_owner IS DISTINCT FROM 'w2cpay_state_owner'
           OR v_owner_can_login IS DISTINCT FROM false
           OR v_owner_inherit IS DISTINCT FROM false
           OR v_security_definer IS DISTINCT FROM true
           OR NOT ('row_security=on' = ANY(v_config))
           OR NOT EXISTS (
               SELECT 1
               FROM unnest(v_config) AS setting(value)
               WHERE setting.value LIKE 'search_path=pg_catalog,%pg_temp'
           ) THEN
            RAISE EXCEPTION
                'merchant HMAC function security context drifted: %',
                v_function;
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    procedure.proacl,
                    pg_catalog.acldefault('f', procedure.proowner)
                )
            ) AS privilege
            WHERE procedure.oid = v_function
              AND privilege.grantee = 0
              AND privilege.privilege_type = 'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'PUBLIC can execute %', v_function;
        END IF;
    END LOOP;

    SELECT
        procedure.proconfig,
        pg_catalog.pg_get_function_result(procedure.oid),
        pg_catalog.pg_get_functiondef(procedure.oid)
    INTO v_config, v_result_type, v_definition
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid = v_lookup;

    IF v_config IS DISTINCT FROM ARRAY[
           'search_path=pg_catalog, merchant, pg_temp',
           'row_security=on'
       ]::text[]
       OR v_result_type IS DISTINCT FROM
          'TABLE(result_found boolean, result_eligible boolean, result_api_key_id uuid, result_merchant_id uuid, result_store_id uuid, result_api_key_version bigint, result_merchant_version bigint, result_store_version bigint, result_key_id character varying, result_permissions text[], result_secret_envelope_version smallint, result_secret_key_version integer, result_secret_ciphertext bytea, result_secret_nonce bytea)'
       OR lower(v_result_type) ~
          '(issuance_id|secret_hash|secret_fingerprint|revoked_at)'
       OR pg_catalog.regexp_count(
              lower(v_definition),
              'limit[[:space:]]+65'
          ) <> 1 THEN
        RAISE EXCEPTION
            'credential lookup shape drifted: % / %',
            v_config,
            v_result_type;
    END IF;

    SELECT
        procedure.proconfig,
        pg_catalog.pg_get_function_result(procedure.oid),
        pg_catalog.pg_get_functiondef(procedure.oid)
    INTO v_config, v_result_type, v_definition
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid = v_consume;

    IF v_config IS DISTINCT FROM ARRAY[
           'search_path=pg_catalog, auth, merchant, infra, pg_temp',
           'row_security=on'
       ]::text[]
       OR v_result_type IS DISTINCT FROM
          'TABLE(result_status text, result_created_at timestamp with time zone, result_expires_at timestamp with time zone)'
       OR pg_catalog.regexp_count(
              lower(v_definition),
              'for[[:space:]]+share'
          ) <> 3
       OR lower(v_definition) !~
          'on[[:space:]]+conflict[[:space:]]*\([[:space:]]*api_key_id[[:space:]]*,[[:space:]]*nonce_hash[[:space:]]*\)[[:space:]]+do[[:space:]]+nothing'
       OR pg_catalog.regexp_count(
              lower(v_definition),
              'limit[[:space:]]+65'
          ) <> 1 THEN
        RAISE EXCEPTION
            'Nonce consume shape or serialization drifted: % / %',
            v_config,
            v_result_type;
    END IF;

    SELECT
        procedure.proconfig,
        pg_catalog.pg_get_function_result(procedure.oid),
        pg_catalog.pg_get_functiondef(procedure.oid)
    INTO v_config, v_result_type, v_definition
    FROM pg_catalog.pg_proc AS procedure
    WHERE procedure.oid = v_purge;

    IF v_config IS DISTINCT FROM ARRAY[
           'search_path=pg_catalog, auth, pg_temp',
           'row_security=on'
       ]::text[]
       OR v_result_type IS DISTINCT FROM 'integer'
       OR lower(v_definition) !~
          'p_limit[[:space:]]+not[[:space:]]+between[[:space:]]+1[[:space:]]+and[[:space:]]+10000'
       OR lower(v_definition) !~
          'order[[:space:]]+by[[:space:]]+nonce\.expires_at[[:space:]]*,[[:space:]]*nonce\.id'
       OR lower(v_definition) !~
          'limit[[:space:]]+p_limit'
       OR lower(v_definition) !~
          'for[[:space:]]+update[[:space:]]+skip[[:space:]]+locked' THEN
        RAISE EXCEPTION
            'Nonce purge shape or bound drifted: % / %',
            v_config,
            v_result_type;
    END IF;

    IF NOT has_function_privilege('w2cpay_api', v_lookup, 'EXECUTE')
       OR NOT has_function_privilege('w2cpay_api', v_consume, 'EXECUTE')
       OR has_function_privilege('w2cpay_api', v_purge, 'EXECUTE')
       OR has_function_privilege('w2cpay_worker', v_lookup, 'EXECUTE')
       OR has_function_privilege('w2cpay_worker', v_consume, 'EXECUTE')
       OR NOT has_function_privilege('w2cpay_worker', v_purge, 'EXECUTE') THEN
        RAISE EXCEPTION 'merchant HMAC public function grants drifted';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_auth'::name,
        'w2cpay_bootstrap'::name,
        'w2cpay_watcher'::name,
        'w2cpay_readonly'::name,
        'w2cpay_backup'::name
    ]
    LOOP
        IF has_function_privilege(v_role, v_lookup, 'EXECUTE')
           OR has_function_privilege(v_role, v_consume, 'EXECUTE')
           OR has_function_privilege(v_role, v_purge, 'EXECUTE') THEN
            RAISE EXCEPTION
                'non-runtime role % can execute a merchant HMAC function',
                v_role;
        END IF;
    END LOOP;

    IF has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'UPDATE'
       )
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'DELETE'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'auth.api_nonces', 'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'auth.api_nonces', 'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'auth.api_nonces', 'UPDATE'
       ) THEN
        RAISE EXCEPTION 'API retained direct API Nonce access';
    END IF;

    IF has_table_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'UPDATE'
       )
       OR has_table_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'DELETE'
       )
       OR has_any_column_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_worker', 'auth.api_nonces', 'UPDATE'
       ) THEN
        RAISE EXCEPTION 'worker retained direct API Nonce access';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE (
                (
                    constraint_row.conrelid =
                        'auth.api_nonces'::regclass
                    AND constraint_row.conname IN (
                        'ck_api_nonces_hash',
                        'ck_api_nonces_timestamp_window',
                        'ck_api_nonces_retention'
                    )
                )
                OR (
                    constraint_row.conrelid =
                        'merchant.store_ip_rules'::regclass
                    AND constraint_row.conname =
                        'ck_store_ip_rules_safe_cidr'
                )
            )
          AND constraint_row.convalidated
          AND NOT constraint_row.condeferrable
          AND NOT constraint_row.condeferred
    ) <> 4 THEN
        RAISE EXCEPTION
            'API Nonce or Store IP safety constraints are incomplete';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api'::name,
        'w2cpay_readonly'::name
    ]
    LOOP
        IF has_column_privilege(
               v_role,
               'merchant.api_keys',
               'issuance_id',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_envelope_version',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_ciphertext',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_nonce',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_key_version',
               'SELECT'
           )
           OR has_column_privilege(
               v_role,
               'merchant.api_keys',
               'secret_hash',
               'SELECT'
           ) THEN
            RAISE EXCEPTION '% can enumerate API Secret material', v_role;
        END IF;
    END LOOP;

END
$catalog_boundary$;

BEGIN;

SET ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, display_decimals, calculation_decimals, status
) VALUES (
    '00000000-0000-7000-8000-000000003001'::uuid,
    'T21F',
    'FIAT',
    'Merchant Authentication Fiat',
    2,
    8,
    'ACTIVE'
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps, version
) VALUES
    (
        '00000000-0000-7000-8000-000000003002'::uuid,
        'm_hmac_21_active',
        'HMAC Active Merchant',
        'ACTIVE',
        'UTC',
        '00000000-0000-7000-8000-000000003001'::uuid,
        0,
        1
    ),
    (
        '00000000-0000-7000-8000-000000003003'::uuid,
        'm_hmac_21_suspended',
        'HMAC Suspended Merchant',
        'SUSPENDED',
        'UTC',
        '00000000-0000-7000-8000-000000003001'::uuid,
        0,
        1
    );

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id, version
) VALUES
    (
        '00000000-0000-7000-8000-000000003010'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        's_hmac_21_active',
        'HMAC Active Store',
        'hmac-active.example.invalid',
        'ACTIVE',
        '00000000-0000-7000-8000-000000003001'::uuid,
        1
    ),
    (
        '00000000-0000-7000-8000-000000003011'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        's_hmac_21_suspended',
        'HMAC Suspended Store',
        'hmac-suspended-store.example.invalid',
        'SUSPENDED',
        '00000000-0000-7000-8000-000000003001'::uuid,
        1
    ),
    (
        '00000000-0000-7000-8000-000000003012'::uuid,
        '00000000-0000-7000-8000-000000003003'::uuid,
        's_hmac_21_suspended_merchant',
        'HMAC Suspended Merchant Store',
        'hmac-suspended-merchant.example.invalid',
        'ACTIVE',
        '00000000-0000-7000-8000-000000003001'::uuid,
        1
    ),
    (
        '00000000-0000-7000-8000-000000003013'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        's_hmac_21_open',
        'HMAC Open IP Store',
        'hmac-open.example.invalid',
        'ACTIVE',
        '00000000-0000-7000-8000-000000003001'::uuid,
        1
    );

INSERT INTO merchant.store_ip_rules (
    id, store_id, cidr, action, description
) VALUES
    (
        '00000000-0000-7000-8000-000000003020'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        '192.0.2.0/24'::cidr,
        'ALLOW',
        'SQL019 IPv4 fixture'
    ),
    (
        '00000000-0000-7000-8000-000000003021'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        '2001:db8:21::/64'::cidr,
        'ALLOW',
        'SQL019 IPv6 fixture'
    );

INSERT INTO merchant.api_keys (
    id, merchant_id, store_id, key_id, secret_ciphertext, secret_nonce,
    secret_key_version, secret_hash, secret_fingerprint, permissions,
    allowed_ips, status, expires_at, last_used_at, revoked_at, created_at,
    issuance_id, secret_envelope_version, version, updated_at
) VALUES
    (
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        decode(repeat('a1', 71), 'hex'),
        decode(repeat('a2', 12), 'hex'),
        21,
        decode(repeat('a3', 32), 'hex'),
        repeat('a3', 8),
        ARRAY['payment_intent.create']::text[],
        ARRAY[
            '192.0.2.64/26'::cidr,
            '2001:db8:21::/64'::cidr
        ],
        'ACTIVE',
        transaction_timestamp() + interval '1 hour',
        NULL,
        NULL,
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003201'::uuid,
        1,
        1,
        transaction_timestamp() - interval '1 hour'
    ),
    (
        '00000000-0000-7000-8000-000000003102'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        'w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        decode(repeat('b1', 71), 'hex'),
        decode(repeat('b2', 12), 'hex'),
        22,
        decode(repeat('b3', 32), 'hex'),
        repeat('b3', 8),
        ARRAY['payment_intent.create']::text[],
        ARRAY['192.0.2.64/26'::cidr],
        'ACTIVE',
        transaction_timestamp() - interval '10 minutes',
        NULL,
        NULL,
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003202'::uuid,
        1,
        1,
        transaction_timestamp() - interval '1 hour'
    ),
    (
        '00000000-0000-7000-8000-000000003103'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        'w2c_pk_live_cccccccccccccccccccccccccccccccc',
        decode(repeat('c1', 71), 'hex'),
        decode(repeat('c2', 12), 'hex'),
        23,
        decode(repeat('c3', 32), 'hex'),
        repeat('c3', 8),
        ARRAY['payment_intent.create']::text[],
        ARRAY['192.0.2.64/26'::cidr],
        'REVOKED',
        NULL,
        NULL,
        transaction_timestamp() - interval '5 minutes',
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003203'::uuid,
        1,
        2,
        transaction_timestamp() - interval '5 minutes'
    ),
    (
        '00000000-0000-7000-8000-000000003104'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003011'::uuid,
        'w2c_pk_live_dddddddddddddddddddddddddddddddd',
        decode(repeat('d1', 71), 'hex'),
        decode(repeat('d2', 12), 'hex'),
        24,
        decode(repeat('d3', 32), 'hex'),
        repeat('d3', 8),
        ARRAY['payment_intent.create']::text[],
        '{}'::cidr[],
        'ACTIVE',
        NULL,
        NULL,
        NULL,
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003204'::uuid,
        1,
        1,
        transaction_timestamp() - interval '1 hour'
    ),
    (
        '00000000-0000-7000-8000-000000003105'::uuid,
        '00000000-0000-7000-8000-000000003003'::uuid,
        '00000000-0000-7000-8000-000000003012'::uuid,
        'w2c_pk_live_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
        decode(repeat('e1', 71), 'hex'),
        decode(repeat('e2', 12), 'hex'),
        25,
        decode(repeat('e3', 32), 'hex'),
        repeat('e3', 8),
        ARRAY['payment_intent.create']::text[],
        '{}'::cidr[],
        'ACTIVE',
        NULL,
        NULL,
        NULL,
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003205'::uuid,
        1,
        1,
        transaction_timestamp() - interval '1 hour'
    ),
    (
        '00000000-0000-7000-8000-000000003106'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003013'::uuid,
        'w2c_pk_live_ffffffffffffffffffffffffffffffff',
        decode(repeat('f1', 71), 'hex'),
        decode(repeat('f2', 12), 'hex'),
        26,
        decode(repeat('f3', 32), 'hex'),
        repeat('f3', 8),
        ARRAY['payment_intent.create']::text[],
        '{}'::cidr[],
        'ACTIVE',
        NULL,
        NULL,
        NULL,
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003206'::uuid,
        1,
        1,
        transaction_timestamp() - interval '1 hour'
    ),
    (
        '00000000-0000-7000-8000-000000003107'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        'w2c_pk_live_gggggggggggggggggggggggggggggggg',
        decode(repeat('71', 71), 'hex'),
        decode(repeat('72', 12), 'hex'),
        27,
        decode(repeat('73', 32), 'hex'),
        repeat('73', 8),
        ARRAY['payment_intent.create']::text[],
        ARRAY['198.51.100.0/24'::cidr],
        'ACTIVE',
        NULL,
        NULL,
        NULL,
        transaction_timestamp() - interval '1 hour',
        '00000000-0000-7000-8000-000000003207'::uuid,
        1,
        1,
        transaction_timestamp() - interval '1 hour'
    );

RESET ROLE;
SET ROLE w2cpay_api;

DO $lookup_behaviour$
DECLARE
    v_now_epoch bigint :=
        floor(extract(epoch FROM statement_timestamp()))::bigint;
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch
    );

    PERFORM pg_temp.assert_true(
        v_result.result_found
        AND v_result.result_eligible
        AND v_result.result_api_key_id =
            '00000000-0000-7000-8000-000000003101'::uuid
        AND v_result.result_merchant_id =
            '00000000-0000-7000-8000-000000003002'::uuid
        AND v_result.result_store_id =
            '00000000-0000-7000-8000-000000003010'::uuid
        AND v_result.result_api_key_version = 1
        AND v_result.result_merchant_version = 1
        AND v_result.result_store_version = 1
        AND v_result.result_key_id =
            'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        AND v_result.result_permissions =
            ARRAY['payment_intent.create']::text[]
        AND v_result.result_secret_envelope_version = 1
        AND v_result.result_secret_key_version = 21
        AND v_result.result_secret_ciphertext =
            decode(repeat('a1', 71), 'hex')
        AND v_result.result_secret_nonce =
            decode(repeat('a2', 12), 'hex'),
        'eligible credential lookup did not return the exact binding'
    );

    -- Ordinary IPv6 is valid when both Store and Key rules contain it.
    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '2001:db8:21::1234'::inet,
        v_now_epoch
    );
    PERFORM pg_temp.assert_true(
        v_result.result_found AND v_result.result_eligible,
        'ordinary IPv6 credential lookup was rejected'
    );

    -- An empty Store rule set and empty Key rule set both mean that layer does
    -- not further narrow the source set.
    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_ffffffffffffffffffffffffffffffff',
        '203.0.113.201'::inet,
        v_now_epoch
    );
    PERFORM pg_temp.assert_true(
        v_result.result_found AND v_result.result_eligible,
        'empty IP rule sets did not behave as the universal set'
    );

    -- Both ends of the five-minute database window are inclusive.
    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch - 300
    );
    PERFORM pg_temp.assert_true(
        v_result.result_eligible,
        'timestamp lower inclusive boundary was rejected'
    );

    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch + 300
    );
    PERFORM pg_temp.assert_true(
        v_result.result_eligible,
        'timestamp upper inclusive boundary was rejected'
    );

    -- A syntactically valid unknown key returns exactly one empty dummy row.
    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh',
        '192.0.2.70'::inet,
        v_now_epoch
    );
    PERFORM pg_temp.assert_true(
        NOT v_result.result_found
        AND NOT v_result.result_eligible
        AND v_result.result_api_key_id IS NULL
        AND v_result.result_merchant_id IS NULL
        AND v_result.result_store_id IS NULL
        AND v_result.result_api_key_version IS NULL
        AND v_result.result_merchant_version IS NULL
        AND v_result.result_store_version IS NULL
        AND v_result.result_key_id IS NULL
        AND v_result.result_permissions IS NULL
        AND v_result.result_secret_envelope_version IS NULL
        AND v_result.result_secret_key_version IS NULL
        AND v_result.result_secret_ciphertext IS NULL
        AND v_result.result_secret_nonce IS NULL,
        'unknown credential lookup leaked a binding or envelope'
    );

    -- Every known-but-ineligible reason retains only found=true. This loop
    -- covers expiry, revoke, Store suspension, Merchant suspension, the IP
    -- intersection, and both timestamp edges outside the window.
    FOR v_result IN
        SELECT *
        FROM (
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                '192.0.2.70'::inet,
                v_now_epoch
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_cccccccccccccccccccccccccccccccc',
                '192.0.2.70'::inet,
                v_now_epoch
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_dddddddddddddddddddddddddddddddd',
                '192.0.2.70'::inet,
                v_now_epoch
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
                '203.0.113.10'::inet,
                v_now_epoch
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_gggggggggggggggggggggggggggggggg',
                '192.0.2.70'::inet,
                v_now_epoch
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '192.0.2.70'::inet,
                v_now_epoch - 301
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '192.0.2.70'::inet,
                v_now_epoch + 301
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '::ffff:192.0.2.70'::inet,
                v_now_epoch
            )
            UNION ALL
            SELECT *
            FROM merchant.load_api_hmac_credential(
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '::192.0.2.70'::inet,
                v_now_epoch
            )
        ) AS rejected
    LOOP
        PERFORM pg_temp.assert_true(
            v_result.result_found
            AND NOT v_result.result_eligible
            AND v_result.result_api_key_id IS NULL
            AND v_result.result_merchant_id IS NULL
            AND v_result.result_store_id IS NULL
            AND v_result.result_api_key_version IS NULL
            AND v_result.result_merchant_version IS NULL
            AND v_result.result_store_version IS NULL
            AND v_result.result_key_id IS NULL
            AND v_result.result_permissions IS NULL
            AND v_result.result_secret_envelope_version IS NULL
            AND v_result.result_secret_key_version IS NULL
            AND v_result.result_secret_ciphertext IS NULL
            AND v_result.result_secret_nonce IS NULL,
            'ineligible credential lookup leaked a binding or envelope'
        );
    END LOOP;
END
$lookup_behaviour$;

-- A corrupt or manually over-populated Store rule set is examined through a
-- bounded 65-row sample and fails closed instead of materializing every row.
RESET ROLE;
SET ROLE w2cpay_table_owner;

INSERT INTO merchant.store_ip_rules (
    store_id, cidr, action, description
)
SELECT
    '00000000-0000-7000-8000-000000003013'::uuid,
    pg_catalog.format('10.21.%s.0/24', sequence.value)::cidr,
    'ALLOW',
    'SQL019 bounded rule ' || sequence.value::text
FROM generate_series(0, 64) AS sequence(value);

RESET ROLE;
SET ROLE w2cpay_api;

DO $bounded_store_rules$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO v_result
    FROM merchant.load_api_hmac_credential(
        'w2c_pk_live_ffffffffffffffffffffffffffffffff',
        '10.21.0.10'::inet,
        floor(extract(epoch FROM statement_timestamp()))::bigint
    );

    PERFORM pg_temp.assert_true(
        v_result.result_found
        AND NOT v_result.result_eligible
        AND v_result.result_api_key_id IS NULL
        AND v_result.result_permissions IS NULL
        AND v_result.result_secret_ciphertext IS NULL
        AND v_result.result_secret_nonce IS NULL,
        'Store rule count above 64 did not fail closed'
    );
END
$bounded_store_rules$;

DO $nonce_behaviour$
DECLARE
    v_now_epoch bigint :=
        floor(extract(epoch FROM statement_timestamp()))::bigint;
    v_result record;
    v_first_created_at timestamptz;
    v_first_expires_at timestamptz;
    v_forbidden_created_at timestamptz;
    v_forbidden_expires_at timestamptz;
BEGIN
    SELECT *
    INTO v_result
    FROM auth.consume_api_hmac_nonce(
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        1, 1, 1,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch,
        'payment_intent.create',
        decode(repeat('11', 32), 'hex')
    );
    v_first_created_at := v_result.result_created_at;
    v_first_expires_at := v_result.result_expires_at;
    PERFORM pg_temp.assert_true(
        v_result.result_status = 'CONSUMED'
        AND v_first_created_at =
            date_trunc('second', v_first_created_at)
        AND v_first_expires_at =
            v_first_created_at + interval '660 seconds',
        'first API Nonce was not consumed with canonical retention'
    );

    SELECT *
    INTO v_result
    FROM auth.consume_api_hmac_nonce(
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        1, 1, 1,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch,
        'payment_intent.create',
        decode(repeat('11', 32), 'hex')
    );
    PERFORM pg_temp.assert_true(
        v_result.result_status = 'REPLAYED'
        AND v_result.result_created_at = v_first_created_at
        AND v_result.result_expires_at = v_first_expires_at,
        'API Nonce replay did not return authoritative timestamps'
    );

    -- Permission is evaluated only after the successfully signed request has
    -- consumed its Nonce.
    SELECT *
    INTO v_result
    FROM auth.consume_api_hmac_nonce(
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        1, 1, 1,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch,
        'invoice.read',
        decode(repeat('12', 32), 'hex')
    );
    v_forbidden_created_at := v_result.result_created_at;
    v_forbidden_expires_at := v_result.result_expires_at;
    PERFORM pg_temp.assert_true(
        v_result.result_status = 'FORBIDDEN'
        AND v_forbidden_expires_at =
            v_forbidden_created_at + interval '660 seconds',
        'permission failure did not consume its API Nonce'
    );

    SELECT *
    INTO v_result
    FROM auth.consume_api_hmac_nonce(
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        1, 1, 1,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch,
        'payment_intent.create',
        decode(repeat('12', 32), 'hex')
    );
    PERFORM pg_temp.assert_true(
        v_result.result_status = 'REPLAYED'
        AND v_result.result_created_at = v_forbidden_created_at
        AND v_result.result_expires_at = v_forbidden_expires_at,
        'forbidden API Nonce was reusable'
    );

    -- Inclusive timestamp boundaries each consume a distinct Nonce.
    SELECT *
    INTO v_result
    FROM auth.consume_api_hmac_nonce(
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        1, 1, 1,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch - 300,
        'payment_intent.create',
        decode(repeat('13', 32), 'hex')
    );
    PERFORM pg_temp.assert_true(
        v_result.result_status = 'CONSUMED',
        'Nonce lower inclusive timestamp boundary was rejected'
    );

    SELECT *
    INTO v_result
    FROM auth.consume_api_hmac_nonce(
        '00000000-0000-7000-8000-000000003101'::uuid,
        '00000000-0000-7000-8000-000000003002'::uuid,
        '00000000-0000-7000-8000-000000003010'::uuid,
        1, 1, 1,
        'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '192.0.2.70'::inet,
        v_now_epoch + 300,
        'payment_intent.create',
        decode(repeat('14', 32), 'hex')
    );
    PERFORM pg_temp.assert_true(
        v_result.result_status = 'CONSUMED',
        'Nonce upper inclusive timestamp boundary was rejected'
    );

    -- Stale binding, disallowed source, stale/future timestamp, expired and
    -- revoked keys are ineligible and must not burn their supplied Nonce.
    FOR v_result IN
        SELECT *
        FROM (
            SELECT *
            FROM auth.consume_api_hmac_nonce(
                '00000000-0000-7000-8000-000000003101'::uuid,
                '00000000-0000-7000-8000-000000003002'::uuid,
                '00000000-0000-7000-8000-000000003010'::uuid,
                2, 1, 1,
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '192.0.2.70'::inet,
                v_now_epoch,
                'payment_intent.create',
                decode(repeat('21', 32), 'hex')
            )
            UNION ALL
            SELECT *
            FROM auth.consume_api_hmac_nonce(
                '00000000-0000-7000-8000-000000003101'::uuid,
                '00000000-0000-7000-8000-000000003002'::uuid,
                '00000000-0000-7000-8000-000000003010'::uuid,
                1, 1, 1,
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '192.0.2.10'::inet,
                v_now_epoch,
                'payment_intent.create',
                decode(repeat('22', 32), 'hex')
            )
            UNION ALL
            SELECT *
            FROM auth.consume_api_hmac_nonce(
                '00000000-0000-7000-8000-000000003101'::uuid,
                '00000000-0000-7000-8000-000000003002'::uuid,
                '00000000-0000-7000-8000-000000003010'::uuid,
                1, 1, 1,
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '192.0.2.70'::inet,
                v_now_epoch - 301,
                'payment_intent.create',
                decode(repeat('23', 32), 'hex')
            )
            UNION ALL
            SELECT *
            FROM auth.consume_api_hmac_nonce(
                '00000000-0000-7000-8000-000000003101'::uuid,
                '00000000-0000-7000-8000-000000003002'::uuid,
                '00000000-0000-7000-8000-000000003010'::uuid,
                1, 1, 1,
                'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '192.0.2.70'::inet,
                v_now_epoch + 301,
                'payment_intent.create',
                decode(repeat('24', 32), 'hex')
            )
            UNION ALL
            SELECT *
            FROM auth.consume_api_hmac_nonce(
                '00000000-0000-7000-8000-000000003102'::uuid,
                '00000000-0000-7000-8000-000000003002'::uuid,
                '00000000-0000-7000-8000-000000003010'::uuid,
                1, 1, 1,
                'w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                '192.0.2.70'::inet,
                v_now_epoch,
                'payment_intent.create',
                decode(repeat('25', 32), 'hex')
            )
            UNION ALL
            SELECT *
            FROM auth.consume_api_hmac_nonce(
                '00000000-0000-7000-8000-000000003103'::uuid,
                '00000000-0000-7000-8000-000000003002'::uuid,
                '00000000-0000-7000-8000-000000003010'::uuid,
                2, 1, 1,
                'w2c_pk_live_cccccccccccccccccccccccccccccccc',
                '192.0.2.70'::inet,
                v_now_epoch,
                'payment_intent.create',
                decode(repeat('26', 32), 'hex')
            )
        ) AS rejected
    LOOP
        PERFORM pg_temp.assert_true(
            v_result.result_status = 'INELIGIBLE'
            AND v_result.result_created_at IS NULL
            AND v_result.result_expires_at IS NULL,
            'ineligible consume produced replay evidence'
        );
    END LOOP;
END
$nonce_behaviour$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 4
        FROM auth.api_nonces AS nonce
        WHERE nonce.api_key_id =
            '00000000-0000-7000-8000-000000003101'::uuid
    ),
    'Nonce consume/replay/forbidden row count drifted'
);

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM auth.api_nonces AS nonce
        WHERE nonce.nonce_hash IN (
            decode(repeat('21', 32), 'hex'),
            decode(repeat('22', 32), 'hex'),
            decode(repeat('23', 32), 'hex'),
            decode(repeat('24', 32), 'hex'),
            decode(repeat('25', 32), 'hex'),
            decode(repeat('26', 32), 'hex')
        )
    ),
    'ineligible request persisted a Nonce'
);

-- Direct invalid evidence cannot bypass the narrow function.
DO $nonce_constraints$
DECLARE
    v_failed boolean;
BEGIN
    v_failed := false;
    BEGIN
        INSERT INTO auth.api_nonces (
            api_key_id, nonce_hash, request_timestamp,
            expires_at, created_at
        ) VALUES (
            '00000000-0000-7000-8000-000000003101'::uuid,
            decode(repeat('31', 31), 'hex'),
            date_trunc('second', statement_timestamp()),
            date_trunc('second', statement_timestamp())
                + interval '660 seconds',
            date_trunc('second', statement_timestamp())
        );
    EXCEPTION
        WHEN check_violation THEN
            v_failed := true;
    END;
    PERFORM pg_temp.assert_true(
        v_failed,
        'short API Nonce hash bypassed the database CHECK'
    );

    v_failed := false;
    BEGIN
        INSERT INTO auth.api_nonces (
            api_key_id, nonce_hash, request_timestamp,
            expires_at, created_at
        ) VALUES (
            '00000000-0000-7000-8000-000000003101'::uuid,
            decode(repeat('32', 32), 'hex'),
            date_trunc('second', statement_timestamp()),
            date_trunc('second', statement_timestamp())
                + interval '659 seconds',
            date_trunc('second', statement_timestamp())
        );
    EXCEPTION
        WHEN check_violation THEN
            v_failed := true;
    END;
    PERFORM pg_temp.assert_true(
        v_failed,
        'short API Nonce retention bypassed the database CHECK'
    );

    v_failed := false;
    BEGIN
        INSERT INTO merchant.store_ip_rules (
            store_id, cidr, action, description
        ) VALUES (
            '00000000-0000-7000-8000-000000003010'::uuid,
            '::ffff:192.0.2.0/120'::cidr,
            'ALLOW',
            'must fail'
        );
    EXCEPTION
        WHEN check_violation THEN
            v_failed := true;
    END;
    PERFORM pg_temp.assert_true(
        v_failed,
        'IPv4-mapped Store CIDR bypassed the database CHECK'
    );
END
$nonce_constraints$;

-- Seed two expired canonical rows for the bounded worker purge while retaining
-- the four fresh authentication rows.
INSERT INTO auth.api_nonces (
    id, api_key_id, nonce_hash, request_timestamp, expires_at, created_at
) VALUES
    (
        '00000000-0000-7000-8000-000000003301'::uuid,
        '00000000-0000-7000-8000-000000003101'::uuid,
        decode(repeat('41', 32), 'hex'),
        to_timestamp(
            floor(extract(epoch FROM statement_timestamp()))::bigint - 1200
        ),
        to_timestamp(
            floor(extract(epoch FROM statement_timestamp()))::bigint - 1200
        ) + interval '660 seconds',
        to_timestamp(
            floor(extract(epoch FROM statement_timestamp()))::bigint - 1200
        )
    ),
    (
        '00000000-0000-7000-8000-000000003302'::uuid,
        '00000000-0000-7000-8000-000000003101'::uuid,
        decode(repeat('42', 32), 'hex'),
        to_timestamp(
            floor(extract(epoch FROM statement_timestamp()))::bigint - 1200
        ),
        to_timestamp(
            floor(extract(epoch FROM statement_timestamp()))::bigint - 1200
        ) + interval '660 seconds',
        to_timestamp(
            floor(extract(epoch FROM statement_timestamp()))::bigint - 1200
        )
    );

RESET ROLE;
SET ROLE w2cpay_worker;

SELECT pg_temp.assert_true(
    auth.purge_expired_api_nonces(1) = 1,
    'bounded purge did not delete exactly one expired Nonce'
);
SELECT pg_temp.assert_true(
    auth.purge_expired_api_nonces(100) = 1,
    'second purge did not delete the remaining expired Nonce'
);
SELECT pg_temp.assert_true(
    auth.purge_expired_api_nonces(100) = 0,
    'purge deleted a fresh API Nonce'
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 4
        FROM auth.api_nonces
        WHERE api_key_id =
            '00000000-0000-7000-8000-000000003101'::uuid
    ),
    'worker purge changed fresh replay evidence'
);

-- Exercise runtime ACLs instead of relying only on catalog inspection.
RESET ROLE;
SET ROLE w2cpay_api;

DO $api_direct_nonce_denial$
DECLARE
    v_denied boolean;
BEGIN
    v_denied := false;
    BEGIN
        EXECUTE 'SELECT count(*) FROM auth.api_nonces';
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_denied := true;
    END;
    PERFORM pg_temp.assert_true(
        v_denied,
        'API runtime directly selected API Nonces'
    );

    v_denied := false;
    BEGIN
        EXECUTE $sql$
            INSERT INTO auth.api_nonces (
                api_key_id, nonce_hash, request_timestamp,
                expires_at, created_at
            ) VALUES (
                '00000000-0000-7000-8000-000000003101',
                decode(repeat('51', 32), 'hex'),
                date_trunc('second', statement_timestamp()),
                date_trunc('second', statement_timestamp())
                    + interval '660 seconds',
                date_trunc('second', statement_timestamp())
            )
        $sql$;
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_denied := true;
    END;
    PERFORM pg_temp.assert_true(
        v_denied,
        'API runtime directly inserted API Nonce evidence'
    );
END
$api_direct_nonce_denial$;

RESET ROLE;
SET ROLE w2cpay_worker;

DO $worker_direct_nonce_denial$
DECLARE
    v_denied boolean := false;
BEGIN
    BEGIN
        EXECUTE 'SELECT count(*) FROM auth.api_nonces';
    EXCEPTION
        WHEN insufficient_privilege THEN
            v_denied := true;
    END;
    PERFORM pg_temp.assert_true(
        v_denied,
        'worker directly selected API Nonce evidence'
    );
END
$worker_direct_nonce_denial$;

RESET ROLE;
ROLLBACK;

-- The downgrade removes executable Merchant authentication while preserving
-- the hardened table floor and never restoring v4 direct Nonce DML.
\ir ../../migrations/000021_merchant_api_authentication.down.sql

DO $down_boundary$
DECLARE
    v_signature text;
BEGIN
    FOREACH v_signature IN ARRAY ARRAY[
        'merchant.load_api_hmac_credential(character varying,inet,bigint)',
        'auth.consume_api_hmac_nonce(uuid,uuid,uuid,bigint,bigint,bigint,character varying,inet,bigint,character varying,bytea)',
        'auth.purge_expired_api_nonces(integer)'
    ]
    LOOP
        IF pg_catalog.to_regprocedure(v_signature) IS NOT NULL THEN
            RAISE EXCEPTION 'down retained v21 function %', v_signature;
        END IF;
    END LOOP;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE (
                (
                    constraint_row.conrelid =
                        'auth.api_nonces'::regclass
                    AND constraint_row.conname IN (
                        'ck_api_nonces_hash',
                        'ck_api_nonces_timestamp_window',
                        'ck_api_nonces_retention'
                    )
                )
                OR (
                    constraint_row.conrelid =
                        'merchant.store_ip_rules'::regclass
                    AND constraint_row.conname =
                        'ck_store_ip_rules_safe_cidr'
                )
            )
          AND constraint_row.convalidated
    ) <> 4
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'UPDATE'
       )
       OR has_table_privilege(
           'w2cpay_api', 'auth.api_nonces', 'DELETE'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'auth.api_nonces', 'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'auth.api_nonces', 'INSERT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'auth.api_nonces', 'UPDATE'
       ) THEN
        RAISE EXCEPTION 'down weakened the API Nonce security floor';
    END IF;
END
$down_boundary$;

\ir ../../migrations/000021_merchant_api_authentication.up.sql

DO $up_round_trip$
BEGIN
    IF pg_catalog.to_regprocedure(
           'merchant.load_api_hmac_credential(character varying,inet,bigint)'
       ) IS NULL
       OR pg_catalog.to_regprocedure(
           'auth.consume_api_hmac_nonce(uuid,uuid,uuid,bigint,bigint,bigint,character varying,inet,bigint,character varying,bytea)'
       ) IS NULL
       OR pg_catalog.to_regprocedure(
           'auth.purge_expired_api_nonces(integer)'
       ) IS NULL
       OR NOT has_function_privilege(
           'w2cpay_api',
           'merchant.load_api_hmac_credential(character varying,inet,bigint)',
           'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_api',
           'auth.consume_api_hmac_nonce(uuid,uuid,uuid,bigint,bigint,bigint,character varying,inet,bigint,character varying,bytea)',
           'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_worker',
           'auth.purge_expired_api_nonces(integer)',
           'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'v21 down/up round trip did not restore exact grants';
    END IF;
END
$up_round_trip$;
