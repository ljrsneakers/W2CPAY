\set ON_ERROR_STOP on

-- Trusted rate-provider registry, lease, evidence, and ACL tests.
-- Run only against an isolated PostgreSQL 16 database migrated through
-- 000024. The fixture transaction is rolled back before down/up verification.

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
    v_relation text;
    v_trigger text;
    v_function regprocedure;
    v_role record;
BEGIN
    SELECT
        rolcanlogin,
        rolinherit,
        rolsuper,
        rolcreatedb,
        rolcreaterole,
        rolreplication,
        rolbypassrls,
        rolconnlimit,
        rolpassword
    INTO v_role
    FROM pg_catalog.pg_authid
    WHERE rolname = 'w2cpay_rate_ingestor';

    IF NOT FOUND
       OR v_role.rolcanlogin
       OR v_role.rolinherit
       OR v_role.rolsuper
       OR v_role.rolcreatedb
       OR v_role.rolcreaterole
       OR v_role.rolreplication
       OR v_role.rolbypassrls
       OR v_role.rolconnlimit <> -1
       OR v_role.rolpassword IS NOT NULL
    THEN
        RAISE EXCEPTION 'rate-ingestor capability posture is unsafe';
    END IF;

    IF (
        SELECT rolconfig IS DISTINCT FROM
               ARRAY['search_path=pg_catalog, pricing']::text[]
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_rate_ingestor'
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        WHERE role_state.rolname = 'w2cpay_rate_ingestor'
          AND setting_state.setdatabase <> 0
    ) THEN
        RAISE EXCEPTION
            'rate-ingestor retained an unexpected role setting';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        WHERE granted.rolname = 'w2cpay_rate_ingestor'
           OR member.rolname = 'w2cpay_rate_ingestor'
    ) THEN
        RAISE EXCEPTION
            'rate-ingestor capability retained an unexpected membership';
    END IF;

    FOREACH v_relation IN ARRAY ARRAY[
        'pricing.rate_providers',
        'pricing.rate_provider_endpoints',
        'pricing.rate_provider_pair_configs',
        'pricing.rate_provider_runtime_states'
    ]
    LOOP
        IF to_regclass(v_relation) IS NULL
           OR (
               SELECT pg_catalog.pg_get_userbyid(class_state.relowner)
               FROM pg_catalog.pg_class AS class_state
               WHERE class_state.oid = to_regclass(v_relation)
           ) <> 'w2cpay_table_owner'
        THEN
            RAISE EXCEPTION
                'missing or wrongly owned v24 relation %',
                v_relation;
        END IF;

        IF has_table_privilege(
               'w2cpay_api', v_relation, 'SELECT'
           )
           OR has_table_privilege(
               'w2cpay_api', v_relation, 'INSERT'
           )
           OR has_table_privilege(
               'w2cpay_api', v_relation, 'UPDATE'
           )
           OR has_table_privilege(
               'w2cpay_rate_ingestor', v_relation, 'SELECT'
           )
           OR has_table_privilege(
               'w2cpay_rate_ingestor', v_relation, 'INSERT'
           )
           OR has_table_privilege(
               'w2cpay_rate_ingestor', v_relation, 'UPDATE'
           )
           OR has_table_privilege(
               'w2cpay_rate_ingestor', v_relation, 'DELETE'
           )
        THEN
            RAISE EXCEPTION
                'runtime role has a direct v24 table ACL on %',
                v_relation;
        END IF;
    END LOOP;

    FOREACH v_function IN ARRAY ARRAY[
        'pricing.claim_due_rate_provider_pairs_v1(uuid,integer,integer)'::regprocedure,
        'pricing.complete_rate_provider_poll_v1(uuid,integer,uuid,bigint,character varying,character varying,integer,integer)'::regprocedure,
        'pricing.ingest_exchange_rate_observation_v1(uuid,integer,uuid,integer,uuid,integer,uuid,bigint,character varying,numeric,timestamp with time zone,timestamp with time zone,jsonb)'::regprocedure
    ]
    LOOP
        IF (
            SELECT NOT procedure_state.prosecdef
                OR pg_catalog.pg_get_userbyid(
                    procedure_state.proowner
                ) <> 'w2cpay_table_owner'
                OR procedure_state.proconfig IS NULL
                OR NOT (
                    procedure_state.proconfig @>
                    ARRAY['row_security=on']::text[]
                )
                OR NOT EXISTS (
                    SELECT 1
                    FROM unnest(procedure_state.proconfig)
                        AS setting(value)
                    WHERE setting.value LIKE
                          'search_path=pg_catalog,%'
                )
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = v_function
        )
        OR NOT has_function_privilege(
            'w2cpay_rate_ingestor', v_function, 'EXECUTE'
        )
        OR has_function_privilege(
            'w2cpay_api', v_function, 'EXECUTE'
        )
        OR has_function_privilege(
            'w2cpay_worker', v_function, 'EXECUTE'
        )
        OR has_function_privilege(
            'w2cpay_watcher', v_function, 'EXECUTE'
        )
        OR has_function_privilege(
            'public', v_function, 'EXECUTE'
        )
        THEN
            RAISE EXCEPTION
                'unsafe v24 function boundary on %',
                v_function;
        END IF;
    END LOOP;

    FOREACH v_trigger IN ARRAY ARRAY[
        'enforce_rate_provider_update',
        'invalidate_rate_provider_dependents',
        'enforce_rate_provider_endpoint_update',
        'invalidate_rate_endpoint_dependents',
        'enforce_rate_provider_pair_config',
        'reset_rate_provider_pair_runtime',
        'invalidate_rate_pair_provider_dependents',
        'enforce_rate_observation_append_only',
        'reject_rate_observation_delete',
        'reject_rate_observation_truncate'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_trigger AS trigger_state
            WHERE trigger_state.tgname = v_trigger
              AND NOT trigger_state.tgisinternal
              AND trigger_state.tgenabled = 'O'
        ) THEN
            RAISE EXCEPTION 'missing enabled trigger %', v_trigger;
        END IF;
    END LOOP;
END
$catalog_boundary$;

SELECT pg_temp.assert_true(
    has_schema_privilege(
        'w2cpay_rate_ingestor', 'pricing', 'USAGE'
    )
    AND NOT has_schema_privilege(
        'w2cpay_rate_ingestor', 'pricing', 'CREATE'
    )
    AND NOT has_table_privilege(
        'w2cpay_api',
        'pricing.exchange_rate_observations',
        'INSERT'
    )
    AND NOT has_any_column_privilege(
        'w2cpay_api',
        'pricing.exchange_rate_observations',
        'INSERT'
    )
    AND NOT has_table_privilege(
        'w2cpay_rate_ingestor',
        'pricing.exchange_rate_observations',
        'SELECT'
    )
    AND NOT has_table_privilege(
        'w2cpay_rate_ingestor',
        'pricing.exchange_rate_observations',
        'INSERT'
    ),
    'schema or raw-observation ACL is too broad'
);

SELECT pg_temp.assert_true(
    has_column_privilege(
        'w2cpay_readonly',
        'pricing.rate_provider_endpoints',
        'endpoint_code',
        'SELECT'
    )
    AND NOT has_column_privilege(
        'w2cpay_readonly',
        'pricing.rate_provider_endpoints',
        'credential_secret_ref',
        'SELECT'
    )
    AND NOT has_column_privilege(
        'w2cpay_readonly',
        'pricing.rate_provider_endpoints',
        'credential_fingerprint_sha256',
        'SELECT'
    )
    AND NOT has_column_privilege(
        'w2cpay_readonly',
        'pricing.exchange_rate_observations',
        'evidence',
        'SELECT'
    )
    AND NOT has_column_privilege(
        'w2cpay_readonly',
        'pricing.exchange_rate_observations',
        'evidence_sha256',
        'SELECT'
    )
    AND has_table_privilege(
        'w2cpay_backup',
        'pricing.rate_provider_endpoints',
        'SELECT'
    )
    AND has_table_privilege(
        'w2cpay_backup',
        'pricing.exchange_rate_observations',
        'SELECT'
    ),
    'sanitized readonly or full backup projection is wrong'
);

SELECT pg_temp.assert_true(
    NOT pricing.jsonb_contains_sensitive_key_v1(
        '{"adapter":"generic","nested":{"price_pointer":"/rate"}}'::jsonb
    )
    AND pricing.jsonb_contains_sensitive_key_v1(
        '{"nested":{"api_key":"must-not-persist"}}'::jsonb
    )
    AND pricing.jsonb_contains_sensitive_key_v1(
        '{"headers":{"Authorization":"must-not-persist"}}'::jsonb
    ),
    'recursive sensitive JSON-key filter failed'
);

-- Exercise ACL denial using the actual session identities. A superuser SET
-- ROLE would make pg_has_role checks meaningless.
SET SESSION AUTHORIZATION w2cpay_api;

DO $api_denials$
BEGIN
    BEGIN
        PERFORM *
        FROM pricing.claim_due_rate_provider_pairs_v1(
            '70000000-0000-7000-8000-000000000001',
            30,
            1
        );
        RAISE EXCEPTION 'API executed rate claim unexpectedly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        EXECUTE
            'INSERT INTO pricing.rate_providers ' ||
            '(provider_code,display_name,trust_domain,provider_type) ' ||
            $$VALUES ('API_BAD','bad','api-bad.example.com','MARKET_API')$$;
        RAISE EXCEPTION 'API wrote provider configuration unexpectedly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        EXECUTE
            'INSERT INTO pricing.exchange_rate_observations ' ||
            '(rate_pair_id,pair_config_version,source_name,trust_domain,' ||
            'source_kind,rate,observed_at,valid_until,evidence_sha256) ' ||
            $$VALUES (
                '00000000-0000-0000-0000-000000000001',
                1,'BAD','bad.example.com','MARKET',1,
                clock_timestamp(),clock_timestamp()+interval '1 minute',
                decode(repeat('11',32),'hex')
            )$$;
        RAISE EXCEPTION 'API wrote raw rate evidence unexpectedly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$api_denials$;

RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION w2cpay_rate_ingestor;

DO $ingestor_table_denials$
BEGIN
    BEGIN
        EXECUTE
            'SELECT provider_code FROM pricing.rate_providers LIMIT 1';
        RAISE EXCEPTION
            'rate ingestor read provider table directly unexpectedly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        EXECUTE
            'INSERT INTO pricing.exchange_rate_observations DEFAULT VALUES';
        RAISE EXCEPTION
            'rate ingestor wrote raw observation directly unexpectedly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$ingestor_table_denials$;

RESET SESSION AUTHORIZATION;

BEGIN;

SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id,
    code,
    kind,
    name,
    symbol,
    display_decimals,
    calculation_decimals,
    status
) VALUES
    (
        '10000000-0000-7000-8000-000000000001',
        'USDT',
        'CRYPTO',
        'Tether USD',
        'USDT',
        6,
        6,
        'ACTIVE'
    ),
    (
        '10000000-0000-7000-8000-000000000002',
        'USD',
        'FIAT',
        'US Dollar',
        '$',
        2,
        6,
        'ACTIVE'
    ),
    (
        '10000000-0000-7000-8000-000000000003',
        'BTC',
        'CRYPTO',
        'Bitcoin',
        'BTC',
        8,
        18,
        'ACTIVE'
    );

INSERT INTO chain.chain_assets (
    id,
    currency_id,
    network,
    chain_id,
    asset_code,
    token_standard,
    contract_address,
    contract_address_canonical,
    decimals,
    finality_policy,
    status,
    config_version
) VALUES (
    '20000000-0000-7000-8000-000000000001',
    '10000000-0000-7000-8000-000000000001',
    'TRON',
    'mainnet',
    'USDT',
    'TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    6,
    'SOLIDIFIED',
    'ACTIVE',
    1
);

INSERT INTO pricing.exchange_rate_pairs (
    id,
    pricing_currency_id,
    payment_chain_asset_id,
    min_rate,
    max_rate,
    max_quote_age_seconds,
    min_source_count,
    max_source_deviation_bps,
    max_total_markup_bps,
    quote_commit_margin_seconds,
    status,
    config_version
) VALUES
    (
        '30000000-0000-7000-8000-000000000001',
        '10000000-0000-7000-8000-000000000002',
        '20000000-0000-7000-8000-000000000001',
        0.8,
        1.2,
        300,
        1,
        500,
        1000,
        10,
        'ACTIVE',
        1
    ),
    (
        '30000000-0000-7000-8000-000000000002',
        '10000000-0000-7000-8000-000000000003',
        '20000000-0000-7000-8000-000000000001',
        0.000010,
        0.000020,
        300,
        1,
        500,
        1000,
        10,
        'ACTIVE',
        1
    );

INSERT INTO merchant.merchants (
    id,
    merchant_no,
    name,
    status,
    timezone,
    default_pricing_currency_id,
    default_markup_bps,
    version
) VALUES (
    '80000000-0000-7000-8000-000000000001',
    'M-RATE-0001',
    'Trusted Rate Test Merchant',
    'ACTIVE',
    'UTC',
    '10000000-0000-7000-8000-000000000002',
    0,
    1
);

INSERT INTO merchant.stores (
    id,
    merchant_id,
    store_no,
    name,
    domain,
    status,
    default_pricing_currency_id,
    markup_bps,
    version
) VALUES (
    '81000000-0000-7000-8000-000000000001',
    '80000000-0000-7000-8000-000000000001',
    'S-RATE-0001',
    'Trusted Rate Test Store',
    'trusted-rate.example.invalid',
    'ACTIVE',
    '10000000-0000-7000-8000-000000000002',
    0,
    1
);

INSERT INTO pricing.rate_providers (
    id,
    provider_code,
    display_name,
    trust_domain,
    provider_type,
    public_metadata
) VALUES
    (
        '40000000-0000-7000-8000-000000000001',
        'MARKET_A',
        'Market A',
        'market-a.example.com',
        'MARKET_API',
        '{"adapter":"generic-json-v1"}'::jsonb
    ),
    (
        '40000000-0000-7000-8000-000000000002',
        'MANUAL_BTC',
        'Approved Manual BTC',
        'treasury.example.com',
        'MANUAL_FIXED',
        '{"approval_policy":"four-eyes"}'::jsonb
    );

INSERT INTO pricing.rate_provider_endpoints (
    id,
    provider_id,
    endpoint_code,
    endpoint_kind,
    host,
    port,
    base_path,
    auth_scheme,
    credential_secret_ref,
    credential_fingerprint_sha256,
    public_metadata
) VALUES
    (
        '50000000-0000-7000-8000-000000000001',
        '40000000-0000-7000-8000-000000000001',
        'PRIMARY',
        'HTTPS_JSON',
        'rates-a.example.com',
        443,
        '/v1/rates',
        'API_KEY_HEADER',
        'file:///run/secrets/rates_a_api_key',
        public.digest(
            convert_to('rotation-fingerprint-v1', 'UTF8'),
            'sha256'
        ),
        '{"price_pointer":"/data/rate"}'::jsonb
    ),
    (
        '50000000-0000-7000-8000-000000000002',
        '40000000-0000-7000-8000-000000000002',
        'APPROVED_FIXED',
        'INTERNAL_FIXED',
        NULL,
        NULL,
        NULL,
        'NONE',
        NULL,
        NULL,
        '{"approval_ticket":"RATE-2026-0001"}'::jsonb
    );

SELECT pg_temp.assert_true(
    (
        SELECT request_timeout_ms = 3000
               AND max_response_bytes = 65536
        FROM pricing.rate_provider_endpoints
        WHERE id = '50000000-0000-7000-8000-000000000002'
    ),
    'endpoint defaults exceed the default process safety envelope'
);

INSERT INTO pricing.rate_provider_pair_configs (
    id,
    provider_id,
    provider_endpoint_id,
    rate_pair_id,
    provider_config_version,
    endpoint_config_version,
    rate_pair_config_version,
    source_name,
    poll_interval_seconds,
    max_observation_age_seconds,
    max_future_skew_seconds,
    max_validity_seconds,
    failure_threshold,
    base_backoff_seconds,
    max_backoff_seconds,
    fixed_rate,
    public_metadata
) VALUES
    (
        '60000000-0000-7000-8000-000000000001',
        '40000000-0000-7000-8000-000000000001',
        '50000000-0000-7000-8000-000000000001',
        '30000000-0000-7000-8000-000000000001',
        1,
        1,
        1,
        'MARKET_A_USD_USDT',
        10,
        120,
        30,
        120,
        3,
        5,
        300,
        NULL,
        '{"symbol":"USDUSDT"}'::jsonb
    ),
    (
        '60000000-0000-7000-8000-000000000002',
        '40000000-0000-7000-8000-000000000002',
        '50000000-0000-7000-8000-000000000002',
        '30000000-0000-7000-8000-000000000002',
        1,
        1,
        1,
        'MANUAL_BTC_USDT',
        10,
        120,
        30,
        120,
        1,
        5,
        300,
        0.000016,
        '{"symbol":"BTCUSDT"}'::jsonb
    );

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 2
        FROM pricing.rate_provider_runtime_states
        WHERE source_status = 'READY'
          AND provider_pair_config_version = 1
          AND lease_owner IS NULL
    ),
    'pair-config trigger did not initialize runtime state'
);

DO $configuration_rejections$
BEGIN
    BEGIN
        INSERT INTO pricing.rate_providers (
            provider_code,
            display_name,
            trust_domain,
            provider_type,
            public_metadata
        ) VALUES (
            'BAD_SECRET',
            'Bad Secret',
            'bad-secret.example.com',
            'MARKET_API',
            '{"nested":{"api_key":"plaintext"}}'::jsonb
        );
        RAISE EXCEPTION 'sensitive provider metadata was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO pricing.rate_provider_endpoints (
            provider_id,
            endpoint_code,
            endpoint_kind,
            host,
            port,
            base_path,
            auth_scheme,
            credential_secret_ref,
            credential_fingerprint_sha256
        ) VALUES (
            '40000000-0000-7000-8000-000000000001',
            'PLAINTEXT',
            'HTTPS_JSON',
            'rates-b.example.com',
            443,
            '/rate',
            'API_KEY_HEADER',
            'plaintext-secret-value',
            decode(repeat('11', 32), 'hex')
        );
        RAISE EXCEPTION 'plaintext credential carrier was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO pricing.rate_provider_endpoints (
            provider_id,
            endpoint_code,
            endpoint_kind,
            host,
            port,
            base_path,
            auth_scheme,
            tls_spki_sha256
        ) VALUES (
            '40000000-0000-7000-8000-000000000001',
            'UNENFORCED_PIN',
            'HTTPS_JSON',
            'rates-pin.example.com',
            443,
            '/rate',
            'NONE',
            decode(repeat('22', 32), 'hex')
        );
        RAISE EXCEPTION 'unenforced TLS SPKI pin was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO pricing.rate_provider_endpoints (
            provider_id,
            endpoint_code,
            endpoint_kind,
            host,
            port,
            base_path
        ) VALUES (
            '40000000-0000-7000-8000-000000000001',
            'PRIVATE_IP',
            'HTTPS_JSON',
            '127.0.0.1',
            443,
            '/rate'
        );
        RAISE EXCEPTION 'private IP literal endpoint was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        UPDATE pricing.rate_providers
        SET display_name = 'Version bypass'
        WHERE id = '40000000-0000-7000-8000-000000000001';
        RAISE EXCEPTION 'provider update without version bump succeeded';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO pricing.exchange_rate_observations (
            rate_pair_id,
            pair_config_version,
            source_name,
            trust_domain,
            source_kind,
            rate,
            observed_at,
            valid_until,
            evidence,
            evidence_sha256
        ) VALUES (
            '30000000-0000-7000-8000-000000000001',
            1,
            'UNREGISTERED',
            'unregistered.example.com',
            'MARKET',
            1,
            clock_timestamp(),
            clock_timestamp() + interval '1 minute',
            '{}'::jsonb,
            decode(repeat('22', 32), 'hex')
        );
        RAISE EXCEPTION 'active unregistered observation was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$configuration_rejections$;

-- A syntactically valid non-TRON pair still cannot become a v1 provider
-- source. All rows in the failed subtransaction disappear.
DO $fixed_settlement_boundary$
BEGIN
    BEGIN
        INSERT INTO chain.chain_assets (
            id,
            currency_id,
            network,
            chain_id,
            asset_code,
            token_standard,
            contract_address,
            contract_address_canonical,
            decimals,
            finality_policy,
            status,
            config_version
        ) VALUES (
            '20000000-0000-7000-8000-000000000099',
            '10000000-0000-7000-8000-000000000001',
            'ETHEREUM',
            '1',
            'USDT',
            'ERC20',
            '0xdAC17F958D2ee523a2206206994597C13D831ec7',
            decode(repeat('33', 20), 'hex'),
            6,
            'CONFIRMATIONS',
            'ACTIVE',
            1
        );

        INSERT INTO pricing.exchange_rate_pairs (
            id,
            pricing_currency_id,
            payment_chain_asset_id,
            min_rate,
            max_rate,
            max_quote_age_seconds,
            min_source_count,
            max_source_deviation_bps,
            max_total_markup_bps,
            quote_commit_margin_seconds,
            status,
            config_version
        ) VALUES (
            '30000000-0000-7000-8000-000000000099',
            '10000000-0000-7000-8000-000000000002',
            '20000000-0000-7000-8000-000000000099',
            0.8,
            1.2,
            300,
            1,
            500,
            1000,
            10,
            'ACTIVE',
            1
        );

        INSERT INTO pricing.rate_providers (
            id,
            provider_code,
            display_name,
            trust_domain,
            provider_type
        ) VALUES (
            '40000000-0000-7000-8000-000000000099',
            'BAD_CHAIN',
            'Bad Chain',
            'bad-chain.example.com',
            'MARKET_API'
        );

        INSERT INTO pricing.rate_provider_endpoints (
            id,
            provider_id,
            endpoint_code,
            endpoint_kind,
            host,
            port,
            base_path
        ) VALUES (
            '50000000-0000-7000-8000-000000000099',
            '40000000-0000-7000-8000-000000000099',
            'PRIMARY',
            'HTTPS_JSON',
            'bad-chain.example.com',
            443,
            '/rate'
        );

        INSERT INTO pricing.rate_provider_pair_configs (
            id,
            provider_id,
            provider_endpoint_id,
            rate_pair_id,
            provider_config_version,
            endpoint_config_version,
            rate_pair_config_version,
            source_name,
            poll_interval_seconds,
            max_observation_age_seconds,
            max_validity_seconds
        ) VALUES (
            '60000000-0000-7000-8000-000000000099',
            '40000000-0000-7000-8000-000000000099',
            '50000000-0000-7000-8000-000000000099',
            '30000000-0000-7000-8000-000000000099',
            1,
            1,
            1,
            'BAD_CHAIN_USDT',
            10,
            120,
            120
        );
        RAISE EXCEPTION 'non-TRON v1 settlement source was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$fixed_settlement_boundary$;

RESET ROLE;

SELECT
    (clock_timestamp() - interval '1 second')::text
        AS market_observed_at,
    (clock_timestamp() + interval '60 seconds')::text
        AS market_valid_until,
    (clock_timestamp() - interval '2 seconds')::text
        AS manual_observed_at,
    (clock_timestamp() + interval '60 seconds')::text
        AS manual_valid_until
\gset

SET SESSION AUTHORIZATION w2cpay_rate_ingestor;

SELECT *
FROM pricing.claim_due_rate_provider_pairs_v1(
    '70000000-0000-7000-8000-000000000001',
    120,
    1
)
\gset market_claim_

SELECT
    claim_result.*,
    coalesce(claim_result.result_endpoint_uri, '')
        AS endpoint_uri_or_empty,
    coalesce(claim_result.result_credential_secret_ref, '')
        AS credential_secret_ref_or_empty
FROM pricing.claim_due_rate_provider_pairs_v1(
    '70000000-0000-7000-8000-000000000001',
    120,
    1
) AS claim_result
\gset manual_claim_

SELECT count(*) AS third_claim_count
FROM pricing.claim_due_rate_provider_pairs_v1(
    '70000000-0000-7000-8000-000000000002',
    120,
    100
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'market_claim_result_provider_pair_config_id'::uuid =
        '60000000-0000-7000-8000-000000000001'::uuid
    AND :'market_claim_result_provider_pair_config_version'::integer = 1
    AND :'market_claim_result_provider_code' = 'MARKET_A'
    AND :'market_claim_result_provider_type' = 'MARKET_API'
    AND :'market_claim_result_trust_domain' =
        'market-a.example.com'
    AND :'market_claim_result_endpoint_kind' = 'HTTPS_JSON'
    AND :'market_claim_result_endpoint_uri' =
        'https://rates-a.example.com/v1/rates'
    AND :'market_claim_result_auth_scheme' = 'API_KEY_HEADER'
    AND :'market_claim_result_credential_secret_ref' =
        'file:///run/secrets/rates_a_api_key'
    AND :'market_claim_result_pricing_currency_code' = 'USD'
    AND :'market_claim_result_pricing_currency_kind' = 'FIAT'
    AND :'market_claim_result_payment_network' = 'TRON'
    AND :'market_claim_result_payment_chain_id' = 'mainnet'
    AND :'market_claim_result_payment_asset' = 'USDT'
    AND :'market_claim_result_payment_token_standard' = 'TRC20'
    AND :'market_claim_result_payment_asset_decimals'::integer = 6
    AND :'market_claim_result_max_redirects'::integer = 0
    AND :'market_claim_result_lease_generation'::bigint = 1,
    'FIAT market-provider claim projection is wrong'
);

SELECT pg_temp.assert_true(
    :'manual_claim_result_provider_pair_config_id'::uuid =
        '60000000-0000-7000-8000-000000000002'::uuid
    AND :'manual_claim_result_provider_type' = 'MANUAL_FIXED'
    AND :'manual_claim_result_endpoint_kind' = 'INTERNAL_FIXED'
    AND :'manual_claim_endpoint_uri_or_empty' = ''
    AND :'manual_claim_credential_secret_ref_or_empty' = ''
    AND :'manual_claim_result_pricing_currency_code' = 'BTC'
    AND :'manual_claim_result_pricing_currency_kind' = 'CRYPTO'
    AND :'manual_claim_result_fixed_rate'::numeric = 0.000016
    AND :'third_claim_count'::integer = 0,
    'CRYPTO manual-provider claim or lease exclusion is wrong'
);

SET SESSION AUTHORIZATION w2cpay_rate_ingestor;

SELECT *
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid,
    :'market_claim_result_provider_config_version'::integer,
    :'market_claim_result_endpoint_id'::uuid,
    :'market_claim_result_endpoint_config_version'::integer,
    :'market_claim_result_provider_pair_config_id'::uuid,
    :'market_claim_result_provider_pair_config_version'::integer,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-event-0001',
    1.000100000000000000,
    :'market_observed_at'::timestamptz,
    :'market_valid_until'::timestamptz,
    '{"request_id":"safe-market-1","provider_sequence":1}'::jsonb
)
\gset market_ingest_

SELECT *
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid,
    :'market_claim_result_provider_config_version'::integer,
    :'market_claim_result_endpoint_id'::uuid,
    :'market_claim_result_endpoint_config_version'::integer,
    :'market_claim_result_provider_pair_config_id'::uuid,
    :'market_claim_result_provider_pair_config_version'::integer,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-event-0002',
    1.000100000000000000,
    :'market_observed_at'::timestamptz,
    :'market_valid_until'::timestamptz,
    '{"request_id":"safe-market-2","provider_sequence":2}'::jsonb
)
\gset market_same_time_

SELECT *
FROM pricing.ingest_exchange_rate_observation_v1(
    :'manual_claim_result_provider_id'::uuid,
    :'manual_claim_result_provider_config_version'::integer,
    :'manual_claim_result_endpoint_id'::uuid,
    :'manual_claim_result_endpoint_config_version'::integer,
    :'manual_claim_result_provider_pair_config_id'::uuid,
    :'manual_claim_result_provider_pair_config_version'::integer,
    '70000000-0000-7000-8000-000000000001',
    :'manual_claim_result_lease_generation'::bigint,
    'manual-btc-approval-0001',
    0.000016000000000000,
    :'manual_observed_at'::timestamptz,
    :'manual_valid_until'::timestamptz,
    '{"approval_id":"RATE-2026-0001","approver_count":2}'::jsonb
)
\gset manual_ingest_

SELECT *
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid,
    1,
    :'market_claim_result_endpoint_id'::uuid,
    1,
    :'market_claim_result_provider_pair_config_id'::uuid,
    1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-event-0001',
    1.000100000000000000,
    :'market_observed_at'::timestamptz,
    :'market_valid_until'::timestamptz,
    '{"request_id":"safe-market-1","provider_sequence":1}'::jsonb
)
\gset market_replay_

SELECT *
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid,
    1,
    :'market_claim_result_endpoint_id'::uuid,
    1,
    :'market_claim_result_provider_pair_config_id'::uuid,
    1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-event-0001',
    1.000200000000000000,
    :'market_observed_at'::timestamptz,
    :'market_valid_until'::timestamptz,
    '{"request_id":"safe-market-1","provider_sequence":1}'::jsonb
)
\gset market_conflict_

SELECT result_status AS secret_evidence_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 1,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-secret-evidence',
    1.0001,
    clock_timestamp(),
    clock_timestamp() + interval '60 seconds',
    '{"nested":{"access_token":"plaintext"}}'::jsonb
)
\gset

SELECT result_status AS precision_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 1,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-over-precision',
    1.0001000000000000001,
    clock_timestamp(),
    clock_timestamp() + interval '60 seconds',
    '{"request_id":"safe-precision"}'::jsonb
)
\gset

SELECT result_status AS stale_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 1,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-stale',
    1.0001,
    clock_timestamp() - interval '121 seconds',
    clock_timestamp() + interval '30 seconds',
    '{"request_id":"safe-stale"}'::jsonb
)
\gset

SELECT result_status AS future_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 1,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-future',
    1.0001,
    clock_timestamp() + interval '31 seconds',
    clock_timestamp() + interval '90 seconds',
    '{"request_id":"safe-future"}'::jsonb
)
\gset

SELECT result_status AS long_validity_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 1,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-long-validity',
    1.0001,
    clock_timestamp(),
    clock_timestamp() + interval '121 seconds',
    '{"request_id":"safe-long-validity"}'::jsonb
)
\gset

SELECT result_status AS wrong_lease_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 1,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000099',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-wrong-lease',
    1.0001,
    clock_timestamp(),
    clock_timestamp() + interval '60 seconds',
    '{"request_id":"safe-wrong-lease"}'::jsonb
)
\gset

SELECT result_status AS wrong_version_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'market_claim_result_provider_id'::uuid, 2,
    :'market_claim_result_endpoint_id'::uuid, 1,
    :'market_claim_result_provider_pair_config_id'::uuid, 1,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'market-a-wrong-version',
    1.0001,
    clock_timestamp(),
    clock_timestamp() + interval '60 seconds',
    '{"request_id":"safe-wrong-version"}'::jsonb
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'market_ingest_result_status' = 'INGESTED'
    AND :'market_same_time_result_status' = 'INGESTED'
    AND :'market_same_time_result_observation_id'::uuid <>
        :'market_ingest_result_observation_id'::uuid
    AND :'manual_ingest_result_status' = 'INGESTED'
    AND :'market_replay_result_status' = 'REPLAYED'
    AND :'market_replay_result_replayed'::boolean
    AND :'market_replay_result_observation_id'::uuid =
        :'market_ingest_result_observation_id'::uuid
    AND :'market_conflict_result_status' = 'CONFLICT'
    AND NOT :'market_conflict_result_replayed'::boolean
    AND :'secret_evidence_status' = 'INVALID_ARGUMENT'
    AND :'precision_status' = 'INVALID_ARGUMENT'
    AND :'stale_status' = 'STALE'
    AND :'future_status' = 'STALE'
    AND :'long_validity_status' = 'STALE'
    AND :'wrong_lease_status' = 'STALE_LEASE'
    AND :'wrong_version_status' = 'INELIGIBLE',
    'ingestion validation, replay, conflict, precision, or freshness failed'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 3
        FROM pricing.exchange_rate_observations
        WHERE ingestion_origin = 'REGISTERED_PROVIDER'
          AND status = 'ACTIVE'
          AND octet_length(external_observation_id_sha256) = 32
          AND octet_length(ingestion_fingerprint_sha256) = 32
          AND received_at IS NOT NULL
    )
    AND (
        SELECT
            source_name = 'MARKET_A_USD_USDT'
            AND trust_domain = 'market-a.example.com'
            AND source_kind = 'MARKET'
            AND rate = 1.000100000000000000
            AND evidence_sha256 = public.digest(
                convert_to(evidence::text, 'UTF8'),
                'sha256'
            )
            AND external_observation_id_sha256 =
                public.digest(
                    convert_to('market-a-event-0001', 'UTF8'),
                    'sha256'
                )
        FROM pricing.exchange_rate_observations
        WHERE id = :'market_ingest_result_observation_id'::uuid
    )
    AND (
        SELECT external_observation_id_sha256 =
               public.digest(
                   convert_to('market-a-event-0002', 'UTF8'),
                   'sha256'
               )
        FROM pricing.exchange_rate_observations
        WHERE id = :'market_same_time_result_observation_id'::uuid
    )
    AND (
        SELECT
            source_name = 'MANUAL_BTC_USDT'
            AND trust_domain = 'treasury.example.com'
            AND source_kind = 'MANUAL_FIXED'
            AND rate = 0.000016000000000000
        FROM pricing.exchange_rate_observations
        WHERE id = :'manual_ingest_result_observation_id'::uuid
    ),
    'registered provenance, server hashes, or derived source identity failed'
);

DO $append_only_boundary$
BEGIN
    BEGIN
        UPDATE pricing.exchange_rate_observations
        SET rate = rate + 0.0001
        WHERE external_observation_id_sha256 =
              public.digest(
                  convert_to('market-a-event-0001', 'UTF8'),
                  'sha256'
              );
        RAISE EXCEPTION 'immutable observation rate was modified';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;

    BEGIN
        DELETE FROM pricing.exchange_rate_observations
        WHERE external_observation_id_sha256 =
              public.digest(
                  convert_to('market-a-event-0001', 'UTF8'),
                  'sha256'
              );
        RAISE EXCEPTION 'immutable observation was deleted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$append_only_boundary$;

-- Existing v23 quote selection consumes only ACTIVE evidence, so both FIAT
-- and CRYPTO pricing now work through registered sources without API table
-- access. V1 settlement remains the official USDT-TRC20 asset.
SET SESSION AUTHORIZATION w2cpay_api;

SELECT
    result_status AS usd_quote_status,
    result_rate AS usd_quote_rate,
    result_source_name AS usd_quote_source,
    result_source_rates AS usd_quote_sources
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    '80000000-0000-7000-8000-000000000001',
    '81000000-0000-7000-8000-000000000001',
    1,
    1,
    'USD',
    100,
    'TRON',
    'USDT'
)
\gset

SELECT
    result_status AS btc_quote_status,
    result_rate AS btc_quote_rate,
    result_source_name AS btc_quote_source,
    result_source_rates AS btc_quote_sources
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    '80000000-0000-7000-8000-000000000001',
    '81000000-0000-7000-8000-000000000001',
    1,
    1,
    'BTC',
    0.016,
    'TRON',
    'USDT'
)
\gset

DO $api_raw_read_denial$
BEGIN
    BEGIN
        EXECUTE
            'SELECT evidence FROM pricing.exchange_rate_observations LIMIT 1';
        RAISE EXCEPTION 'API read raw rate evidence unexpectedly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$api_raw_read_denial$;

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'usd_quote_status' = 'OK'
    AND :'usd_quote_rate'::numeric = 1.0001
    AND :'usd_quote_source' = 'COMPOSITE_1'
    AND jsonb_array_length(:'usd_quote_sources'::jsonb) = 1
    AND (
        :'usd_quote_sources'::jsonb->0->>'observation_id'
    )::uuid = :'market_same_time_result_observation_id'::uuid
    AND :'btc_quote_status' = 'OK'
    AND :'btc_quote_rate'::numeric = 0.000016
    AND :'btc_quote_source' = 'MANUAL_FIXED'
    AND jsonb_array_length(:'btc_quote_sources'::jsonb) = 1
    AND (
        :'btc_quote_sources'::jsonb->0->>'observation_id'
    )::uuid = :'manual_ingest_result_observation_id'::uuid,
    'registered FIAT or CRYPTO evidence did not feed v23 quote selection'
);

SET SESSION AUTHORIZATION w2cpay_rate_ingestor;

SELECT *
FROM pricing.complete_rate_provider_poll_v1(
    :'market_claim_result_provider_pair_config_id'::uuid,
    :'market_claim_result_provider_pair_config_version'::integer,
    '70000000-0000-7000-8000-000000000001',
    :'market_claim_result_lease_generation'::bigint,
    'SUCCESS',
    NULL,
    200,
    25
)
\gset market_complete_

SELECT *
FROM pricing.complete_rate_provider_poll_v1(
    :'manual_claim_result_provider_pair_config_id'::uuid,
    :'manual_claim_result_provider_pair_config_version'::integer,
    '70000000-0000-7000-8000-000000000001',
    :'manual_claim_result_lease_generation'::bigint,
    'TRANSIENT_FAILURE',
    'UPSTREAM_TIMEOUT',
    504,
    5000
)
\gset manual_complete_

SELECT result_status AS null_outcome_status
FROM pricing.complete_rate_provider_poll_v1(
    :'manual_claim_result_provider_pair_config_id'::uuid,
    1,
    '70000000-0000-7000-8000-000000000001',
    :'manual_claim_result_lease_generation'::bigint,
    NULL,
    NULL,
    NULL,
    1
)
\gset

SELECT result_status AS revoked_replay_status
FROM pricing.ingest_exchange_rate_observation_v1(
    :'manual_claim_result_provider_id'::uuid,
    :'manual_claim_result_provider_config_version'::integer,
    :'manual_claim_result_endpoint_id'::uuid,
    :'manual_claim_result_endpoint_config_version'::integer,
    :'manual_claim_result_provider_pair_config_id'::uuid,
    :'manual_claim_result_provider_pair_config_version'::integer,
    '70000000-0000-7000-8000-000000000001',
    :'manual_claim_result_lease_generation'::bigint,
    'manual-btc-approval-0001',
    0.000016000000000000,
    :'manual_observed_at'::timestamptz,
    :'manual_valid_until'::timestamptz,
    '{"approval_id":"RATE-2026-0001","approver_count":2}'::jsonb
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'market_complete_result_status' = 'COMPLETED'
    AND :'market_complete_result_source_status' = 'HEALTHY'
    AND :'market_complete_result_consecutive_failures'::integer = 0
    AND :'manual_complete_result_status' = 'COMPLETED'
    AND :'manual_complete_result_source_status' = 'CIRCUIT_OPEN'
    AND :'manual_complete_result_consecutive_failures'::integer = 1
    AND :'null_outcome_status' = 'INVALID_ARGUMENT'
    AND :'revoked_replay_status' = 'INELIGIBLE'
    AND (
        SELECT status = 'REVOKED'
        FROM pricing.exchange_rate_observations
        WHERE id = :'manual_ingest_result_observation_id'::uuid
    )
    AND (
        SELECT
            source_status = 'CIRCUIT_OPEN'
            AND lease_owner IS NULL
            AND last_error_code = 'UPSTREAM_TIMEOUT'
            AND last_http_status = 504
            AND last_latency_ms = 5000
        FROM pricing.rate_provider_runtime_states
        WHERE provider_pair_config_id =
            '60000000-0000-7000-8000-000000000002'
    ),
    'poll completion, sanitized failure state, or circuit revocation failed'
);

SET LOCAL ROLE w2cpay_table_owner;

UPDATE pricing.rate_providers
SET display_name = 'Market A v2',
    config_version = 2
WHERE id = '40000000-0000-7000-8000-000000000001';

SELECT pg_temp.assert_true(
    (
        SELECT status = 'REVOKED'
        FROM pricing.exchange_rate_observations
        WHERE id = :'market_ingest_result_observation_id'::uuid
    )
    AND (
        SELECT
            source_status = 'STALE_CONFIG'
            AND lease_owner IS NULL
            AND next_poll_at = 'infinity'::timestamptz
        FROM pricing.rate_provider_runtime_states
        WHERE provider_pair_config_id =
            '60000000-0000-7000-8000-000000000001'
    ),
    'provider version change did not revoke evidence and clear lease'
);

UPDATE pricing.rate_provider_pair_configs
SET provider_config_version = 2,
    config_version = 2
WHERE id = '60000000-0000-7000-8000-000000000001';

SELECT pg_temp.assert_true(
    (
        SELECT
            provider_pair_config_version = 2
            AND source_status = 'READY'
            AND consecutive_failures = 0
            AND lease_generation = 0
            AND lease_owner IS NULL
            AND next_poll_at <> 'infinity'::timestamptz
        FROM pricing.rate_provider_runtime_states
        WHERE provider_pair_config_id =
            '60000000-0000-7000-8000-000000000001'
    ),
    'version-bound pair reconfiguration did not reset runtime state'
);

RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_rate_ingestor;

SELECT
    result_provider_config_version AS provider_version,
    result_provider_pair_config_version AS pair_version,
    result_lease_generation AS lease_generation
FROM pricing.claim_due_rate_provider_pairs_v1(
    '70000000-0000-7000-8000-000000000003',
    30,
    1
)
\gset refreshed_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'refreshed_provider_version'::integer = 2
    AND :'refreshed_pair_version'::integer = 2
    AND :'refreshed_lease_generation'::bigint = 1,
    'stale provider snapshot was claimable or refreshed version was lost'
);

ROLLBACK;

-- Exact downgrade is loss-safe on an empty v24 boundary, removes its
-- database privileges while preserving the cluster capability and its one
-- safe runtime mapping. It leaves v23 quote functions and earlier least
-- privilege intact. Then restore v24 so the database ends at its start.
CREATE ROLE w2cpay_rate_ingestor_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
GRANT w2cpay_rate_ingestor TO w2cpay_rate_ingestor_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT CONNECT ON DATABASE :DBNAME TO w2cpay_rate_ingestor;

\ir ../../migrations/000024_trusted_rate_provider_ingestion.down.sql

DO $down_boundary$
BEGIN
    IF current_user <> session_user
       OR to_regclass('pricing.rate_providers') IS NOT NULL
       OR to_regclass('pricing.rate_provider_endpoints') IS NOT NULL
       OR to_regclass('pricing.rate_provider_pair_configs') IS NOT NULL
       OR to_regclass('pricing.rate_provider_runtime_states') IS NOT NULL
       OR to_regprocedure(
           'pricing.claim_due_rate_provider_pairs_v1(uuid,integer,integer)'
       ) IS NOT NULL
       OR to_regprocedure(
           'pricing.ingest_exchange_rate_observation_v1(uuid,integer,uuid,integer,uuid,integer,uuid,bigint,character varying,numeric,timestamp with time zone,timestamp with time zone,jsonb)'
       ) IS NOT NULL
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_roles
           WHERE rolname = 'w2cpay_rate_ingestor'
       )
       OR has_schema_privilege(
           'w2cpay_rate_ingestor', 'pricing', 'USAGE'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           WHERE granted.rolname = 'w2cpay_rate_ingestor'
             AND member.rolname = 'w2cpay_rate_ingestor_login'
             AND NOT membership.admin_option
             AND membership.inherit_option
             AND NOT membership.set_option
       )
       OR EXISTS (
           SELECT 1
           FROM information_schema.columns AS column_state
           WHERE column_state.table_schema = 'pricing'
             AND column_state.table_name =
                 'exchange_rate_observations'
             AND column_state.column_name = 'ingestion_origin'
       )
       OR to_regprocedure(
           'pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,character varying,numeric,character varying,character varying)'
       ) IS NULL
       OR NOT has_function_privilege(
           'w2cpay_api',
           'pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,character varying,numeric,character varying,character varying)'::regprocedure,
           'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'pricing.exchange_rate_observations',
           'INSERT'
       )
    THEN
        RAISE EXCEPTION
            'v24 down retained its boundary or damaged v23';
    END IF;
END
$down_boundary$;

\ir ../../migrations/000024_trusted_rate_provider_ingestion.up.sql

DO $up_round_trip$
DECLARE
    v_claim regprocedure :=
        'pricing.claim_due_rate_provider_pairs_v1(uuid,integer,integer)'::regprocedure;
    v_ingest regprocedure :=
        'pricing.ingest_exchange_rate_observation_v1(uuid,integer,uuid,integer,uuid,integer,uuid,bigint,character varying,numeric,timestamp with time zone,timestamp with time zone,jsonb)'::regprocedure;
BEGIN
    IF current_user <> session_user
       OR to_regclass('pricing.rate_providers') IS NULL
       OR to_regclass('pricing.rate_provider_endpoints') IS NULL
       OR to_regclass('pricing.rate_provider_pair_configs') IS NULL
       OR to_regclass('pricing.rate_provider_runtime_states') IS NULL
       OR NOT has_function_privilege(
           'w2cpay_rate_ingestor', v_claim, 'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_rate_ingestor', v_ingest, 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'w2cpay_rate_ingestor_login', v_ingest, 'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api', v_ingest, 'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_rate_ingestor',
           'pricing.exchange_rate_observations',
           'INSERT'
       )
       OR (
           SELECT rolcanlogin
               OR rolinherit
               OR rolsuper
               OR rolcreaterole
               OR rolbypassrls
           FROM pg_catalog.pg_roles
           WHERE rolname = 'w2cpay_rate_ingestor'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           WHERE granted.rolname = 'w2cpay_rate_ingestor'
             AND member.rolname = 'w2cpay_rate_ingestor_login'
             AND NOT membership.admin_option
             AND membership.inherit_option
             AND NOT membership.set_option
       )
    THEN
        RAISE EXCEPTION
            'v24 down/up round trip did not restore safely';
    END IF;
END
$up_round_trip$;

REVOKE w2cpay_rate_ingestor FROM w2cpay_rate_ingestor_login;
DROP ROLE w2cpay_rate_ingestor_login;
REVOKE CONNECT ON DATABASE :DBNAME FROM w2cpay_rate_ingestor;

\echo 'Trusted rate-provider ingestion SQL security tests passed.'
