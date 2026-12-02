\set ON_ERROR_STOP on

-- PaymentIntent TxA/TxB, pricing-kind, Wallet, suffix and ACL security tests.
-- Run only against an isolated PostgreSQL 16 database migrated through 000022.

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
    v_claim regprocedure :=
        'payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,integer)'::regprocedure;
    v_create regprocedure :=
        'payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
    v_retry regprocedure :=
        'payments.mark_payment_intent_retryable_v1(uuid,bytea,character,uuid,bigint,character varying)'::regprocedure;
    v_function regprocedure;
    v_role name;
    v_owner name;
    v_definition text;
    v_config text[];
BEGIN
    IF to_regclass('payments.store_amount_suffix_policies') IS NULL
       OR to_regclass('wallet.wallet_daily_counters') IS NULL
    THEN
        RAISE EXCEPTION 'v23 policy/counter schema is incomplete';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE (
            constraint_row.conrelid =
                'payments.store_amount_suffix_policies'::regclass
            AND constraint_row.conname IN (
                'ck_store_amount_suffix_policy_version',
                'ck_store_amount_suffix_policy_range',
                'ck_store_amount_suffix_policy_capacity',
                'ck_store_amount_suffix_policy_status'
            )
        ) OR (
            constraint_row.conrelid =
                'wallet.wallet_daily_counters'::regclass
            AND constraint_row.conname IN (
                'ck_wallet_daily_counters_timezone',
                'ck_wallet_daily_counters_amounts',
                'ck_wallet_daily_counters_count',
                'ck_wallet_daily_counters_version'
            )
        ) OR (
            constraint_row.conrelid =
                'payments.idempotency_records'::regclass
            AND constraint_row.conname =
                'ck_idempotency_records_payment_order_scope'
        )
    ) <> 9 THEN
        RAISE EXCEPTION 'v23 canonical constraints are incomplete';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_indexes AS index_row
        WHERE index_row.schemaname = 'payments'
          AND index_row.indexname =
              'uq_active_store_amount_suffix_policy'
          AND index_row.indexdef LIKE 'CREATE UNIQUE INDEX%'
          AND index_row.indexdef LIKE '%WHERE%'
          AND index_row.indexdef LIKE '%''ACTIVE''%'
    ) THEN
        RAISE EXCEPTION 'active suffix-policy uniqueness is absent';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[v_claim, v_create, v_retry]
    LOOP
        SELECT
            owner_role.rolname,
            procedure.proconfig,
            pg_catalog.pg_get_functiondef(procedure.oid)
        INTO v_owner, v_config, v_definition
        FROM pg_catalog.pg_proc AS procedure
        JOIN pg_catalog.pg_roles AS owner_role
          ON owner_role.oid = procedure.proowner
        WHERE procedure.oid = v_function;

        IF v_owner IS DISTINCT FROM 'w2cpay_state_owner'
           OR NOT ('row_security=on' = ANY(v_config))
           OR NOT EXISTS (
               SELECT 1
               FROM unnest(v_config) AS setting(value)
               WHERE setting.value LIKE 'search_path=pg_catalog,%pg_temp'
           )
           OR position('SECURITY DEFINER' IN v_definition) = 0
        THEN
            RAISE EXCEPTION
                'PaymentIntent function security context drifted: %',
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

        FOREACH v_role IN ARRAY ARRAY[
            'w2cpay_auth',
            'w2cpay_bootstrap',
            'w2cpay_watcher',
            'w2cpay_worker',
            'w2cpay_readonly',
            'w2cpay_backup'
        ]
        LOOP
            IF has_function_privilege(v_role, v_function, 'EXECUTE') THEN
                RAISE EXCEPTION '% can execute %', v_role, v_function;
            END IF;
        END LOOP;

        IF NOT has_function_privilege(
            'w2cpay_api',
            v_function,
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'API cannot execute %', v_function;
        END IF;
    END LOOP;

    SELECT pg_catalog.pg_get_functiondef(v_create)
    INTO v_definition;

    IF position('p_callback' IN lower(v_definition)) > 0
       OR position('p_webhook_endpoint_no' IN v_definition) = 0
       OR position('WEBHOOK_ENDPOINT_NOT_ALLOWED' IN v_definition) = 0
       OR position('FOR UPDATE OF wallet_row SKIP LOCKED' IN
                   v_definition) = 0
       OR position('pg_advisory_xact_lock' IN v_definition) = 0
       OR position('daily_limit IS NOT NULL' IN v_definition) = 0
       OR position('RESOURCE_RECONSTRUCT_V1' IN v_definition) = 0
       OR position(
           'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           IN v_definition
       ) = 0
       OR position(
           '41a614f803b6fd780986a42c78ec9c7f77e6ded13c'
           IN lower(v_definition)
       ) = 0
    THEN
        RAISE EXCEPTION 'PaymentIntent core security guards drifted';
    END IF;
END
$catalog_boundary$;

DO $direct_acl_boundary$
DECLARE
    v_relation regclass;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'pricing.exchange_rate_pairs'::regclass,
        'pricing.exchange_rate_quotes'::regclass,
        'wallet.wallets'::regclass,
        'wallet.store_wallets'::regclass,
        'wallet.wallet_daily_counters'::regclass,
        'payments.payment_intents'::regclass,
        'payments.invoices'::regclass,
        'payments.amount_allocation_buckets'::regclass,
        'payments.invoice_amount_reservations'::regclass,
        'payments.payment_allocations'::regclass,
        'payments.manual_review_cases'::regclass,
        'payments.invoice_status_history'::regclass,
        'payments.idempotency_records'::regclass,
        'payments.store_amount_suffix_policies'::regclass
    ]
    LOOP
        IF has_table_privilege('w2cpay_api', v_relation, 'SELECT')
           OR has_table_privilege('w2cpay_api', v_relation, 'INSERT')
           OR has_table_privilege('w2cpay_api', v_relation, 'UPDATE')
           OR has_table_privilege('w2cpay_api', v_relation, 'DELETE')
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'SELECT'
           )
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'INSERT'
           )
           OR has_any_column_privilege(
               'w2cpay_api', v_relation, 'UPDATE'
           )
        THEN
            RAISE EXCEPTION
                'API retains direct core relation capability on %',
                v_relation;
        END IF;
    END LOOP;
END
$direct_acl_boundary$;

BEGIN;

SELECT
    infra.uuid_v7() AS usd_id,
    infra.uuid_v7() AS btc_id,
    infra.uuid_v7() AS usdt_id,
    infra.uuid_v7() AS asset_id,
    infra.uuid_v7() AS merchant_id,
    infra.uuid_v7() AS store_id,
    infra.uuid_v7() AS api_key_id,
    infra.uuid_v7() AS issuance_id,
    infra.uuid_v7() AS wallet_id,
    infra.uuid_v7() AS usd_pair_id,
    infra.uuid_v7() AS btc_pair_id,
    infra.uuid_v7() AS usdt_pair_id
\gset

INSERT INTO pricing.currencies (
    id, code, kind, name, symbol,
    display_decimals, calculation_decimals, status
) VALUES
    (:'usd_id', 'USD', 'FIAT', 'US Dollar', '$', 2, 8, 'ACTIVE'),
    (:'btc_id', 'BTC', 'CRYPTO', 'Bitcoin', 'BTC', 8, 18, 'ACTIVE'),
    (:'usdt_id', 'USDT', 'CRYPTO', 'Tether USD', 'USDT', 6, 18, 'ACTIVE');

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
    status
) VALUES (
    :'asset_id',
    :'usdt_id',
    'TRON',
    'mainnet',
    'USDT',
    'TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex'),
    6,
    'SOLIDIFIED',
    'ACTIVE'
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
    :'merchant_id',
    'm_v23_payment',
    'V23 Payment Merchant',
    'ACTIVE',
    'UTC',
    :'usd_id',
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
    success_url,
    default_pricing_currency_id,
    invoice_ttl_seconds,
    late_payment_window_seconds,
    markup_bps,
    version
) VALUES (
    :'store_id',
    :'merchant_id',
    's_v23_payment',
    'V23 Payment Store',
    'v23-pay.example.invalid',
    'ACTIVE',
    'https://v23-pay.example.invalid/order/success',
    :'usd_id',
    900,
    86400,
    0,
    1
);

INSERT INTO merchant.api_keys (
    id,
    issuance_id,
    merchant_id,
    store_id,
    key_id,
    secret_envelope_version,
    secret_ciphertext,
    secret_nonce,
    secret_key_version,
    secret_hash,
    secret_fingerprint,
    permissions,
    allowed_ips,
    status,
    version,
    created_at,
    updated_at
) VALUES (
    :'api_key_id',
    :'issuance_id',
    :'merchant_id',
    :'store_id',
    'w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    1,
    decode(repeat('41', 71), 'hex'),
    decode(repeat('42', 12), 'hex'),
    1,
    decode(repeat('43', 32), 'hex'),
    repeat('43', 8),
    ARRAY['payment_intent.create']::text[],
    ARRAY[]::cidr[],
    'ACTIVE',
    1,
    statement_timestamp(),
    statement_timestamp()
);

INSERT INTO wallet.wallets (
    id,
    merchant_id,
    chain_asset_id,
    network,
    asset,
    address,
    address_canonical,
    priority,
    status,
    health_status,
    ownership_status,
    compliance_status,
    compliance_checked_at,
    compliance_valid_until,
    daily_limit,
    max_pending_count,
    current_pending_count
) VALUES (
    :'wallet_id',
    :'merchant_id',
    :'asset_id',
    'TRON',
    'USDT',
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    10,
    'ACTIVE',
    'HEALTHY',
    'VERIFIED',
    'CLEAR',
    statement_timestamp(),
    statement_timestamp() + interval '1 day',
    1000000,
    100,
    0
);

INSERT INTO wallet.store_wallets (
    store_id, wallet_id, status
) VALUES (
    :'store_id', :'wallet_id', 'ACTIVE'
);

INSERT INTO payments.store_amount_suffix_policies (
    id,
    store_id,
    chain_asset_id,
    config_version,
    suffix_min_atomic,
    suffix_max_atomic,
    suffix_step_atomic,
    soft_limit,
    hard_limit,
    status
) VALUES (
    infra.uuid_v7(),
    :'store_id',
    :'asset_id',
    1,
    100,
    300,
    100,
    2,
    3,
    'ACTIVE'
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
        :'usd_pair_id', :'usd_id', :'asset_id',
        0.5, 2, 300, 2, 100, 1000, 5, 'ACTIVE', 1
    ),
    (
        :'btc_pair_id', :'btc_id', :'asset_id',
        0.000001, 0.001, 300, 2, 100, 1000, 5, 'ACTIVE', 1
    ),
    (
        :'usdt_pair_id', :'usdt_id', :'asset_id',
        0.9, 1.1, 300, 1, 0, 1000, 5, 'ACTIVE', 1
    );

SELECT
    infra.uuid_v7() AS usd_lease_owner,
    infra.uuid_v7() AS usd_intent_id,
    infra.uuid_v7() AS usd_invoice_id,
    infra.uuid_v7() AS usd_quote_id
\gset

SET LOCAL ROLE w2cpay_api;

SELECT
    result_status AS usd_claim_status,
    result_lease_generation AS usd_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USD-001',
    decode(repeat('51', 32), 'hex'),
    repeat('a', 64)::char(64),
    :'usd_lease_owner',
    60
)
\gset

SELECT pg_temp.assert_true(
    :'usd_claim_status' = 'CLAIMED'
    AND :'usd_claim_generation'::bigint = 1,
    'USD FIAT PaymentIntent claim failed'
);

SELECT
    result_status AS usd_create_status,
    result_replayed AS usd_create_replayed,
    result_payment_id AS usd_result_payment_id,
    result_invoice_no AS usd_result_invoice_no,
    result_invoice_status AS usd_result_invoice_status,
    result_invoice_version AS usd_result_invoice_version,
    result_base_payment_amount::text AS usd_result_base,
    result_expected_payment_amount::text AS usd_result_expected,
    result_received_payment_amount::text AS usd_result_received,
    result_confirmed_payment_amount::text AS usd_result_confirmed,
    result_chain_id AS usd_result_chain_id,
    result_token_standard AS usd_result_standard,
    result_payment_created_at AS usd_result_payment_created,
    result_invoice_created_at AS usd_result_invoice_created,
    result_expires_at AS usd_result_expires
FROM payments.create_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USD-001',
    decode(repeat('51', 32), 'hex'),
    repeat('a', 64)::char(64),
    :'usd_lease_owner',
    :'usd_claim_generation',
    :'usd_intent_id',
    'pi_01K00000000000000000000000',
    :'usd_invoice_id',
    'inv_01K00000000000000000000000',
    :'usd_quote_id',
    'q_01K00000000000000000000000',
    'USD',
    100,
    'TRON',
    'USDT',
    'FIAT priced order',
    NULL,
    NULL,
    0,
    '{"kind":"fiat-test"}'::jsonb,
    '203.0.113.10'::inet,
    :'usd_pair_id',
    1,
    1,
    'COMPOSITE',
    '[
      {"source":"provider-a","trust_domain":"domain-a","rate":"1"},
      {"source":"provider-b","trust_domain":"domain-b","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0,
    0,
    0,
    'CEILING',
    100,
    decode(repeat('61', 32), 'hex'),
    decode(repeat('62', 32), 'hex'),
    decode(repeat('63', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'usd_create_status' = 'CREATED'
    AND :'usd_create_replayed'::boolean = false
    AND :'usd_result_payment_id' =
        'pi_01K00000000000000000000000'
    AND :'usd_result_invoice_no' =
        'inv_01K00000000000000000000000'
    AND :'usd_result_invoice_status' = 'PENDING'
    AND :'usd_result_invoice_version'::bigint = 1
    AND :'usd_result_base'::numeric = 100
    AND :'usd_result_expected'::numeric = 100.0001
    AND :'usd_result_received'::numeric = 0
    AND :'usd_result_confirmed'::numeric = 0
    AND :'usd_result_chain_id' = 'mainnet'
    AND :'usd_result_standard' = 'TRC20'
    AND :'usd_result_payment_created'::timestamptz IS NOT NULL
    AND :'usd_result_invoice_created'::timestamptz IS NOT NULL
    AND :'usd_result_expires'::timestamptz
        - :'usd_result_invoice_created'::timestamptz =
        interval '900 seconds',
    'USD FIAT PaymentIntent creation projection is invalid'
);

SELECT infra.uuid_v7() AS usd_replay_owner
\gset

SELECT
    result_status AS usd_replay_status,
    result_payment_id AS usd_replay_payment_id,
    result_invoice_status AS usd_replay_invoice_status,
    result_invoice_version AS usd_replay_invoice_version,
    result_received_payment_amount::text AS usd_replay_received,
    result_checkout_token_ciphertext AS usd_replay_ciphertext
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USD-001',
    decode(repeat('51', 32), 'hex'),
    repeat('a', 64)::char(64),
    :'usd_replay_owner',
    60
)
\gset

SELECT pg_temp.assert_true(
    :'usd_replay_status' = 'REPLAYED'
    AND :'usd_replay_payment_id' =
        'pi_01K00000000000000000000000'
    AND :'usd_replay_invoice_status' = 'PENDING'
    AND :'usd_replay_invoice_version'::bigint = 1
    AND :'usd_replay_received'::numeric = 0
    AND :'usd_replay_ciphertext'::bytea =
        decode(repeat('62', 32), 'hex'),
    'completed Idempotency-Key did not replay the creation projection'
);

SELECT
    result_status AS idem_conflict_status
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USD-001',
    decode(repeat('51', 32), 'hex'),
    repeat('b', 64)::char(64),
    infra.uuid_v7(),
    60
)
\gset

SELECT pg_temp.assert_true(
    :'idem_conflict_status' = 'IDEMPOTENCY_CONFLICT',
    'same Idempotency-Key accepted a different request fingerprint'
);

SELECT
    result_status AS order_replay_status,
    result_payment_id AS order_replay_payment_id
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USD-001',
    decode(repeat('52', 32), 'hex'),
    repeat('a', 64)::char(64),
    infra.uuid_v7(),
    60
)
\gset

SELECT pg_temp.assert_true(
    :'order_replay_status' = 'REPLAYED'
    AND :'order_replay_payment_id' =
        'pi_01K00000000000000000000000',
    'same Store/order/fingerprint did not replay under a new Idempotency-Key'
);

SELECT
    result_status AS order_conflict_status
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USD-001',
    decode(repeat('53', 32), 'hex'),
    repeat('c', 64)::char(64),
    infra.uuid_v7(),
    60
)
\gset

SELECT pg_temp.assert_true(
    :'order_conflict_status' = 'EXTERNAL_ORDER_CONFLICT',
    'same Store/order accepted a different request fingerprint'
);

-- Explicit RETRYABLE transition and fencing generation takeover.
SELECT
    infra.uuid_v7() AS retry_owner_a,
    infra.uuid_v7() AS retry_owner_b
\gset

SELECT
    result_status AS retry_claim_a_status,
    result_lease_generation AS retry_generation_a
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-RETRY-001',
    decode(repeat('54', 32), 'hex'),
    repeat('d', 64)::char(64),
    :'retry_owner_a',
    60
)
\gset

SELECT
    payments.mark_payment_intent_retryable_v1(
        :'store_id',
        decode(repeat('54', 32), 'hex'),
        repeat('d', 64)::char(64),
        :'retry_owner_a',
        :'retry_generation_a',
        'RATE_PROVIDER_UNAVAILABLE'
    ) AS retry_mark_status
\gset

SELECT
    result_status AS retry_claim_b_status,
    result_lease_generation AS retry_generation_b
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-RETRY-001',
    decode(repeat('54', 32), 'hex'),
    repeat('d', 64)::char(64),
    :'retry_owner_b',
    60
)
\gset

SELECT
    payments.mark_payment_intent_retryable_v1(
        :'store_id',
        decode(repeat('54', 32), 'hex'),
        repeat('d', 64)::char(64),
        :'retry_owner_a',
        :'retry_generation_a',
        'STALE_OWNER_MUST_FAIL'
    ) AS retry_old_owner_status
\gset

SELECT pg_temp.assert_true(
    :'retry_claim_a_status' = 'CLAIMED'
    AND :'retry_mark_status' = 'RETRYABLE'
    AND :'retry_claim_b_status' = 'CLAIMED'
    AND :'retry_generation_b'::bigint =
        :'retry_generation_a'::bigint + 1
    AND :'retry_old_owner_status' = 'LOST_LEASE',
    'PaymentIntent retry fencing did not reject the stale owner'
);

-- CRYPTO pricing kind: 0.005 BTC / 0.00005 BTC per USDT = 100 USDT.
SELECT
    infra.uuid_v7() AS btc_lease_owner,
    infra.uuid_v7() AS btc_intent_id,
    infra.uuid_v7() AS btc_invoice_id,
    infra.uuid_v7() AS btc_quote_id
\gset

SELECT
    result_status AS btc_claim_status,
    result_lease_generation AS btc_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-BTC-001',
    decode(repeat('55', 32), 'hex'),
    repeat('e', 64)::char(64),
    :'btc_lease_owner',
    60
)
\gset

SELECT
    result_status AS btc_create_status,
    result_pricing_currency_code AS btc_result_currency,
    result_base_payment_amount::text AS btc_result_base,
    result_expected_payment_amount::text AS btc_result_expected
FROM payments.create_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-BTC-001',
    decode(repeat('55', 32), 'hex'),
    repeat('e', 64)::char(64),
    :'btc_lease_owner',
    :'btc_claim_generation',
    :'btc_intent_id',
    'pi_01K00000000000000000000001',
    :'btc_invoice_id',
    'inv_01K00000000000000000000001',
    :'btc_quote_id',
    'q_01K00000000000000000000001',
    'BTC',
    0.005,
    'TRON',
    'USDT',
    'CRYPTO priced order',
    NULL,
    'https://v23-pay.example.invalid/order/success',
    900,
    '{"kind":"crypto-test"}'::jsonb,
    '203.0.113.11'::inet,
    :'btc_pair_id',
    1,
    0.00005,
    'COMPOSITE',
    '[
      {"source":"provider-a","trust_domain":"domain-a","rate":"0.00005"},
      {"source":"provider-b","trust_domain":"domain-b","rate":"0.00005"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0,
    0,
    0,
    'CEILING',
    100,
    decode(repeat('64', 32), 'hex'),
    decode(repeat('65', 32), 'hex'),
    decode(repeat('66', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'btc_claim_status' = 'CLAIMED'
    AND :'btc_create_status' = 'CREATED'
    AND :'btc_result_currency' = 'BTC'
    AND :'btc_result_base'::numeric = 100
    AND :'btc_result_expected'::numeric = 100.0002,
    'BTC CRYPTO pricing did not use the generic quote path'
);

-- CRYPTO identity pricing kind: USDT/USDT = 1 still creates an auditable
-- immutable quote instead of bypassing the quote model.
SELECT
    infra.uuid_v7() AS identity_lease_owner,
    infra.uuid_v7() AS identity_intent_id,
    infra.uuid_v7() AS identity_invoice_id,
    infra.uuid_v7() AS identity_quote_id
\gset

SELECT
    result_status AS identity_claim_status,
    result_lease_generation AS identity_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USDT-001',
    decode(repeat('56', 32), 'hex'),
    repeat('f', 64)::char(64),
    :'identity_lease_owner',
    60
)
\gset

SELECT
    result_status AS identity_create_status,
    result_pricing_currency_code AS identity_result_currency,
    result_base_payment_amount::text AS identity_result_base,
    result_expected_payment_amount::text AS identity_result_expected,
    result_rate_source AS identity_result_source
FROM payments.create_payment_intent_v1(
    :'api_key_id',
    :'merchant_id',
    :'store_id',
    1,
    1,
    1,
    'ORDER-USDT-001',
    decode(repeat('56', 32), 'hex'),
    repeat('f', 64)::char(64),
    :'identity_lease_owner',
    :'identity_claim_generation',
    :'identity_intent_id',
    'pi_01K00000000000000000000002',
    :'identity_invoice_id',
    'inv_01K00000000000000000000002',
    :'identity_quote_id',
    'q_01K00000000000000000000002',
    'USDT',
    100,
    'TRON',
    'USDT',
    'Identity priced order',
    NULL,
    NULL,
    900,
    '{"kind":"identity-test"}'::jsonb,
    '203.0.113.12'::inet,
    :'usdt_pair_id',
    1,
    1,
    'IDENTITY',
    '[
      {"source":"identity","trust_domain":"internal-identity","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0,
    0,
    0,
    'CEILING',
    100,
    decode(repeat('67', 32), 'hex'),
    decode(repeat('68', 32), 'hex'),
    decode(repeat('69', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'identity_claim_status' = 'CLAIMED'
    AND :'identity_create_status' = 'CREATED'
    AND :'identity_result_currency' = 'USDT'
    AND :'identity_result_base'::numeric = 100
    AND :'identity_result_expected'::numeric = 100.0003
    AND :'identity_result_source' = 'IDENTITY',
    'USDT identity pricing did not use the generic quote path'
);

-- The three-slot policy is now full for Wallet/base=100 USDT.
SELECT
    infra.uuid_v7() AS capacity_lease_owner,
    infra.uuid_v7() AS capacity_intent_id,
    infra.uuid_v7() AS capacity_invoice_id,
    infra.uuid_v7() AS capacity_quote_id
\gset

SELECT
    result_status AS capacity_claim_status,
    result_lease_generation AS capacity_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-CAPACITY-001',
    decode(repeat('57', 32), 'hex'),
    repeat('1', 64)::char(64),
    :'capacity_lease_owner',
    60
)
\gset

SELECT
    result_status AS capacity_create_status
FROM payments.create_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-CAPACITY-001',
    decode(repeat('57', 32), 'hex'),
    repeat('1', 64)::char(64),
    :'capacity_lease_owner',
    :'capacity_claim_generation',
    :'capacity_intent_id',
    'pi_01K00000000000000000000003',
    :'capacity_invoice_id',
    'inv_01K00000000000000000000003',
    :'capacity_quote_id',
    'q_01K00000000000000000000003',
    'USDT', 100, 'TRON', 'USDT',
    'Capacity test', NULL, NULL, 900, '{}'::jsonb,
    '203.0.113.13'::inet,
    :'usdt_pair_id', 1, 1, 'IDENTITY',
    '[
      {"source":"identity","trust_domain":"internal-identity","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0, 0, 0, 'CEILING', 100,
    decode(repeat('6a', 32), 'hex'),
    decode(repeat('6b', 32), 'hex'),
    decode(repeat('6c', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'capacity_claim_status' = 'CLAIMED'
    AND :'capacity_create_status' = 'CAPACITY_UNAVAILABLE',
    'hard suffix capacity did not fail closed'
);

-- Dynamic return URLs are not trusted. NULL adopts Store.success_url; a
-- non-NULL value must be byte-for-byte equal to the stored Store URL.
SELECT
    infra.uuid_v7() AS url_lease_owner,
    infra.uuid_v7() AS url_intent_id,
    infra.uuid_v7() AS url_invoice_id,
    infra.uuid_v7() AS url_quote_id
\gset

SELECT
    result_lease_generation AS url_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-URL-001',
    decode(repeat('58', 32), 'hex'),
    repeat('2', 64)::char(64),
    :'url_lease_owner',
    60
)
\gset

SELECT
    result_status AS url_create_status
FROM payments.create_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-URL-001',
    decode(repeat('58', 32), 'hex'),
    repeat('2', 64)::char(64),
    :'url_lease_owner',
    :'url_claim_generation',
    :'url_intent_id',
    'pi_01K00000000000000000000004',
    :'url_invoice_id',
    'inv_01K00000000000000000000004',
    :'url_quote_id',
    'q_01K00000000000000000000004',
    'USDT', 50, 'TRON', 'USDT',
    'URL rejection', NULL, 'https://attacker.example/return', 900,
    '{}'::jsonb, '203.0.113.14'::inet,
    :'usdt_pair_id', 1, 1, 'IDENTITY',
    '[
      {"source":"identity","trust_domain":"internal-identity","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0, 0, 0, 'CEILING', 50,
    decode(repeat('6d', 32), 'hex'),
    decode(repeat('6e', 32), 'hex'),
    decode(repeat('6f', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'url_create_status' = 'RETURN_URL_NOT_ALLOWED',
    'untrusted dynamic return URL was accepted'
);

SELECT
    infra.uuid_v7() AS webhook_lease_owner,
    infra.uuid_v7() AS webhook_intent_id,
    infra.uuid_v7() AS webhook_invoice_id,
    infra.uuid_v7() AS webhook_quote_id
\gset

SELECT
    result_lease_generation AS webhook_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-WEBHOOK-001',
    decode(repeat('5b', 32), 'hex'),
    repeat('5', 64)::char(64),
    :'webhook_lease_owner',
    60
)
\gset

SELECT
    result_status AS webhook_create_status
FROM payments.create_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-WEBHOOK-001',
    decode(repeat('5b', 32), 'hex'),
    repeat('5', 64)::char(64),
    :'webhook_lease_owner',
    :'webhook_claim_generation',
    :'webhook_intent_id',
    'pi_01K00000000000000000000007',
    :'webhook_invoice_id',
    'inv_01K00000000000000000000007',
    :'webhook_quote_id',
    'q_01K00000000000000000000007',
    'USDT', 50, 'TRON', 'USDT',
    'Webhook rejection', 'whep_01K00000000000000000000000',
    NULL, 900, '{}'::jsonb, '203.0.113.17'::inet,
    :'usdt_pair_id', 1, 1, 'IDENTITY',
    '[
      {"source":"identity","trust_domain":"internal-identity","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0, 0, 0, 'CEILING', 50,
    decode(repeat('76', 32), 'hex'),
    decode(repeat('77', 32), 'hex'),
    decode(repeat('78', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'webhook_create_status' = 'WEBHOOK_ENDPOINT_NOT_ALLOWED',
    'unverified Webhook endpoint was silently accepted'
);

-- A trusted caller still cannot bypass pair deviation/source diversity.
SELECT
    infra.uuid_v7() AS deviation_lease_owner,
    infra.uuid_v7() AS deviation_intent_id,
    infra.uuid_v7() AS deviation_invoice_id,
    infra.uuid_v7() AS deviation_quote_id
\gset

SELECT
    result_lease_generation AS deviation_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-DEVIATION-001',
    decode(repeat('59', 32), 'hex'),
    repeat('3', 64)::char(64),
    :'deviation_lease_owner',
    60
)
\gset

SELECT
    result_status AS deviation_create_status
FROM payments.create_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-DEVIATION-001',
    decode(repeat('59', 32), 'hex'),
    repeat('3', 64)::char(64),
    :'deviation_lease_owner',
    :'deviation_claim_generation',
    :'deviation_intent_id',
    'pi_01K00000000000000000000005',
    :'deviation_invoice_id',
    'inv_01K00000000000000000000005',
    :'deviation_quote_id',
    'q_01K00000000000000000000005',
    'USD', 50, 'TRON', 'USDT',
    'Deviation rejection', NULL, NULL, 900,
    '{}'::jsonb, '203.0.113.15'::inet,
    :'usd_pair_id', 1, 1, 'COMPOSITE',
    '[
      {"source":"provider-a","trust_domain":"domain-a","rate":"0.5"},
      {"source":"provider-b","trust_domain":"domain-b","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0, 0, 0, 'CEILING', 50,
    decode(repeat('70', 32), 'hex'),
    decode(repeat('71', 32), 'hex'),
    decode(repeat('72', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'deviation_create_status' = 'QUOTE_INVALID',
    'out-of-policy source deviation was accepted'
);

-- Schema permits legacy NULL daily_limit, but payment admission is explicitly
-- fail-closed until a real Wallet limit policy is configured.
RESET ROLE;
UPDATE wallet.wallets
SET daily_limit = NULL
WHERE id = :'wallet_id';
SET LOCAL ROLE w2cpay_api;

SELECT
    infra.uuid_v7() AS no_limit_lease_owner,
    infra.uuid_v7() AS no_limit_intent_id,
    infra.uuid_v7() AS no_limit_invoice_id,
    infra.uuid_v7() AS no_limit_quote_id
\gset

SELECT
    result_lease_generation AS no_limit_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-NO-LIMIT-001',
    decode(repeat('5a', 32), 'hex'),
    repeat('4', 64)::char(64),
    :'no_limit_lease_owner',
    60
)
\gset

SELECT
    result_status AS no_limit_create_status
FROM payments.create_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'ORDER-NO-LIMIT-001',
    decode(repeat('5a', 32), 'hex'),
    repeat('4', 64)::char(64),
    :'no_limit_lease_owner',
    :'no_limit_claim_generation',
    :'no_limit_intent_id',
    'pi_01K00000000000000000000006',
    :'no_limit_invoice_id',
    'inv_01K00000000000000000000006',
    :'no_limit_quote_id',
    'q_01K00000000000000000000006',
    'USDT', 50, 'TRON', 'USDT',
    'No daily limit rejection', NULL, NULL, 900,
    '{}'::jsonb, '203.0.113.16'::inet,
    :'usdt_pair_id', 1, 1, 'IDENTITY',
    '[
      {"source":"identity","trust_domain":"internal-identity","rate":"1"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '120 seconds',
    statement_timestamp() + interval '60 seconds',
    0, 0, 0, 'CEILING', 50,
    decode(repeat('73', 32), 'hex'),
    decode(repeat('74', 32), 'hex'),
    decode(repeat('75', 12), 'hex'),
    1
)
\gset

SELECT pg_temp.assert_true(
    :'no_limit_create_status' = 'CAPACITY_UNAVAILABLE',
    'NULL Wallet daily_limit did not fail closed'
);

RESET ROLE;

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 1
        FROM payments.payment_intents
        WHERE id = :'usd_intent_id'
          AND pricing_currency_code = 'USD'
          AND pricing_amount = 100
          AND return_url =
              'https://v23-pay.example.invalid/order/success'
    )
    AND (
        SELECT count(*) = 1
        FROM payments.invoices
        WHERE id = :'usd_invoice_id'
          AND expected_amount_atomic = 100000100
          AND token_contract =
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    )
    AND (
        SELECT count(*) = 1
        FROM payments.invoice_status_history
        WHERE invoice_id = :'usd_invoice_id'
          AND to_status = 'PENDING'
          AND invoice_version = 1
    )
    AND (
        SELECT count(*) = 1
        FROM infra.outbox_events
        WHERE aggregate_id = :'usd_invoice_id'
          AND event_type = 'payment.created'
    )
    AND (
        SELECT count(*) = 1
        FROM payments.idempotency_records
        WHERE store_id = :'store_id'
          AND payment_external_order_id = 'ORDER-USD-001'
          AND idempotency_key_hash =
              decode(repeat('51', 32), 'hex')
          AND state = 'COMPLETED'
          AND response_headers_subset =
              '{"mode":"RESOURCE_RECONSTRUCT_V1"}'::jsonb
          AND response_body_ciphertext =
              decode(repeat('62', 32), 'hex')
          AND response_digest = decode(repeat('61', 32), 'hex')
    ),
    'USD PaymentIntent aggregate was not atomically completed'
);

SELECT pg_temp.assert_true(
    (
        SELECT array_agg(
            expected_amount_atomic ORDER BY expected_amount_atomic
        ) = ARRAY[
            100000100::numeric,
            100000200::numeric,
            100000300::numeric
        ]
        FROM payments.invoice_amount_reservations
        WHERE wallet_id = :'wallet_id'
          AND released_at IS NULL
    )
    AND (
        SELECT active_reservation_count = 3
           AND next_cursor = 0
        FROM payments.amount_allocation_buckets
        WHERE wallet_id = :'wallet_id'
          AND base_amount_atomic = 100000000
    )
    AND (
        SELECT reserved_amount_atomic = 300000000
           AND invoice_count = 3
        FROM wallet.wallet_daily_counters
        WHERE wallet_id = :'wallet_id'
          AND business_date = statement_timestamp()::date
    )
    AND (
        SELECT current_pending_count = 3
           AND assignment_sequence = 3
        FROM wallet.wallets
        WHERE id = :'wallet_id'
    ),
    'suffix allocation or Wallet counters are inconsistent'
);

ROLLBACK;

-- Runtime proof that catalog denials are effective, including encrypted
-- Checkout material and idempotency evidence.
SET ROLE w2cpay_api;

DO $api_direct_core_denial$
DECLARE
    v_denied boolean;
    v_sql text;
BEGIN
    FOREACH v_sql IN ARRAY ARRAY[
        'SELECT count(*) FROM payments.payment_intents',
        'SELECT checkout_token_ciphertext FROM payments.invoices LIMIT 1',
        'SELECT response_body_ciphertext FROM payments.idempotency_records LIMIT 1',
        'INSERT INTO payments.idempotency_records DEFAULT VALUES',
        'UPDATE wallet.wallets SET current_pending_count = 0'
    ]
    LOOP
        v_denied := false;
        BEGIN
            EXECUTE v_sql;
        EXCEPTION
            WHEN insufficient_privilege THEN
                v_denied := true;
        END;
        PERFORM pg_temp.assert_true(
            v_denied,
            'API direct core access unexpectedly succeeded: ' || v_sql
        );
    END LOOP;
END
$api_direct_core_denial$;

RESET ROLE;

-- Supported rollback is intentionally refused once v22 receipt evidence
-- exists. This test has rolled all fixtures back, so the exact executable
-- boundary can be removed and restored without deleting evidence.
\ir ../../migrations/000022_payment_intents.down.sql

DO $down_boundary$
DECLARE
    v_signature text;
BEGIN
    IF current_user <> session_user THEN
        RAISE EXCEPTION
            'v22 down leaked role % for session %',
            current_user,
            session_user;
    END IF;

    FOREACH v_signature IN ARRAY ARRAY[
        'payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,integer)',
        'payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)',
        'payments.mark_payment_intent_retryable_v1(uuid,bytea,character,uuid,bigint,character varying)'
    ]
    LOOP
        IF to_regprocedure(v_signature) IS NOT NULL THEN
            RAISE EXCEPTION 'down retained v23 function %', v_signature;
        END IF;
    END LOOP;

    IF to_regclass('payments.store_amount_suffix_policies') IS NOT NULL
       OR to_regclass('wallet.wallet_daily_counters') IS NOT NULL
       OR EXISTS (
           SELECT 1
           FROM information_schema.columns AS column_row
           WHERE column_row.table_schema = 'payments'
             AND column_row.table_name = 'idempotency_records'
             AND column_row.column_name = 'payment_external_order_id'
       )
       OR has_table_privilege(
           'w2cpay_api', 'payments.payment_intents', 'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'payments.invoices', 'SELECT'
       )
       OR NOT has_table_privilege(
           'w2cpay_state_owner', 'payments.invoices', 'SELECT'
       )
       OR to_regprocedure(
           'payments.cancel_unfunded_invoice(uuid,bigint,uuid,text)'
       ) IS NULL
       OR to_regprocedure(
           'auth.consume_api_hmac_nonce(uuid,uuid,uuid,bigint,bigint,bigint,character varying,inet,bigint,character varying,bytea)'
       ) IS NULL
    THEN
        RAISE EXCEPTION 'v23 down weakened or damaged an earlier boundary';
    END IF;
END
$down_boundary$;

\ir ../../migrations/000022_payment_intents.up.sql

DO $up_round_trip$
DECLARE
    v_claim regprocedure :=
        'payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,integer)'::regprocedure;
    v_create regprocedure :=
        'payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
BEGIN
    IF current_user <> session_user
       OR to_regclass('payments.store_amount_suffix_policies') IS NULL
       OR to_regclass('wallet.wallet_daily_counters') IS NULL
       OR NOT has_function_privilege(
           'w2cpay_api', v_claim, 'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_api', v_create, 'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_api', 'payments.payment_intents', 'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'payments.invoices', 'SELECT'
       )
    THEN
        RAISE EXCEPTION 'v22 down/up round trip did not restore safely';
    END IF;
END
$up_round_trip$;
