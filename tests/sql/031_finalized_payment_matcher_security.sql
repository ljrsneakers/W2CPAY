\set ON_ERROR_STOP on

-- Destructive V28 Matcher regression.  Run only on a disposable, otherwise
-- empty PostgreSQL 16 database migrated through V28.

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

DO $create_matcher_test_login$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_matcher_test_login'
    ) THEN
        RAISE EXCEPTION
            'SQL031 requires a clean disposable Matcher test role';
    END IF;
    CREATE ROLE w2cpay_matcher_test_login
        LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
        NOREPLICATION NOBYPASSRLS;
END
$create_matcher_test_login$;

GRANT w2cpay_matcher TO w2cpay_matcher_test_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

SELECT pg_temp.assert_true(
    pg_catalog.pg_has_role(
        'w2cpay_matcher_test_login',
        'w2cpay_matcher',
        'USAGE'
    )
    AND NOT pg_catalog.pg_has_role(
        'w2cpay_matcher_test_login',
        'w2cpay_watcher',
        'USAGE'
    ),
    'test LOGIN does not inherit exactly the Matcher capability'
);

-- The discovery Watcher cannot evaluate finality or invoke either Matcher
-- state transition.
SET SESSION AUTHORIZATION w2cpay_watcher;
\set ON_ERROR_STOP off
SELECT * FROM chain.process_pending_finality_for_matcher_v1(1);
\set watcher_finality_state :SQLSTATE
SELECT * FROM payments.process_finalized_tron_exact_matches_v1(1);
\set watcher_match_state :SQLSTATE
\set ON_ERROR_STOP on
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'watcher_finality_state' = '42501'
    AND :'watcher_match_state' = '42501',
    'Watcher could invoke a Matcher-only wrapper'
);

-- Bounded arguments are database-enforced.
SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
\set ON_ERROR_STOP off
SELECT * FROM chain.process_pending_finality_for_matcher_v1(0);
\set zero_limit_state :SQLSTATE
SELECT * FROM payments.process_finalized_tron_exact_matches_v1(101);
\set high_limit_state :SQLSTATE
\set ON_ERROR_STOP on
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'zero_limit_state' = '22023'
    AND :'high_limit_state' = '22023',
    'Matcher wrapper accepted an unbounded limit'
);

-- Post-lock evidence snapshots are safe only under READ COMMITTED.
BEGIN ISOLATION LEVEL REPEATABLE READ;
SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
\set ON_ERROR_STOP off
SELECT * FROM chain.process_pending_finality_for_matcher_v1(1);
\set rr_finality_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK;
RESET SESSION AUTHORIZATION;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
\set ON_ERROR_STOP off
SELECT * FROM payments.process_finalized_tron_exact_matches_v1(1);
\set rr_match_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'rr_finality_state' = '25001'
    AND :'rr_match_state' = '25001',
    'Matcher did not reject a stale REPEATABLE READ snapshot'
);

-- An empty queue is a valid idempotent no-op and exposes only aggregate
-- counts in the fixed Go adapter order.
SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
SELECT *
FROM chain.process_pending_finality_for_matcher_v1(10)
\gset empty_finality_
SELECT *
FROM payments.process_finalized_tron_exact_matches_v1(10)
\gset empty_match_
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'empty_finality_evaluated'::bigint = 0
    AND :'empty_finality_satisfied'::bigint = 0
    AND :'empty_finality_pending'::bigint = 0
    AND :'empty_finality_conflict'::bigint = 0
    AND :'empty_match_scanned'::bigint = 0
    AND :'empty_match_matched'::bigint = 0
    AND :'empty_match_skipped'::bigint = 0,
    'empty Matcher batches were not idempotent no-ops'
);

-- Runtime Matcher sessions cannot forge any underlying fact.
SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
\set ON_ERROR_STOP off
SELECT count(*) FROM chain.blockchain_transactions;
\set matcher_table_state :SQLSTATE
INSERT INTO payments.payment_allocations (
    invoice_id, blockchain_transaction_id,
    allocated_amount_atomic, match_method, status
) VALUES (
    gen_random_uuid(), gen_random_uuid(),
    1, 'EXACT_AMOUNT', 'CONFIRMED'
);
\set matcher_insert_state :SQLSTATE
\set ON_ERROR_STOP on
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'matcher_table_state' = '42501'
    AND :'matcher_insert_state' = '42501',
    'Matcher retained direct relation access'
);

-- The dynamic exact-payment fixture and negative money-truth cases follow.

BEGIN;
SET LOCAL session_replication_role = replica;

INSERT INTO pricing.currencies (
    id, code, kind, name, symbol,
    display_decimals, calculation_decimals, status
) VALUES
(
    '28000000-0000-7000-8000-000000000001',
    'USD', 'FIAT', 'US Dollar', '$', 2, 8, 'ACTIVE'
),
(
    '28000000-0000-7000-8000-000000000002',
    'USDT', 'CRYPTO', 'Tether USD', 'USDT', 6, 18, 'ACTIVE'
),
(
    '28000000-0000-7000-8000-000000000003',
    'BTC', 'CRYPTO', 'Bitcoin pricing unit', 'BTC', 8, 18, 'ACTIVE'
);

INSERT INTO chain.chain_assets (
    id, currency_id, network, chain_id, asset_code, token_standard,
    contract_address, contract_address_canonical, decimals,
    finality_policy, status, config_version
) VALUES (
    '28000000-0000-7000-8000-000000000004',
    '28000000-0000-7000-8000-000000000002',
    'TRON', 'mainnet', 'USDT', 'TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex'),
    6, 'SOLIDIFIED', 'ACTIVE', 1
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps
) VALUES (
    '28000000-0000-7000-8000-000000000005',
    'm_v28_matcher', 'V28 Matcher Merchant', 'ACTIVE', 'UTC',
    '28000000-0000-7000-8000-000000000001', 0
);

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id, matching_mode,
    invoice_ttl_seconds, late_payment_window_seconds
) VALUES (
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000005',
    's_v28_matcher', 'V28 Matcher Store', 'v28-matcher.example',
    'ACTIVE', '28000000-0000-7000-8000-000000000001',
    'SHARED_EXACT', 900, 86400
);

INSERT INTO wallet.wallets (
    id, merchant_id, chain_asset_id, network, asset,
    address, address_canonical, priority, status, health_status,
    ownership_status, ownership_verified_at, ownership_method,
    compliance_status, compliance_checked_at, compliance_valid_until,
    daily_limit, minimum_amount, maximum_amount,
    max_pending_count, current_pending_count, version
) VALUES (
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000004',
    'TRON', 'USDT',
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    100, 'ACTIVE', 'HEALTHY',
    'VERIFIED', statement_timestamp() - interval '1 day', 'SIGNATURE',
    'CLEAR', date_trunc('milliseconds', statement_timestamp() - interval '1 minute'),
    date_trunc('milliseconds', statement_timestamp() + interval '1 hour'),
    1000000, 0.000001, 1000000, 100, 3, 1
);

INSERT INTO wallet.wallet_compliance_checks (
    id, wallet_id, check_type, result, provider, trust_domain,
    block_number, block_hash, evidence_hash,
    checked_at, valid_until, created_at
) VALUES (
    '28000000-0000-7000-8000-000000000012',
    '28000000-0000-7000-8000-000000000011',
    'TETHER_BLACKLIST', 'CLEAR',
    'v28-compliance', 'compliance.example',
    1000, '00000000000003e8' || repeat('c', 48),
    decode(repeat('ca', 32), 'hex'),
    date_trunc('milliseconds', statement_timestamp() - interval '1 minute'),
    date_trunc('milliseconds', statement_timestamp() + interval '1 hour'),
    date_trunc('milliseconds', statement_timestamp() - interval '30 seconds')
);

UPDATE wallet.wallets AS wallet_state
SET compliance_checked_at = compliance.checked_at,
    compliance_valid_until = compliance.valid_until
FROM wallet.wallet_compliance_checks AS compliance
WHERE wallet_state.id =
      '28000000-0000-7000-8000-000000000011'
  AND compliance.id =
      '28000000-0000-7000-8000-000000000012';

INSERT INTO wallet.store_wallets (store_id, wallet_id, status)
VALUES (
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    'ACTIVE'
);

INSERT INTO pricing.exchange_rate_pairs (
    id, pricing_currency_id, payment_chain_asset_id,
    min_rate, max_rate, max_quote_age_seconds, min_source_count,
    max_source_deviation_bps, max_total_markup_bps,
    quote_commit_margin_seconds, status, config_version
) VALUES
(
    '28000000-0000-7000-8000-000000000301',
    '28000000-0000-7000-8000-000000000001',
    '28000000-0000-7000-8000-000000000004',
    0.5, 2, 3600, 1, 100, 1000, 10, 'ACTIVE', 1
),
(
    '28000000-0000-7000-8000-000000000302',
    '28000000-0000-7000-8000-000000000003',
    '28000000-0000-7000-8000-000000000004',
    0.000001, 1, 3600, 1, 100, 1000, 10, 'ACTIVE', 1
),
(
    '28000000-0000-7000-8000-000000000303',
    '28000000-0000-7000-8000-000000000002',
    '28000000-0000-7000-8000-000000000004',
    0.5, 2, 3600, 1, 100, 1000, 10, 'ACTIVE', 1
);

INSERT INTO pricing.exchange_rate_quotes (
    id, quote_no, pricing_currency_id, rate_pair_id,
    pair_config_version, payment_chain_asset_id, rate,
    source_name, source_rates, min_rate_snapshot, max_rate_snapshot,
    source_observed_at, source_valid_until,
    quoted_pricing_amount, calculated_payment_amount,
    expires_at, consumed_at, created_at
) VALUES
(
    '28000000-0000-7000-8000-000000000401',
    'quote_v28_usd',
    '28000000-0000-7000-8000-000000000001',
    '28000000-0000-7000-8000-000000000301',
    1, '28000000-0000-7000-8000-000000000004',
    1, 'fixture', '[]', 0.5, 2,
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() + interval '1 hour',
    100, 100, statement_timestamp() + interval '30 minutes',
    statement_timestamp(), statement_timestamp()
),
(
    '28000000-0000-7000-8000-000000000402',
    'quote_v28_btc',
    '28000000-0000-7000-8000-000000000003',
    '28000000-0000-7000-8000-000000000302',
    1, '28000000-0000-7000-8000-000000000004',
    0.00001, 'fixture', '[]', 0.000001, 1,
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() + interval '1 hour',
    0.002, 200, statement_timestamp() + interval '30 minutes',
    statement_timestamp(), statement_timestamp()
),
(
    '28000000-0000-7000-8000-000000000403',
    'quote_v28_usdt',
    '28000000-0000-7000-8000-000000000002',
    '28000000-0000-7000-8000-000000000303',
    1, '28000000-0000-7000-8000-000000000004',
    1, 'fixture', '[]', 0.5, 2,
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() + interval '1 hour',
    300, 300, statement_timestamp() + interval '30 minutes',
    statement_timestamp(), statement_timestamp()
);

INSERT INTO payments.payment_intents (
    id, payment_id, merchant_id, store_id, external_order_id,
    pricing_currency_id, pricing_currency_code, pricing_amount,
    current_invoice_id, invoice_attempt_count, request_fingerprint
) VALUES
(
    '28000000-0000-7000-8000-000000000501',
    'pi_v28_usd',
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000006',
    'ORDER-V28-USD',
    '28000000-0000-7000-8000-000000000001',
    'USD', 100,
    '28000000-0000-7000-8000-000000000601', 1,
    repeat('a', 64)
),
(
    '28000000-0000-7000-8000-000000000502',
    'pi_v28_btc',
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000006',
    'ORDER-V28-BTC',
    '28000000-0000-7000-8000-000000000003',
    'BTC', 0.002,
    '28000000-0000-7000-8000-000000000602', 1,
    repeat('b', 64)
),
(
    '28000000-0000-7000-8000-000000000503',
    'pi_v28_usdt',
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000006',
    'ORDER-V28-USDT',
    '28000000-0000-7000-8000-000000000002',
    'USDT', 300,
    '28000000-0000-7000-8000-000000000603', 1,
    repeat('c', 64)
);

INSERT INTO payments.invoices (
    id, invoice_no, payment_intent_id, attempt_no,
    merchant_id, store_id, wallet_id, chain_asset_id,
    network, asset, token_contract, asset_decimals,
    base_payment_amount, expected_payment_amount,
    base_amount_atomic, expected_amount_atomic,
    payment_address, payment_address_canonical,
    exchange_rate_quote_id, exchange_rate, rate_source,
    quote_valid_until_at_creation,
    checkout_token_hash, checkout_token_ciphertext,
    checkout_token_nonce, checkout_token_key_version,
    created_at, expires_at, matching_until, reuse_after
) VALUES
(
    '28000000-0000-7000-8000-000000000601',
    'inv_v28_usd',
    '28000000-0000-7000-8000-000000000501', 1,
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    'TRON', 'USDT', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 6,
    100, 100.000001, 100000000, 100000001,
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    '28000000-0000-7000-8000-000000000401',
    1, 'fixture', statement_timestamp() + interval '30 minutes',
    decode(repeat('01', 32), 'hex'), decode(repeat('11', 16), 'hex'),
    decode(repeat('21', 12), 'hex'), 1,
    date_trunc('milliseconds', statement_timestamp() - interval '10 minutes'),
    date_trunc('milliseconds', statement_timestamp() + interval '10 minutes'),
    date_trunc('milliseconds', statement_timestamp() + interval '1 day'),
    date_trunc('milliseconds', statement_timestamp() + interval '2 days')
),
(
    '28000000-0000-7000-8000-000000000602',
    'inv_v28_btc',
    '28000000-0000-7000-8000-000000000502', 1,
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    'TRON', 'USDT', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 6,
    200, 200.000002, 200000000, 200000002,
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    '28000000-0000-7000-8000-000000000402',
    0.00001, 'fixture', statement_timestamp() + interval '30 minutes',
    decode(repeat('02', 32), 'hex'), decode(repeat('12', 16), 'hex'),
    decode(repeat('22', 12), 'hex'), 1,
    date_trunc('milliseconds', statement_timestamp() - interval '10 minutes'),
    date_trunc('milliseconds', statement_timestamp() + interval '10 minutes'),
    date_trunc('milliseconds', statement_timestamp() + interval '1 day'),
    date_trunc('milliseconds', statement_timestamp() + interval '2 days')
),
(
    '28000000-0000-7000-8000-000000000603',
    'inv_v28_usdt',
    '28000000-0000-7000-8000-000000000503', 1,
    '28000000-0000-7000-8000-000000000005',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    'TRON', 'USDT', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 6,
    300, 300.000003, 300000000, 300000003,
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    '28000000-0000-7000-8000-000000000403',
    1, 'fixture', statement_timestamp() + interval '30 minutes',
    decode(repeat('03', 32), 'hex'), decode(repeat('13', 16), 'hex'),
    decode(repeat('23', 12), 'hex'), 1,
    date_trunc('milliseconds', statement_timestamp() - interval '10 minutes'),
    date_trunc('milliseconds', statement_timestamp() + interval '10 minutes'),
    date_trunc('milliseconds', statement_timestamp() + interval '1 day'),
    date_trunc('milliseconds', statement_timestamp() + interval '2 days')
);

INSERT INTO payments.amount_allocation_buckets (
    id, store_id, wallet_id, chain_asset_id,
    base_amount_atomic, suffix_config_version,
    suffix_min_atomic, suffix_max_atomic, suffix_step_atomic,
    theoretical_capacity, soft_limit, hard_limit,
    active_reservation_count, next_cursor, version
) VALUES
(
    '28000000-0000-7000-8000-000000000611',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    100000000, 1, 1, 9999, 1, 9999, 8000, 9000, 1, 1, 1
),
(
    '28000000-0000-7000-8000-000000000612',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    200000000, 1, 1, 9999, 1, 9999, 8000, 9000, 1, 2, 1
),
(
    '28000000-0000-7000-8000-000000000613',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    300000000, 1, 1, 9999, 1, 9999, 8000, 9000, 1, 3, 1
);

INSERT INTO payments.invoice_amount_reservations (
    id, invoice_id, store_id, wallet_id, chain_asset_id,
    base_amount_atomic, expected_amount_atomic, base_bucket_id,
    suffix_config_version, suffix_units, suffix_scale,
    reserved_at, expires_at, reuse_after
) VALUES
(
    '28000000-0000-7000-8000-000000000621',
    '28000000-0000-7000-8000-000000000601',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    100000000, 100000001,
    '28000000-0000-7000-8000-000000000611',
    1, 1, 6,
    statement_timestamp() - interval '10 minutes',
    statement_timestamp() + interval '10 minutes',
    statement_timestamp() + interval '2 days'
),
(
    '28000000-0000-7000-8000-000000000622',
    '28000000-0000-7000-8000-000000000602',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    200000000, 200000002,
    '28000000-0000-7000-8000-000000000612',
    1, 2, 6,
    statement_timestamp() - interval '10 minutes',
    statement_timestamp() + interval '10 minutes',
    statement_timestamp() + interval '2 days'
),
(
    '28000000-0000-7000-8000-000000000623',
    '28000000-0000-7000-8000-000000000603',
    '28000000-0000-7000-8000-000000000006',
    '28000000-0000-7000-8000-000000000011',
    '28000000-0000-7000-8000-000000000004',
    300000000, 300000003,
    '28000000-0000-7000-8000-000000000613',
    1, 3, 6,
    statement_timestamp() - interval '10 minutes',
    statement_timestamp() + interval '10 minutes',
    statement_timestamp() + interval '2 days'
);

INSERT INTO chain.chain_provider_groups (
    id, group_code, network, chain_id, operator_key, operator_name,
    trust_domain, assurance_type, expected_network_identity,
    status, config_version
) VALUES
(
    '28000000-0000-7000-8000-000000000101',
    'MATCH_A', 'TRON', 'mainnet', 'match-a', 'Matcher source A',
    'match-a.example', 'EXTERNAL_OPERATOR',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE', 1
),
(
    '28000000-0000-7000-8000-000000000102',
    'MATCH_B', 'TRON', 'mainnet', 'match-b', 'Matcher source B',
    'match-b.example', 'SELF_HOSTED',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE', 1
);

INSERT INTO chain.chain_providers (
    id, provider_group_id, provider_code, display_name,
    provider_type, purpose, priority, status, config_version
) VALUES
(
    '28000000-0000-7000-8000-000000000111',
    '28000000-0000-7000-8000-000000000101',
    'MATCH_A_BOTH', 'Matcher provider A',
    'TRONGRID', 'BOTH', 500, 'ACTIVE', 1
),
(
    '28000000-0000-7000-8000-000000000112',
    '28000000-0000-7000-8000-000000000102',
    'MATCH_B_BOTH', 'Matcher provider B',
    'TRON_SOLIDITY_NODE', 'BOTH', 500, 'ACTIVE', 1
);

INSERT INTO chain.chain_provider_endpoints (
    id, provider_id, endpoint_code, host, port, base_path,
    auth_scheme, priority, connect_timeout_ms, request_timeout_ms,
    max_response_bytes, max_redirects, status, config_version
) VALUES
(
    '28000000-0000-7000-8000-000000000121',
    '28000000-0000-7000-8000-000000000111',
    'PRIMARY', 'match-a-rpc.example', 443, '/', 'NONE',
    100, 1000, 5000, 1048576, 0, 'ACTIVE', 1
),
(
    '28000000-0000-7000-8000-000000000122',
    '28000000-0000-7000-8000-000000000112',
    'PRIMARY', 'match-b-rpc.example', 443, '/', 'NONE',
    100, 1000, 5000, 1048576, 0, 'ACTIVE', 1
);

INSERT INTO chain.chain_finality_policies (
    chain_asset_id, policy_version, required_independent_groups,
    attestation_max_age_seconds, max_future_skew_seconds,
    not_found_solidified_margin_blocks, recheck_interval_seconds,
    failure_threshold, base_backoff_seconds, max_backoff_seconds,
    status
) VALUES (
    '28000000-0000-7000-8000-000000000004',
    1, 2, 3600, 30, 0, 5, 3, 5, 300, 'ACTIVE'
);

INSERT INTO chain.chain_discovery_cohorts (
    id, chain_asset_id, scanner_name,
    source_a_provider_group_id,
    source_a_provider_group_config_version,
    source_b_provider_group_id,
    source_b_provider_group_config_version,
    independence_evidence_sha256,
    independence_checked_at, independence_valid_until,
    status, config_version
) VALUES (
    '28000000-0000-7000-8000-000000000201',
    '28000000-0000-7000-8000-000000000004',
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '28000000-0000-7000-8000-000000000101', 1,
    '28000000-0000-7000-8000-000000000102', 1,
    decode(repeat('ab', 32), 'hex'),
    statement_timestamp() - interval '1 day',
    statement_timestamp() + interval '30 days',
    'ACTIVE', 1
);

INSERT INTO chain.chain_scan_cursors (
    id, chain_asset_id, scanner_name, start_block_number,
    next_block_number, rewind_blocks, max_batch_blocks,
    discovery_cohort_id, discovery_cohort_config_version
) VALUES (
    '28000000-0000-7000-8000-000000000202',
    '28000000-0000-7000-8000-000000000004',
    'TRON_USDT_DUAL_RECEIPTS_V2',
    1001, 1004, 3, 10,
    '28000000-0000-7000-8000-000000000201', 1
);

INSERT INTO chain.chain_dual_discovery_batches (
    batch_id, cursor_id, chain_asset_id, lease_generation,
    discovery_cohort_id, discovery_cohort_config_version,
    independence_evidence_sha256,
    independence_checked_at, independence_valid_until,
    network_identity,
    scan_from_block, scan_through_block, manifest_block_count,
    source_a_provider_group_id,
    source_a_provider_group_config_version,
    source_a_operator_key_snapshot,
    source_a_trust_domain_snapshot,
    source_a_provider_id, source_a_provider_config_version,
    source_a_endpoint_id, source_a_endpoint_config_version,
    source_a_endpoint_authority_snapshot,
    source_a_latest_block, source_a_latest_block_hash,
    source_a_solidified_block, source_a_solidified_block_hash,
    source_a_event_count,
    source_a_observation_fingerprint_sha256,
    source_b_provider_group_id,
    source_b_provider_group_config_version,
    source_b_operator_key_snapshot,
    source_b_trust_domain_snapshot,
    source_b_provider_id, source_b_provider_config_version,
    source_b_endpoint_id, source_b_endpoint_config_version,
    source_b_endpoint_authority_snapshot,
    source_b_latest_block, source_b_latest_block_hash,
    source_b_solidified_block, source_b_solidified_block_hash,
    source_b_event_count,
    source_b_observation_fingerprint_sha256,
    union_event_count, shared_event_count,
    source_a_only_event_count, source_b_only_event_count,
    diverged_block_count, inserted_transaction_count,
    replayed_transaction_count, initialized_probe_count,
    outcome_status, comparison_status,
    committed_next_block_number,
    replay_scope_fingerprint_sha256,
    comparison_fingerprint_sha256,
    batch_fingerprint_sha256, recorded_at
) VALUES (
    '28000000-0000-7000-8000-000000000203',
    '28000000-0000-7000-8000-000000000202',
    '28000000-0000-7000-8000-000000000004',
    1,
    '28000000-0000-7000-8000-000000000201', 1,
    decode(repeat('ab', 32), 'hex'),
    statement_timestamp() - interval '1 day',
    statement_timestamp() + interval '30 days',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    1001, 1003, 3,
    '28000000-0000-7000-8000-000000000101', 1,
    'match-a', 'match-a.example',
    '28000000-0000-7000-8000-000000000111', 1,
    '28000000-0000-7000-8000-000000000121', 1,
    'match-a-rpc.example:443',
    1100, '000000000000044c' || repeat('a', 48),
    1050, '000000000000041a' || repeat('b', 48),
    4, decode(repeat('a1', 32), 'hex'),
    '28000000-0000-7000-8000-000000000102', 1,
    'match-b', 'match-b.example',
    '28000000-0000-7000-8000-000000000112', 1,
    '28000000-0000-7000-8000-000000000122', 1,
    'match-b-rpc.example:443',
    1100, '000000000000044c' || repeat('a', 48),
    1050, '000000000000041a' || repeat('b', 48),
    4, decode(repeat('b1', 32), 'hex'),
    4, 4, 0, 0, 0, 4, 0, 8,
    'COMMITTED', 'AGREED', 1004,
    decode(repeat('c1', 32), 'hex'),
    decode(repeat('d1', 32), 'hex'),
    decode(repeat('e1', 32), 'hex'),
    statement_timestamp() - interval '2 minutes'
);

CREATE TEMPORARY TABLE v28_match_facts (
    transaction_id uuid PRIMARY KEY,
    decision_id uuid NOT NULL,
    txid varchar(64) NOT NULL,
    event_index integer NOT NULL,
    block_number bigint NOT NULL,
    block_hash varchar(64) NOT NULL,
    amount_atomic numeric(78,0) NOT NULL,
    block_timestamp timestamptz NOT NULL,
    event_fingerprint_sha256 bytea NOT NULL
) ON COMMIT DROP;

INSERT INTO v28_match_facts (
    transaction_id, decision_id, txid, event_index,
    block_number, block_hash, amount_atomic, block_timestamp,
    event_fingerprint_sha256
)
SELECT
    fixture.transaction_id,
    fixture.decision_id,
    fixture.txid,
    0,
    fixture.block_number,
    fixture.block_hash,
    fixture.amount_atomic,
    date_trunc(
        'milliseconds',
        statement_timestamp() - interval '5 minutes'
    ),
    chain.compute_tron_usdt_transfer_event_fingerprint_v1(
        fixture.txid,
        0,
        fixture.block_number,
        fixture.block_hash,
        date_trunc(
            'milliseconds',
            statement_timestamp() - interval '5 minutes'
        ),
        decode(
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
            'hex'
        ),
        decode('41' || repeat('aa', 20), 'hex'),
        decode('41' || repeat('11', 20), 'hex'),
        fixture.amount_atomic
    )
FROM (
    VALUES
    (
        '28000000-0000-7000-8000-000000000701'::uuid,
        '28000000-0000-7000-8000-000000000801'::uuid,
        repeat('1', 64)::varchar,
        1001::bigint,
        ('00000000000003e9' || repeat('a', 48))::varchar,
        100000001::numeric
    ),
    (
        '28000000-0000-7000-8000-000000000702'::uuid,
        '28000000-0000-7000-8000-000000000802'::uuid,
        repeat('2', 64)::varchar,
        1002::bigint,
        ('00000000000003ea' || repeat('a', 48))::varchar,
        200000002::numeric
    ),
    (
        '28000000-0000-7000-8000-000000000703'::uuid,
        '28000000-0000-7000-8000-000000000803'::uuid,
        repeat('3', 64)::varchar,
        1003::bigint,
        ('00000000000003eb' || repeat('a', 48))::varchar,
        300000003::numeric
    )
) AS fixture(
    transaction_id, decision_id, txid, block_number,
    block_hash, amount_atomic
);

INSERT INTO chain.blockchain_transactions (
    id, network, chain_asset_id, txid, event_index,
    block_number, block_hash, token_contract,
    from_address, to_address,
    from_address_canonical, to_address_canonical,
    amount, amount_atomic, transaction_status,
    confirmation_status, finality_status, match_status,
    block_timestamp, raw_payload, first_seen_at,
    confirmed_at, created_at, finality_decision_id,
    discovery_contract_version,
    discovery_provider_group_id,
    discovery_provider_group_config_version,
    discovery_provider_id, discovery_provider_config_version,
    discovery_endpoint_id, discovery_endpoint_config_version,
    discovery_event_fingerprint_sha256,
    raw_response_digest_sha256, last_seen_at
)
SELECT
    fact.transaction_id,
    'TRON',
    '28000000-0000-7000-8000-000000000004',
    fact.txid,
    fact.event_index,
    fact.block_number,
    fact.block_hash,
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    'TFromMatcherFixture',
    'T111111111111111111111111111111111',
    decode('41' || repeat('aa', 20), 'hex'),
    decode('41' || repeat('11', 20), 'hex'),
    fact.amount_atomic / 1000000,
    fact.amount_atomic,
    'SUCCESS', 'CONFIRMED', 'SATISFIED', 'UNMATCHED',
    fact.block_timestamp,
    '{}'::jsonb,
    fact.block_timestamp + interval '1 minute',
    statement_timestamp() - interval '1 minute',
    fact.block_timestamp + interval '1 minute',
    fact.decision_id,
    2,
    '28000000-0000-7000-8000-000000000101',
    1,
    '28000000-0000-7000-8000-000000000111',
    1,
    '28000000-0000-7000-8000-000000000121',
    1,
    fact.event_fingerprint_sha256,
    decode(repeat('f1', 32), 'hex'),
    fact.block_timestamp + interval '2 minutes'
FROM v28_match_facts AS fact;

INSERT INTO chain.chain_dual_discovery_event_decisions (
    batch_id, blockchain_transaction_id, txid, event_index,
    observation_status,
    source_a_observation_fingerprint_sha256,
    source_b_observation_fingerprint_sha256,
    fact_fingerprint_sha256, created_at
)
SELECT
    '28000000-0000-7000-8000-000000000203',
    fact.transaction_id,
    fact.txid,
    fact.event_index,
    'SHARED',
    decode(repeat('a2', 32), 'hex'),
    decode(repeat('b2', 32), 'hex'),
    fact.event_fingerprint_sha256,
    statement_timestamp() - interval '2 minutes'
FROM v28_match_facts AS fact;

INSERT INTO chain.chain_finality_attestations (
    id, blockchain_transaction_id,
    provider_group_id, provider_group_config_version,
    provider_id, provider_config_version,
    endpoint_id, endpoint_config_version,
    attestor_principal_name,
    probe_lease_owner, probe_lease_generation,
    operator_key_snapshot, trust_domain_snapshot,
    network_identity, observation_result,
    provider_head_number, provider_head_hash,
    solidified_head_number, solidified_head_hash,
    transaction_block_number, transaction_block_hash,
    block_timestamp, txid, event_index, receipt_success,
    transfer_topic, token_contract, token_contract_canonical,
    from_address_canonical, to_address_canonical,
    amount_atomic, external_attestation_id_sha256,
    event_fingerprint_sha256, content_fingerprint_sha256,
    receipt_digest_sha256, raw_response_sha256,
    observed_at, received_at, valid_until, created_at
)
SELECT
    source.attestation_id,
    fact.transaction_id,
    source.provider_group_id,
    1,
    source.provider_id,
    1,
    source.endpoint_id,
    1,
    source.principal_name::name,
    source.lease_owner,
    1,
    source.operator_key,
    source.trust_domain,
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'PRESENT',
    1100,
    '000000000000044c' || repeat('a', 48),
    1050,
    '000000000000041a' || repeat('b', 48),
    fact.block_number,
    fact.block_hash,
    fact.block_timestamp,
    fact.txid,
    fact.event_index,
    true,
    decode(repeat('dd', 32), 'hex'),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    decode('41' || repeat('aa', 20), 'hex'),
    decode('41' || repeat('11', 20), 'hex'),
    fact.amount_atomic,
    decode(repeat(source.external_byte, 32), 'hex'),
    fact.event_fingerprint_sha256,
    decode(repeat(source.content_byte, 32), 'hex'),
    decode(repeat(source.receipt_byte, 32), 'hex'),
    decode(repeat(source.raw_byte, 32), 'hex'),
    statement_timestamp() - interval '3 minutes',
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() + interval '1 hour',
    statement_timestamp() - interval '2 minutes'
FROM v28_match_facts AS fact
CROSS JOIN LATERAL (
    SELECT *
    FROM (
        VALUES
        (
            CASE fact.transaction_id
                WHEN '28000000-0000-7000-8000-000000000701'::uuid
                    THEN '28000000-0000-7000-8000-000000000811'::uuid
                WHEN '28000000-0000-7000-8000-000000000702'::uuid
                    THEN '28000000-0000-7000-8000-000000000813'::uuid
                ELSE '28000000-0000-7000-8000-000000000815'::uuid
            END,
            '28000000-0000-7000-8000-000000000101'::uuid,
            '28000000-0000-7000-8000-000000000111'::uuid,
            '28000000-0000-7000-8000-000000000121'::uuid,
            'w2cpay_finality_match_a_login',
            '28000000-0000-7000-8000-000000000901'::uuid,
            'match-a', 'match-a.example',
            CASE fact.transaction_id
                WHEN '28000000-0000-7000-8000-000000000701'::uuid
                    THEN '31'
                WHEN '28000000-0000-7000-8000-000000000702'::uuid
                    THEN '33'
                ELSE '35'
            END,
            '41', '51', '61'
        ),
        (
            CASE fact.transaction_id
                WHEN '28000000-0000-7000-8000-000000000701'::uuid
                    THEN '28000000-0000-7000-8000-000000000812'::uuid
                WHEN '28000000-0000-7000-8000-000000000702'::uuid
                    THEN '28000000-0000-7000-8000-000000000814'::uuid
                ELSE '28000000-0000-7000-8000-000000000816'::uuid
            END,
            '28000000-0000-7000-8000-000000000102'::uuid,
            '28000000-0000-7000-8000-000000000112'::uuid,
            '28000000-0000-7000-8000-000000000122'::uuid,
            'w2cpay_finality_match_b_login',
            '28000000-0000-7000-8000-000000000902'::uuid,
            'match-b', 'match-b.example',
            CASE fact.transaction_id
                WHEN '28000000-0000-7000-8000-000000000701'::uuid
                    THEN '32'
                WHEN '28000000-0000-7000-8000-000000000702'::uuid
                    THEN '34'
                ELSE '36'
            END,
            '42', '52', '62'
        )
    ) AS source_values(
        attestation_id, provider_group_id, provider_id, endpoint_id,
        principal_name, lease_owner, operator_key, trust_domain,
        external_byte, content_byte, receipt_byte, raw_byte
    )
) AS source;

DO $failed_receipt_fact_rejected$
BEGIN
    BEGIN
        UPDATE chain.chain_finality_attestations
        SET receipt_success = false
        WHERE id =
              '28000000-0000-7000-8000-000000000811';
        RAISE EXCEPTION
            'a PRESENT finality attestation accepted a failed receipt';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END
$failed_receipt_fact_rejected$;

INSERT INTO chain.chain_finality_decisions (
    id, blockchain_transaction_id,
    policy_version, required_independent_groups,
    agreed_event_fingerprint_sha256,
    status, decision_version, decided_at,
    created_at, updated_at
)
SELECT
    fact.decision_id,
    fact.transaction_id,
    1,
    2,
    fact.event_fingerprint_sha256,
    'SATISFIED',
    2,
    statement_timestamp() - interval '1 minute',
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() - interval '1 minute'
FROM v28_match_facts AS fact;

INSERT INTO chain.chain_finality_decision_evidence (
    decision_id, blockchain_transaction_id,
    provider_group_id, attestation_id,
    event_fingerprint_sha256, created_at
)
SELECT
    fact.decision_id,
    fact.transaction_id,
    evidence.provider_group_id,
    evidence.attestation_id,
    fact.event_fingerprint_sha256,
    statement_timestamp() - interval '1 minute'
FROM v28_match_facts AS fact
CROSS JOIN LATERAL (
    VALUES
    (
        '28000000-0000-7000-8000-000000000101'::uuid,
        CASE fact.transaction_id
            WHEN '28000000-0000-7000-8000-000000000701'::uuid
                THEN '28000000-0000-7000-8000-000000000811'::uuid
            WHEN '28000000-0000-7000-8000-000000000702'::uuid
                THEN '28000000-0000-7000-8000-000000000813'::uuid
            ELSE '28000000-0000-7000-8000-000000000815'::uuid
        END
    ),
    (
        '28000000-0000-7000-8000-000000000102'::uuid,
        CASE fact.transaction_id
            WHEN '28000000-0000-7000-8000-000000000701'::uuid
                THEN '28000000-0000-7000-8000-000000000812'::uuid
            WHEN '28000000-0000-7000-8000-000000000702'::uuid
                THEN '28000000-0000-7000-8000-000000000814'::uuid
            ELSE '28000000-0000-7000-8000-000000000816'::uuid
        END
    )
) AS evidence(provider_group_id, attestation_id);

-- Exercise the dedicated finality wrapper with one evidence-ready PENDING
-- transaction that has no payable invoice.
INSERT INTO chain.blockchain_transactions (
    id, network, chain_asset_id, txid, event_index,
    block_number, block_hash, token_contract,
    from_address, to_address,
    from_address_canonical, to_address_canonical,
    amount, amount_atomic, transaction_status,
    confirmation_status, finality_status, match_status,
    block_timestamp, raw_payload, first_seen_at, created_at,
    finality_decision_id,
    discovery_contract_version,
    discovery_provider_group_id,
    discovery_provider_group_config_version,
    discovery_provider_id, discovery_provider_config_version,
    discovery_endpoint_id, discovery_endpoint_config_version,
    discovery_event_fingerprint_sha256,
    raw_response_digest_sha256, last_seen_at
)
SELECT
    '28000000-0000-7000-8000-000000000705',
    'TRON',
    '28000000-0000-7000-8000-000000000004',
    repeat('5', 64),
    0,
    1003,
    '00000000000003eb' || repeat('a', 48),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    'TFromPendingFinality',
    'T111111111111111111111111111111111',
    decode('41' || repeat('cc', 20), 'hex'),
    decode('41' || repeat('11', 20), 'hex'),
    400.000004,
    400000004,
    'SUCCESS', 'CONFIRMING', 'PENDING', 'UNMATCHED',
    fact.block_timestamp,
    '{}'::jsonb,
    fact.block_timestamp + interval '1 minute',
    fact.block_timestamp + interval '1 minute',
    '28000000-0000-7000-8000-000000000805',
    2,
    '28000000-0000-7000-8000-000000000101',
    1,
    '28000000-0000-7000-8000-000000000111',
    1,
    '28000000-0000-7000-8000-000000000121',
    1,
    chain.compute_tron_usdt_transfer_event_fingerprint_v1(
        repeat('5', 64),
        0,
        1003,
        '00000000000003eb' || repeat('a', 48),
        fact.block_timestamp,
        decode(
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
            'hex'
        ),
        decode('41' || repeat('cc', 20), 'hex'),
        decode('41' || repeat('11', 20), 'hex'),
        400000004
    ),
    decode(repeat('f5', 32), 'hex'),
    fact.block_timestamp + interval '2 minutes'
FROM v28_match_facts AS fact
WHERE fact.transaction_id =
      '28000000-0000-7000-8000-000000000703';

INSERT INTO chain.chain_dual_discovery_event_decisions (
    batch_id, blockchain_transaction_id, txid, event_index,
    observation_status,
    source_a_observation_fingerprint_sha256,
    source_b_observation_fingerprint_sha256,
    fact_fingerprint_sha256
)
SELECT
    '28000000-0000-7000-8000-000000000203',
    transaction_state.id,
    transaction_state.txid,
    transaction_state.event_index,
    'SHARED',
    decode(repeat('a5', 32), 'hex'),
    decode(repeat('b5', 32), 'hex'),
    transaction_state.discovery_event_fingerprint_sha256
FROM chain.blockchain_transactions AS transaction_state
WHERE transaction_state.id =
      '28000000-0000-7000-8000-000000000705';

INSERT INTO chain.chain_finality_attestations (
    id, blockchain_transaction_id,
    provider_group_id, provider_group_config_version,
    provider_id, provider_config_version,
    endpoint_id, endpoint_config_version,
    attestor_principal_name,
    probe_lease_owner, probe_lease_generation,
    operator_key_snapshot, trust_domain_snapshot,
    network_identity, observation_result,
    provider_head_number, provider_head_hash,
    solidified_head_number, solidified_head_hash,
    transaction_block_number, transaction_block_hash,
    block_timestamp, txid, event_index, receipt_success,
    transfer_topic, token_contract, token_contract_canonical,
    from_address_canonical, to_address_canonical,
    amount_atomic, external_attestation_id_sha256,
    event_fingerprint_sha256, content_fingerprint_sha256,
    receipt_digest_sha256, raw_response_sha256,
    observed_at, received_at, valid_until, created_at
)
SELECT
    source.attestation_id,
    transaction_state.id,
    source.provider_group_id,
    1,
    source.provider_id,
    1,
    source.endpoint_id,
    1,
    source.principal_name::name,
    source.lease_owner,
    1,
    source.operator_key,
    source.trust_domain,
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'PRESENT',
    1100,
    '000000000000044c' || repeat('a', 48),
    1050,
    '000000000000041a' || repeat('b', 48),
    transaction_state.block_number,
    transaction_state.block_hash,
    transaction_state.block_timestamp,
    transaction_state.txid,
    transaction_state.event_index,
    true,
    decode(repeat('dd', 32), 'hex'),
    transaction_state.token_contract,
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    transaction_state.from_address_canonical,
    transaction_state.to_address_canonical,
    transaction_state.amount_atomic,
    decode(repeat(source.external_byte, 32), 'hex'),
    transaction_state.discovery_event_fingerprint_sha256,
    decode(repeat(source.content_byte, 32), 'hex'),
    decode(repeat(source.receipt_byte, 32), 'hex'),
    decode(repeat(source.raw_byte, 32), 'hex'),
    statement_timestamp() - interval '3 minutes',
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() + interval '1 hour',
    statement_timestamp() - interval '2 minutes'
FROM chain.blockchain_transactions AS transaction_state
CROSS JOIN (
    VALUES
    (
        '28000000-0000-7000-8000-000000000817'::uuid,
        '28000000-0000-7000-8000-000000000101'::uuid,
        '28000000-0000-7000-8000-000000000111'::uuid,
        '28000000-0000-7000-8000-000000000121'::uuid,
        'w2cpay_finality_match_a_login',
        '28000000-0000-7000-8000-000000000901'::uuid,
        'match-a', 'match-a.example',
        '37', '43', '53', '63'
    ),
    (
        '28000000-0000-7000-8000-000000000818'::uuid,
        '28000000-0000-7000-8000-000000000102'::uuid,
        '28000000-0000-7000-8000-000000000112'::uuid,
        '28000000-0000-7000-8000-000000000122'::uuid,
        'w2cpay_finality_match_b_login',
        '28000000-0000-7000-8000-000000000902'::uuid,
        'match-b', 'match-b.example',
        '38', '44', '54', '64'
    )
) AS source(
    attestation_id, provider_group_id, provider_id, endpoint_id,
    principal_name, lease_owner, operator_key, trust_domain,
    external_byte, content_byte, receipt_byte, raw_byte
)
WHERE transaction_state.id =
      '28000000-0000-7000-8000-000000000705';

INSERT INTO chain.chain_finality_decisions (
    id, blockchain_transaction_id,
    policy_version, required_independent_groups,
    status, decision_version, created_at, updated_at
) VALUES (
    '28000000-0000-7000-8000-000000000805',
    '28000000-0000-7000-8000-000000000705',
    1, 2, 'PENDING', 1,
    statement_timestamp() - interval '2 minutes',
    statement_timestamp() - interval '2 minutes'
);

-- A second committed SHARED success blocks automatic settlement even while
-- its own finality is still PENDING.  Prove that exact ambiguity boundary,
-- then remove only the temporary adversarial fact before the positive run.
INSERT INTO chain.blockchain_transactions (
    id, network, chain_asset_id, txid, event_index,
    block_number, block_hash, token_contract,
    from_address, to_address,
    from_address_canonical, to_address_canonical,
    amount, amount_atomic, transaction_status,
    confirmation_status, finality_status, match_status,
    block_timestamp, raw_payload, first_seen_at, created_at,
    discovery_contract_version,
    discovery_provider_group_id,
    discovery_provider_group_config_version,
    discovery_provider_id, discovery_provider_config_version,
    discovery_endpoint_id, discovery_endpoint_config_version,
    discovery_event_fingerprint_sha256,
    raw_response_digest_sha256, last_seen_at
)
SELECT
    '28000000-0000-7000-8000-000000000704',
    'TRON',
    '28000000-0000-7000-8000-000000000004',
    repeat('4', 64),
    0,
    1001,
    '00000000000003e9' || repeat('a', 48),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    'TFromMatcherCompetitor',
    'T111111111111111111111111111111111',
    decode('41' || repeat('bb', 20), 'hex'),
    decode('41' || repeat('11', 20), 'hex'),
    100.000001,
    100000001,
    'SUCCESS', 'CONFIRMING', 'PENDING', 'UNMATCHED',
    fact.block_timestamp,
    '{}'::jsonb,
    fact.block_timestamp + interval '1 minute',
    fact.block_timestamp + interval '1 minute',
    2,
    '28000000-0000-7000-8000-000000000101',
    1,
    '28000000-0000-7000-8000-000000000111',
    1,
    '28000000-0000-7000-8000-000000000121',
    1,
    chain.compute_tron_usdt_transfer_event_fingerprint_v1(
        repeat('4', 64),
        0,
        1001,
        '00000000000003e9' || repeat('a', 48),
        fact.block_timestamp,
        decode(
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
            'hex'
        ),
        decode('41' || repeat('bb', 20), 'hex'),
        decode('41' || repeat('11', 20), 'hex'),
        100000001
    ),
    decode(repeat('f4', 32), 'hex'),
    fact.block_timestamp + interval '2 minutes'
FROM v28_match_facts AS fact
WHERE fact.transaction_id =
      '28000000-0000-7000-8000-000000000701';

INSERT INTO chain.chain_dual_discovery_event_decisions (
    batch_id, blockchain_transaction_id, txid, event_index,
    observation_status,
    source_a_observation_fingerprint_sha256,
    source_b_observation_fingerprint_sha256,
    fact_fingerprint_sha256
)
SELECT
    '28000000-0000-7000-8000-000000000203',
    transaction_state.id,
    transaction_state.txid,
    transaction_state.event_index,
    'SHARED',
    decode(repeat('a4', 32), 'hex'),
    decode(repeat('b4', 32), 'hex'),
    transaction_state.discovery_event_fingerprint_sha256
FROM chain.blockchain_transactions AS transaction_state
WHERE transaction_state.id =
      '28000000-0000-7000-8000-000000000704';

SELECT pg_temp.assert_true(
    payments.invoice_has_competing_finalized_exact_transfer_v1(
        '28000000-0000-7000-8000-000000000601',
        '28000000-0000-7000-8000-000000000701'
    ),
    'a committed SHARED competitor with PENDING finality was ignored'
);

DELETE FROM chain.chain_dual_discovery_event_decisions
WHERE blockchain_transaction_id =
      '28000000-0000-7000-8000-000000000704';
DELETE FROM chain.blockchain_transactions
WHERE id = '28000000-0000-7000-8000-000000000704';

SET LOCAL session_replication_role = origin;

SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
SELECT *
FROM chain.process_pending_finality_for_matcher_v1(10)
\gset positive_finality_
SELECT *
FROM chain.process_pending_finality_for_matcher_v1(10)
\gset replay_finality_
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'positive_finality_evaluated'::bigint = 1
    AND :'positive_finality_satisfied'::bigint = 1
    AND :'positive_finality_pending'::bigint = 0
    AND :'positive_finality_conflict'::bigint = 0
    AND :'replay_finality_evaluated'::bigint = 0
    AND :'replay_finality_satisfied'::bigint = 0
    AND :'replay_finality_pending'::bigint = 0
    AND :'replay_finality_conflict'::bigint = 0
    AND (
        SELECT transaction_state.finality_status = 'SATISFIED'
               AND transaction_state.confirmation_status = 'CONFIRMED'
               AND decision.status = 'SATISFIED'
               AND decision.decision_version = 2
               AND (
                   SELECT count(*)
                   FROM chain.chain_finality_decision_evidence AS evidence
                   WHERE evidence.decision_id = decision.id
               ) = 2
        FROM chain.blockchain_transactions AS transaction_state
        JOIN chain.chain_finality_decisions AS decision
          ON decision.id = transaction_state.finality_decision_id
        WHERE transaction_state.id =
              '28000000-0000-7000-8000-000000000705'
    ),
    'evidence-ready PENDING finality did not decide exactly once'
);

-- The immediate CHECK is independent of deferred triggers and rejects a
-- NULL digest even from the narrow state-owner relation capability.
SET LOCAL ROLE w2cpay_state_owner;
DO $null_match_evidence_rejected$
BEGIN
    BEGIN
        INSERT INTO payments.payment_allocations (
            id, invoice_id, blockchain_transaction_id,
            allocated_amount_atomic, match_method, status,
            finality_decision_id, reservation_id,
            discovery_batch_id, wallet_compliance_check_id,
            match_contract_version, match_evidence_sha256,
            confirmed_at
        ) VALUES (
            '28000000-0000-7000-8000-000000000991',
            '28000000-0000-7000-8000-000000000601',
            '28000000-0000-7000-8000-000000000701',
            100000001, 'EXACT_AMOUNT', 'CONFIRMED',
            '28000000-0000-7000-8000-000000000801',
            '28000000-0000-7000-8000-000000000621',
            '28000000-0000-7000-8000-000000000203',
            '28000000-0000-7000-8000-000000000012',
            1, NULL, statement_timestamp()
        );
        RAISE EXCEPTION 'NULL V28 match evidence was accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END
$null_match_evidence_rejected$;
RESET ROLE;

-- A later compliance row makes every current-wallet candidate ineligible.
-- It must be filtered before LIMIT and therefore cannot consume scan budget.
SET LOCAL session_replication_role = replica;
INSERT INTO wallet.wallet_compliance_checks (
    id, wallet_id, check_type, result, provider, trust_domain,
    block_number, block_hash, evidence_hash,
    checked_at, valid_until, created_at
) VALUES (
    '28000000-0000-7000-8000-000000000013',
    '28000000-0000-7000-8000-000000000011',
    'TETHER_BLACKLIST', 'UNKNOWN',
    'v28-compliance-later', 'compliance-later.example',
    1001, '00000000000003e9' || repeat('c', 48),
    decode(repeat('cb', 32), 'hex'),
    statement_timestamp() - interval '30 seconds',
    statement_timestamp() + interval '1 hour',
    statement_timestamp() - interval '20 seconds'
);
SET LOCAL session_replication_role = origin;

SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
SELECT *
FROM payments.process_finalized_tron_exact_matches_v1(1)
\gset compliance_hol_
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'compliance_hol_scanned'::bigint = 0
    AND :'compliance_hol_matched'::bigint = 0
    AND :'compliance_hol_skipped'::bigint = 0,
    'stale/ambiguous wallet compliance consumed bounded match work'
);

SET LOCAL session_replication_role = replica;
DELETE FROM wallet.wallet_compliance_checks
WHERE id = '28000000-0000-7000-8000-000000000013';
SET LOCAL session_replication_role = origin;

CREATE FUNCTION pg_temp.assert_no_v28_match(p_case text)
RETURNS void
LANGUAGE plpgsql
AS $function$
DECLARE
    v_result record;
BEGIN
    SELECT *
    INTO STRICT v_result
    FROM payments.process_finalized_tron_exact_matches_v1(10);

    IF v_result.scanned <> 0
       OR v_result.matched <> 0
       OR v_result.skipped <> 0
    THEN
        RAISE EXCEPTION
            'negative Matcher case % produced (%, %, %)',
            p_case,
            v_result.scanned,
            v_result.matched,
            v_result.skipped;
    END IF;
END
$function$;

-- Each savepoint leaves only transaction 701 eligible for finality, mutates
-- one money-truth boundary, and proves it is rejected before bounded work.
SAVEPOINT negative_underpaid;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE payments.invoices
SET expected_payment_amount = 100.000002,
    expected_amount_atomic = 100000002
WHERE id = '28000000-0000-7000-8000-000000000601';
UPDATE payments.invoice_amount_reservations
SET expected_amount_atomic = 100000002
WHERE id = '28000000-0000-7000-8000-000000000621';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('underpaid exact amount');
ROLLBACK TO SAVEPOINT negative_underpaid;

SAVEPOINT negative_overpaid;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE payments.invoices
SET expected_payment_amount = 100,
    expected_amount_atomic = 100000000
WHERE id = '28000000-0000-7000-8000-000000000601';
UPDATE payments.invoice_amount_reservations
SET expected_amount_atomic = 100000000
WHERE id = '28000000-0000-7000-8000-000000000621';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('overpaid exact amount');
ROLLBACK TO SAVEPOINT negative_overpaid;

SAVEPOINT negative_address;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE payments.invoices
SET payment_address = 'T222222222222222222222222222222222',
    payment_address_canonical =
        decode('41' || repeat('22', 20), 'hex')
WHERE id = '28000000-0000-7000-8000-000000000601';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('wrong destination address');
ROLLBACK TO SAVEPOINT negative_address;

SAVEPOINT negative_late_block;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE chain.blockchain_transactions AS transaction_state
SET block_timestamp = invoice.expires_at + interval '1 second'
FROM payments.invoices AS invoice
WHERE transaction_state.id =
      '28000000-0000-7000-8000-000000000701'
  AND invoice.id =
      '28000000-0000-7000-8000-000000000601';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('post-expiry block time');
ROLLBACK TO SAVEPOINT negative_late_block;

SAVEPOINT negative_cancelled;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE payments.invoices
SET status = 'CANCELLED',
    cancelled_at = statement_timestamp()
WHERE id = '28000000-0000-7000-8000-000000000601';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('cancelled invoice');
ROLLBACK TO SAVEPOINT negative_cancelled;

SAVEPOINT negative_noncurrent;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE payments.payment_intents
SET current_invoice_id = NULL
WHERE id = '28000000-0000-7000-8000-000000000501';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('non-current invoice attempt');
ROLLBACK TO SAVEPOINT negative_noncurrent;

SAVEPOINT negative_released;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE payments.invoice_amount_reservations
SET released_at = statement_timestamp(),
    release_reason = 'TEST_RELEASED'
WHERE id = '28000000-0000-7000-8000-000000000621';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('released amount reservation');
ROLLBACK TO SAVEPOINT negative_released;

SAVEPOINT negative_blacklisted;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE wallet.wallets
SET compliance_status = 'BLACKLISTED'
WHERE id = '28000000-0000-7000-8000-000000000011';
UPDATE wallet.wallet_compliance_checks
SET result = 'BLACKLISTED'
WHERE id = '28000000-0000-7000-8000-000000000012';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('blacklisted wallet evidence');
ROLLBACK TO SAVEPOINT negative_blacklisted;

SAVEPOINT negative_official_asset_drift;
SET LOCAL session_replication_role = replica;
UPDATE chain.chain_assets
SET
    contract_address = 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb',
    contract_address_canonical =
        decode(
            '410000000000000000000000000000000000000000',
            'hex'
        ),
    decimals = 5
WHERE id = '28000000-0000-7000-8000-000000000004';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match(
    'non-official settlement asset snapshot'
);
ROLLBACK TO SAVEPOINT negative_official_asset_drift;

SAVEPOINT negative_policy_drift;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE chain.chain_finality_policies
SET policy_version = 2
WHERE chain_asset_id =
      '28000000-0000-7000-8000-000000000004';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('current finality policy drift');
ROLLBACK TO SAVEPOINT negative_policy_drift;

SAVEPOINT negative_provider_drift;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE chain.chain_provider_groups
SET config_version = 2
WHERE id = '28000000-0000-7000-8000-000000000101';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('current provider config drift');
ROLLBACK TO SAVEPOINT negative_provider_drift;

SAVEPOINT negative_expired_evidence;
SET LOCAL session_replication_role = replica;
UPDATE chain.blockchain_transactions
SET finality_status = 'PENDING'
WHERE id IN (
    '28000000-0000-7000-8000-000000000702',
    '28000000-0000-7000-8000-000000000703'
);
UPDATE chain.chain_finality_attestations
SET valid_until =
    date_trunc(
        'milliseconds',
        statement_timestamp() - interval '90 seconds'
    )
WHERE blockchain_transaction_id =
      '28000000-0000-7000-8000-000000000701';
SET LOCAL session_replication_role = origin;
SELECT pg_temp.assert_no_v28_match('expired current finality evidence');
ROLLBACK TO SAVEPOINT negative_expired_evidence;

-- V28_CONCURRENCY_CUTPOINT
SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
SELECT *
FROM payments.process_finalized_tron_exact_matches_v1(10)
\gset positive_match_
RESET SESSION AUTHORIZATION;

SET CONSTRAINTS ALL IMMEDIATE;

SELECT
    :'positive_match_scanned'::bigint AS positive_scanned,
    :'positive_match_matched'::bigint AS positive_matched,
    :'positive_match_skipped'::bigint AS positive_skipped;

SELECT pg_temp.assert_true(
    :'positive_match_scanned'::bigint = 3
    AND :'positive_match_matched'::bigint = 3
    AND :'positive_match_skipped'::bigint = 0,
    'three exact finalized facts did not settle exactly three invoices'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM payments.invoices AS invoice
        JOIN payments.payment_intents AS intent
          ON intent.id = invoice.payment_intent_id
        JOIN pricing.currencies AS currency
          ON currency.id = intent.pricing_currency_id
        WHERE invoice.id IN (
            '28000000-0000-7000-8000-000000000601',
            '28000000-0000-7000-8000-000000000602',
            '28000000-0000-7000-8000-000000000603'
        )
          AND invoice.status = 'PAID'
          AND invoice.funding_outcome = 'EXACT'
          AND NOT invoice.review_required
          AND invoice.invoice_version = 4
          AND invoice.detected_at IS NOT NULL
          AND invoice.paid_at IS NOT NULL
          AND currency.kind IN ('FIAT', 'CRYPTO')
    ) = 3
    AND (
        SELECT count(DISTINCT currency.kind)
        FROM payments.invoices AS invoice
        JOIN payments.payment_intents AS intent
          ON intent.id = invoice.payment_intent_id
        JOIN pricing.currencies AS currency
          ON currency.id = intent.pricing_currency_id
        WHERE invoice.id IN (
            '28000000-0000-7000-8000-000000000601',
            '28000000-0000-7000-8000-000000000602',
            '28000000-0000-7000-8000-000000000603'
        )
    ) = 2,
    'settlement regressed to a fiat-only pricing assumption'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM payments.payment_allocations AS allocation
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             allocation.blockchain_transaction_id
        JOIN payments.invoices AS invoice
          ON invoice.id = allocation.invoice_id
        WHERE allocation.match_contract_version = 1
          AND allocation.status = 'CONFIRMED'
          AND allocation.match_method = 'EXACT_AMOUNT'
          AND allocation.allocated_amount_atomic =
              transaction_state.amount_atomic
          AND allocation.allocated_amount_atomic =
              invoice.expected_amount_atomic
          AND allocation.match_evidence_sha256 IS NOT NULL
          AND octet_length(allocation.match_evidence_sha256) = 32
          AND allocation.confirmed_at = invoice.paid_at
          AND transaction_state.match_status = 'ALLOCATED'
    ) = 3
    AND (
        SELECT count(*)
        FROM payments.invoice_status_history AS history
        WHERE history.invoice_id IN (
            '28000000-0000-7000-8000-000000000601',
            '28000000-0000-7000-8000-000000000602',
            '28000000-0000-7000-8000-000000000603'
        )
          AND history.cause_type = 'CHAIN_EVENT'
          AND history.actor_type = 'SYSTEM'
          AND history.reason_code IN (
              'V28_FINALIZED_EXACT_DETECTED',
              'V28_FINALIZED_EXACT_CONFIRMING',
              'V28_FINALIZED_EXACT_PAID'
          )
    ) = 9
    AND (
        SELECT count(*)
        FROM infra.outbox_events AS outbox
        WHERE outbox.aggregate_id IN (
            '28000000-0000-7000-8000-000000000601',
            '28000000-0000-7000-8000-000000000602',
            '28000000-0000-7000-8000-000000000603'
        )
          AND outbox.event_type IN (
              'payment.detected',
              'payment.confirming',
              'payment.paid'
          )
    ) = 9
    AND (
        SELECT current_pending_count
        FROM wallet.wallets
        WHERE id = '28000000-0000-7000-8000-000000000011'
    ) = 0,
    'atomic allocation/history/outbox/wallet invariants diverged'
);

SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
SELECT *
FROM payments.process_finalized_tron_exact_matches_v1(10)
\gset replay_match_
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_match_scanned'::bigint = 0
    AND :'replay_match_matched'::bigint = 0
    AND :'replay_match_skipped'::bigint = 0,
    'replayed exact match batch was not idempotent'
);

COMMIT;

REVOKE w2cpay_matcher FROM w2cpay_matcher_test_login;
DROP ROLE w2cpay_matcher_test_login;

SELECT 'v28 finalized Matcher security passed' AS result;
