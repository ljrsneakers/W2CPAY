\set ON_ERROR_STOP on

BEGIN;

SELECT
    infra.uuid_v7() AS usd_id,
    infra.uuid_v7() AS usdt_id,
    infra.uuid_v7() AS chain_asset_id,
    infra.uuid_v7() AS actor_id,
    infra.uuid_v7() AS merchant_id,
    infra.uuid_v7() AS store_id,
    infra.uuid_v7() AS wallet_id,
    infra.uuid_v7() AS rate_pair_id
\gset

INSERT INTO pricing.currencies (
    id, code, kind, name, symbol, display_decimals, calculation_decimals
) VALUES
    (:'usd_id', 'USD', 'FIAT', 'US Dollar', '$', 2, 8),
    (:'usdt_id', 'USDT', 'CRYPTO', 'Tether USD', 'USDT', 6, 18);

INSERT INTO chain.chain_assets (
    id, currency_id, network, chain_id, asset_code, token_standard,
    contract_address, contract_address_canonical, decimals, finality_policy
) VALUES (
    :'chain_asset_id',
    :'usdt_id',
    'TRON',
    'mainnet',
    'USDT',
    'TRC20',
    'TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj',
    decode('41ea51342dabbb928ae1e576bd39eff8aaf070a8c6', 'hex'),
    6,
    'SOLIDIFIED'
);

INSERT INTO auth.users (
    id, username, email, password_hash, role, status
) VALUES (
    :'actor_id',
    'security-admin',
    'security-admin@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
    'SUPER_ADMIN',
    'ACTIVE'
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, timezone, default_pricing_currency_id
) VALUES (
    :'merchant_id', 'm_test_security', 'Security Test Merchant', 'UTC', :'usd_id'
);

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, default_pricing_currency_id
) VALUES (
    :'store_id', :'merchant_id', 's_test_security',
    'Security Test Store', 'security.example.invalid', :'usd_id'
);

INSERT INTO wallet.wallets (
    id, merchant_id, chain_asset_id, network, asset, address,
    address_canonical, ownership_status, compliance_status,
    compliance_checked_at, compliance_valid_until
) VALUES (
    :'wallet_id',
    :'merchant_id',
    :'chain_asset_id',
    'TRON',
    'USDT',
    'TTestWallet1111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    'VERIFIED',
    'CLEAR',
    clock_timestamp(),
    clock_timestamp() + interval '15 minutes'
);

INSERT INTO wallet.store_wallets (store_id, wallet_id)
VALUES (:'store_id', :'wallet_id');

INSERT INTO pricing.exchange_rate_pairs (
    id, pricing_currency_id, payment_chain_asset_id,
    min_rate, max_rate, max_quote_age_seconds,
    max_source_deviation_bps, max_total_markup_bps,
    quote_commit_margin_seconds
) VALUES (
    :'rate_pair_id', :'usd_id', :'chain_asset_id',
    0.8, 1.2, 300, 100, 1000, 10
);

-- Confirm every actual runtime LOGIN is denied direct protected UPDATE.
SELECT infra.uuid_v7() AS quote_cancel_id,
       infra.uuid_v7() AS intent_cancel_id,
       infra.uuid_v7() AS invoice_cancel_id
\gset

INSERT INTO pricing.exchange_rate_quotes (
    id, quote_no, pricing_currency_id, rate_pair_id, pair_config_version,
    payment_chain_asset_id, rate, source_name, min_rate_snapshot,
    max_rate_snapshot, source_observed_at, source_valid_until,
    quoted_pricing_amount, calculated_payment_amount, expires_at
) VALUES (
    :'quote_cancel_id', 'q_test_cancel', :'usd_id', :'rate_pair_id', 1,
    :'chain_asset_id', 1, 'TEST', 0.8, 1.2,
    clock_timestamp(), clock_timestamp() + interval '5 minutes',
    100, 100, clock_timestamp() + interval '5 minutes'
);

INSERT INTO payments.payment_intents (
    id, payment_id, merchant_id, store_id, external_order_id,
    pricing_currency_id, pricing_currency_code, pricing_amount,
    invoice_attempt_count, request_fingerprint
) VALUES (
    :'intent_cancel_id', 'pi_test_cancel', :'merchant_id', :'store_id',
    'order-test-cancel', :'usd_id', 'USD', 100, 1, repeat('a', 64)
);

INSERT INTO payments.invoices (
    id, invoice_no, payment_intent_id, attempt_no, merchant_id, store_id,
    wallet_id, chain_asset_id, network, asset, token_contract, asset_decimals,
    base_payment_amount, expected_payment_amount, base_amount_atomic,
    expected_amount_atomic, payment_address, payment_address_canonical,
    exchange_rate_quote_id, exchange_rate, rate_source,
    quote_valid_until_at_creation, checkout_token_hash,
    checkout_token_ciphertext, checkout_token_nonce, checkout_token_key_version,
    expires_at, matching_until, reuse_after
) VALUES (
    :'invoice_cancel_id', 'inv_test_cancel', :'intent_cancel_id', 1,
    :'merchant_id', :'store_id', :'wallet_id', :'chain_asset_id',
    'TRON', 'USDT', 'TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj', 6,
    100, 100.0001, 100000000, 100000100,
    'TTestWallet1111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    :'quote_cancel_id', 1, 'TEST', clock_timestamp() + interval '5 minutes',
    decode(repeat('11', 32), 'hex'),
    decode(repeat('21', 24), 'hex'),
    decode(repeat('31', 12), 'hex'),
    1,
    clock_timestamp() + interval '15 minutes',
    clock_timestamp() + interval '1 day 15 minutes',
    clock_timestamp() + interval '2 days'
);

UPDATE payments.payment_intents
SET current_invoice_id = :'invoice_cancel_id'
WHERE id = :'intent_cancel_id';

SET LOCAL ROLE w2cpay_api_login;
DO $negative$
BEGIN
    BEGIN
        UPDATE payments.invoices
        SET status = 'PAID'
        WHERE invoice_no = 'inv_test_cancel';
        RAISE EXCEPTION 'SECURITY TEST FAILED: API direct status UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$negative$;
RESET ROLE;

SET LOCAL ROLE w2cpay_watcher_login;
DO $negative$
BEGIN
    BEGIN
        UPDATE payments.invoices
        SET received_amount_atomic = expected_amount_atomic
        WHERE invoice_no = 'inv_test_cancel';
        RAISE EXCEPTION 'SECURITY TEST FAILED: Watcher direct amount UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$negative$;
RESET ROLE;

SET LOCAL ROLE w2cpay_worker_login;
DO $negative$
BEGIN
    BEGIN
        UPDATE payments.invoices
        SET invoice_version = invoice_version + 1
        WHERE invoice_no = 'inv_test_cancel';
        RAISE EXCEPTION 'SECURITY TEST FAILED: Worker direct version UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$negative$;
RESET ROLE;

-- Even the table owner cannot bypass the state-owner trigger.
SET LOCAL ROLE w2cpay_table_owner;
DO $negative$
BEGIN
    BEGIN
        UPDATE payments.invoices
        SET status = 'CANCELLED',
            cancelled_at = clock_timestamp(),
            invoice_version = invoice_version + 1
        WHERE invoice_no = 'inv_test_cancel';
        RAISE EXCEPTION 'SECURITY TEST FAILED: table owner bypassed state owner';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$negative$;
RESET ROLE;

-- The narrow function succeeds and writes History, Outbox, and Audit atomically.
SET LOCAL ROLE w2cpay_api_login;
SELECT *
FROM payments.cancel_unfunded_invoice(
    :'invoice_cancel_id',
    1,
    :'actor_id',
    'customer requested cancellation before any transfer'
);
RESET ROLE;

DO $assert$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM payments.invoices
        WHERE invoice_no = 'inv_test_cancel'
          AND status = 'CANCELLED'
          AND invoice_version = 2
          AND cancelled_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'controlled cancellation did not update Invoice';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM payments.invoice_status_history
        WHERE invoice_id = (
            SELECT id FROM payments.invoices WHERE invoice_no = 'inv_test_cancel'
        )
          AND from_status = 'PENDING'
          AND to_status = 'CANCELLED'
          AND invoice_version = 2
    ) THEN
        RAISE EXCEPTION 'controlled cancellation did not append History';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM infra.outbox_events
        WHERE aggregate_id = (
            SELECT id FROM payments.invoices WHERE invoice_no = 'inv_test_cancel'
        )
          AND aggregate_version = 2
          AND event_type = 'payment.cancelled'
    ) THEN
        RAISE EXCEPTION 'controlled cancellation did not append Outbox';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE resource_id = (
            SELECT id FROM payments.invoices WHERE invoice_no = 'inv_test_cancel'
        )
          AND action = 'invoice.cancel'
    ) THEN
        RAISE EXCEPTION 'controlled cancellation did not append Audit';
    END IF;
END
$assert$;

-- A stale generation/version cannot make a second transition.
SET LOCAL ROLE w2cpay_api_login;
DO $negative$
BEGIN
    BEGIN
        PERFORM payments.cancel_unfunded_invoice(
            (SELECT id FROM payments.invoices WHERE invoice_no = 'inv_test_cancel'),
            1,
            (SELECT id FROM auth.users WHERE username = 'security-admin'),
            'stale duplicate cancellation must be rejected'
        );
        RAISE EXCEPTION 'SECURITY TEST FAILED: stale invoice_version succeeded';
    EXCEPTION WHEN serialization_failure THEN
        NULL;
    END;
END
$negative$;
RESET ROLE;

-- Unfunded expiry is callable by Worker, not API.
SELECT infra.uuid_v7() AS quote_expire_id,
       infra.uuid_v7() AS intent_expire_id,
       infra.uuid_v7() AS invoice_expire_id
\gset

INSERT INTO pricing.exchange_rate_quotes (
    id, quote_no, pricing_currency_id, rate_pair_id, pair_config_version,
    payment_chain_asset_id, rate, source_name, min_rate_snapshot,
    max_rate_snapshot, source_observed_at, source_valid_until,
    quoted_pricing_amount, calculated_payment_amount, expires_at
) VALUES (
    :'quote_expire_id', 'q_test_expire', :'usd_id', :'rate_pair_id', 1,
    :'chain_asset_id', 1, 'TEST', 0.8, 1.2,
    clock_timestamp() - interval '30 minutes',
    clock_timestamp() + interval '5 minutes',
    50, 50, clock_timestamp() + interval '5 minutes'
);

INSERT INTO payments.payment_intents (
    id, payment_id, merchant_id, store_id, external_order_id,
    pricing_currency_id, pricing_currency_code, pricing_amount,
    invoice_attempt_count, request_fingerprint
) VALUES (
    :'intent_expire_id', 'pi_test_expire', :'merchant_id', :'store_id',
    'order-test-expire', :'usd_id', 'USD', 50, 1, repeat('b', 64)
);

INSERT INTO payments.invoices (
    id, invoice_no, payment_intent_id, attempt_no, merchant_id, store_id,
    wallet_id, chain_asset_id, network, asset, token_contract, asset_decimals,
    base_payment_amount, expected_payment_amount, base_amount_atomic,
    expected_amount_atomic, payment_address, payment_address_canonical,
    exchange_rate_quote_id, exchange_rate, rate_source,
    quote_valid_until_at_creation, checkout_token_hash,
    checkout_token_ciphertext, checkout_token_nonce, checkout_token_key_version,
    created_at, expires_at, matching_until, reuse_after
) VALUES (
    :'invoice_expire_id', 'inv_test_expire', :'intent_expire_id', 1,
    :'merchant_id', :'store_id', :'wallet_id', :'chain_asset_id',
    'TRON', 'USDT', 'TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj', 6,
    50, 50.0001, 50000000, 50000100,
    'TTestWallet1111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    :'quote_expire_id', 1, 'TEST', clock_timestamp() + interval '5 minutes',
    decode(repeat('12', 32), 'hex'),
    decode(repeat('22', 24), 'hex'),
    decode(repeat('32', 12), 'hex'),
    1,
    clock_timestamp() - interval '20 minutes',
    clock_timestamp() - interval '5 minutes',
    clock_timestamp() + interval '1 day',
    clock_timestamp() + interval '2 days'
);

SET LOCAL ROLE w2cpay_api_login;
DO $negative$
BEGIN
    BEGIN
        PERFORM payments.expire_unfunded_invoice(
            (SELECT id FROM payments.invoices WHERE invoice_no = 'inv_test_expire'),
            1,
            'API must not expire invoices'
        );
        RAISE EXCEPTION 'SECURITY TEST FAILED: API executed Worker expiry function';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$negative$;
RESET ROLE;

SET LOCAL ROLE w2cpay_worker_login;
SELECT *
FROM payments.expire_unfunded_invoice(
    :'invoice_expire_id', 1, 'worker expired an elapsed unpaid invoice'
);
RESET ROLE;

DO $assert$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM payments.invoices
        WHERE invoice_no = 'inv_test_expire'
          AND status = 'EXPIRED'
          AND invoice_version = 2
    ) THEN
        RAISE EXCEPTION 'controlled expiry failed';
    END IF;
END
$assert$;

ROLLBACK;

\echo '002_invoice_security_negative.sql: PASS'
