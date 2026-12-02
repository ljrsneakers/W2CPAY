\set ON_ERROR_STOP on

BEGIN;

SELECT
    infra.uuid_v7() AS usd_id,
    infra.uuid_v7() AS usdt_id,
    infra.uuid_v7() AS asset_id,
    infra.uuid_v7() AS actor_id,
    infra.uuid_v7() AS merchant_id,
    infra.uuid_v7() AS store_id,
    infra.uuid_v7() AS wallet_id,
    infra.uuid_v7() AS pair_id,
    infra.uuid_v7() AS quote_id,
    infra.uuid_v7() AS intent_id,
    infra.uuid_v7() AS invoice_id,
    infra.uuid_v7() AS review_id,
    infra.uuid_v7() AS mfa_id
\gset

INSERT INTO pricing.currencies (
    id, code, kind, name, display_decimals, calculation_decimals
) VALUES
    (:'usd_id', 'USD', 'FIAT', 'US Dollar', 2, 8),
    (:'usdt_id', 'USDT', 'CRYPTO', 'Tether USD', 6, 18);

INSERT INTO chain.chain_assets (
    id, currency_id, network, chain_id, asset_code, token_standard,
    contract_address, contract_address_canonical, decimals, finality_policy
) VALUES (
    :'asset_id', :'usdt_id', 'TRON', 'mainnet', 'USDT', 'TRC20',
    'TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj',
    decode('41ea51342dabbb928ae1e576bd39eff8aaf070a8c6', 'hex'),
    6, 'SOLIDIFIED'
);

INSERT INTO auth.users (
    id, username, email, password_hash, role
) VALUES (
    :'actor_id',
    'manual-review-admin',
    'manual-review-admin@example.invalid',
    '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
    'SUPER_ADMIN'
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, default_pricing_currency_id
) VALUES (
    :'merchant_id', 'm_manual_review', 'Manual Review Merchant', :'usd_id'
);

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, default_pricing_currency_id
) VALUES (
    :'store_id', :'merchant_id', 's_manual_review',
    'Manual Review Store', 'manual-review.example.invalid', :'usd_id'
);

INSERT INTO wallet.wallets (
    id, merchant_id, chain_asset_id, network, asset, address,
    address_canonical, ownership_status, compliance_status,
    compliance_checked_at, compliance_valid_until
) VALUES (
    :'wallet_id', :'merchant_id', :'asset_id', 'TRON', 'USDT',
    'TManualReview111111111111111111111111',
    decode('412222222222222222222222222222222222222222', 'hex'),
    'VERIFIED', 'CLEAR', clock_timestamp(), clock_timestamp() + interval '15 minutes'
);

INSERT INTO pricing.exchange_rate_pairs (
    id, pricing_currency_id, payment_chain_asset_id,
    min_rate, max_rate, max_quote_age_seconds,
    max_source_deviation_bps, max_total_markup_bps,
    quote_commit_margin_seconds
) VALUES (
    :'pair_id', :'usd_id', :'asset_id',
    0.8, 1.2, 300, 100, 1000, 10
);

INSERT INTO pricing.exchange_rate_quotes (
    id, quote_no, pricing_currency_id, rate_pair_id, pair_config_version,
    payment_chain_asset_id, rate, source_name, min_rate_snapshot,
    max_rate_snapshot, source_observed_at, source_valid_until,
    quoted_pricing_amount, calculated_payment_amount, expires_at
) VALUES (
    :'quote_id', 'q_manual_review', :'usd_id', :'pair_id', 1,
    :'asset_id', 1, 'TEST', 0.8, 1.2,
    clock_timestamp(), clock_timestamp() + interval '5 minutes',
    25, 25, clock_timestamp() + interval '5 minutes'
);

INSERT INTO payments.payment_intents (
    id, payment_id, merchant_id, store_id, external_order_id,
    pricing_currency_id, pricing_currency_code, pricing_amount,
    invoice_attempt_count, request_fingerprint
) VALUES (
    :'intent_id', 'pi_manual_review', :'merchant_id', :'store_id',
    'order-manual-review', :'usd_id', 'USD', 25, 1, repeat('c', 64)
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
    :'invoice_id', 'inv_manual_review', :'intent_id', 1,
    :'merchant_id', :'store_id', :'wallet_id', :'asset_id',
    'TRON', 'USDT', 'TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj', 6,
    25, 25.0001, 25000000, 25000100,
    'TManualReview111111111111111111111111',
    decode('412222222222222222222222222222222222222222', 'hex'),
    :'quote_id', 1, 'TEST', clock_timestamp() + interval '5 minutes',
    decode(repeat('13', 32), 'hex'),
    decode(repeat('23', 24), 'hex'),
    decode(repeat('33', 12), 'hex'),
    1,
    clock_timestamp() + interval '15 minutes',
    clock_timestamp() + interval '1 day',
    clock_timestamp() + interval '2 days'
);

-- A state-owner write without same-version history/outbox is rejected by the
-- deferred constraint trigger. The inner subtransaction rolls back the bad
-- update after the expected error.
SET LOCAL ROLE w2cpay_state_owner;
DO $negative$
BEGIN
    BEGIN
        UPDATE payments.invoices
        SET status = 'MANUAL_REVIEW',
            review_required = true,
            invoice_version = invoice_version + 1,
            updated_at = clock_timestamp()
        WHERE invoice_no = 'inv_manual_review';

        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION
            'SECURITY TEST FAILED: transition without history/outbox committed';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
END
$negative$;

-- Now make the same transition with its mandatory evidence.
UPDATE payments.invoices
SET status = 'MANUAL_REVIEW',
    review_required = true,
    invoice_version = invoice_version + 1,
    updated_at = clock_timestamp()
WHERE invoice_no = 'inv_manual_review';

INSERT INTO payments.invoice_status_history (
    invoice_id, from_status, to_status, invoice_version,
    cause_type, actor_type, reason_code, reason
) VALUES (
    :'invoice_id', 'PENDING', 'MANUAL_REVIEW', 2,
    'SYSTEM', 'SYSTEM', 'TEST_REVIEW', 'test review opened without payment'
);

INSERT INTO infra.outbox_events (
    event_id, aggregate_type, aggregate_id, aggregate_version, event_type, payload
) VALUES (
    'evt_' || replace(infra.uuid_v7()::text, '-', ''),
    'INVOICE', :'invoice_id', 2, 'payment.manual_review',
    jsonb_build_object(
        'invoice_no', 'inv_manual_review',
        'status', 'MANUAL_REVIEW',
        'invoice_version', 2
    )
);
RESET ROLE;

INSERT INTO payments.manual_review_cases (
    id, case_no, merchant_id, store_id, invoice_id, reason_code,
    opened_from_status, watcher_safe_at, pending_chain_work
) VALUES (
    :'review_id', 'case_manual_review', :'merchant_id', :'store_id',
    :'invoice_id', 'NO_VALID_PAYMENT_TEST',
    'PENDING', clock_timestamp() - interval '1 minute', false
);

INSERT INTO auth.mfa_challenges (
    id, user_id, purpose, action_code, resource_type, resource_id,
    status, expires_at, consumed_at
) VALUES (
    :'mfa_id', :'actor_id', 'STEP_UP',
    'invoice.resolve_no_valid_payment', 'INVOICE', :'invoice_id',
    'CONSUMED', clock_timestamp() + interval '5 minutes', clock_timestamp()
);

SET LOCAL ROLE w2cpay_api_login;
DO $legacy_step_up_must_be_disabled$
BEGIN
    IF has_function_privilege(
        current_user,
        'payments.resolve_manual_review_no_valid_payment(uuid,bigint,uuid,uuid,character varying,text)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'legacy reusable STEP_UP resolver remained executable';
    END IF;
END
$legacy_step_up_must_be_disabled$;
RESET ROLE;

DO $assert$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM payments.invoices
        WHERE invoice_no = 'inv_manual_review'
          AND status = 'MANUAL_REVIEW'
          AND review_required
          AND invoice_version = 2
    ) THEN
        RAISE EXCEPTION
            'disabled legacy resolver mutated the manual-review Invoice';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM payments.manual_review_cases
        WHERE case_no = 'case_manual_review'
          AND status = 'OPEN'
          AND resolution_type IS NULL
    ) THEN
        RAISE EXCEPTION
            'disabled legacy resolver mutated the review case';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM audit.audit_logs
        WHERE action = 'invoice.resolve_no_valid_payment'
    ) THEN
        RAISE EXCEPTION
            'disabled legacy resolver emitted a false resolution audit';
    END IF;
END
$assert$;

SET CONSTRAINTS ALL IMMEDIATE;
ROLLBACK;

\echo '003_manual_review_security.sql: PASS'
