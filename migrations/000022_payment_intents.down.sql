-- Security-monotonic downgrade for the v23 PaymentIntent creation boundary.
--
-- Merchant API traffic must be quiesced first. Downgrade is refused while any
-- v23 PaymentIntent idempotency evidence exists; deleting that evidence would
-- make an Idempotency-Key reusable and is not a safe rollback.

BEGIN;

SET ROLE w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.create_payment_intent_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, bigint,
        uuid, varchar, uuid, varchar, uuid, varchar,
        varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
        jsonb, inet, uuid, integer, numeric, varchar, jsonb,
        timestamptz, timestamptz, timestamptz,
        integer, integer, integer, varchar, numeric,
        bytea, bytea, bytea, integer
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.claim_payment_intent_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, integer
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.mark_payment_intent_retryable_v1(
        uuid, bytea, character, uuid, bigint, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.load_payment_intent_creation_projection_v1(uuid, uuid)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.empty_payment_intent_creation_projection_v1()
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.round_payment_amount_v1(numeric, smallint, varchar)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION payments.create_payment_intent_v1(
    uuid, uuid, uuid, bigint, bigint, bigint, varchar,
    bytea, character, uuid, bigint,
    uuid, varchar, uuid, varchar, uuid, varchar,
    varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
    jsonb, inet, uuid, integer, numeric, varchar, jsonb,
    timestamptz, timestamptz, timestamptz,
    integer, integer, integer, varchar, numeric,
    bytea, bytea, bytea, integer
);
DROP FUNCTION payments.claim_payment_intent_v1(
    uuid, uuid, uuid, bigint, bigint, bigint, varchar,
    bytea, character, uuid, integer
);
DROP FUNCTION payments.mark_payment_intent_retryable_v1(
    uuid, bytea, character, uuid, bigint, varchar
);
DROP FUNCTION payments.load_payment_intent_creation_projection_v1(
    uuid, uuid
);
DROP FUNCTION payments.empty_payment_intent_creation_projection_v1();
DROP FUNCTION pricing.round_payment_amount_v1(
    numeric, smallint, varchar
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $refuse_evidence_destroying_downgrade$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.idempotency_records AS receipt
        WHERE receipt.route_scope = 'POST:/api/v1/payment-intents'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'cannot downgrade while v23 PaymentIntent idempotency evidence exists';
    END IF;
END
$refuse_evidence_destroying_downgrade$;

-- These were v23-only state-owner capabilities. Merchant/Currency grants used
-- by earlier Admin boundaries are deliberately not touched.
REVOKE SELECT, INSERT ON TABLE
    pricing.exchange_rate_quotes,
    payments.payment_intents,
    payments.amount_allocation_buckets,
    payments.invoice_amount_reservations,
    payments.idempotency_records
FROM w2cpay_state_owner;

REVOKE INSERT ON TABLE
    payments.invoices
FROM w2cpay_state_owner;

REVOKE SELECT ON TABLE
    wallet.wallets,
    wallet.store_wallets,
    wallet.wallet_daily_counters,
    payments.store_amount_suffix_policies
FROM w2cpay_state_owner;

REVOKE INSERT ON TABLE
    wallet.wallet_daily_counters,
    payments.idempotency_records
FROM w2cpay_state_owner;

REVOKE UPDATE (consumed_at)
ON TABLE pricing.exchange_rate_quotes FROM w2cpay_state_owner;

REVOKE UPDATE (
    current_pending_count,
    assignment_sequence,
    version,
    last_assigned_at,
    updated_at
) ON TABLE wallet.wallets FROM w2cpay_state_owner;

REVOKE UPDATE (
    reserved_amount_atomic,
    invoice_count,
    version,
    updated_at
) ON TABLE wallet.wallet_daily_counters FROM w2cpay_state_owner;

REVOKE UPDATE (
    current_invoice_id,
    invoice_attempt_count,
    updated_at
) ON TABLE payments.payment_intents FROM w2cpay_state_owner;

REVOKE UPDATE (
    active_reservation_count,
    next_cursor,
    version,
    updated_at
) ON TABLE payments.amount_allocation_buckets FROM w2cpay_state_owner;

REVOKE UPDATE (
    state,
    lease_owner,
    lease_generation,
    locked_until,
    attempt_count,
    last_error_code,
    resource_type,
    resource_id,
    response_status,
    response_headers_subset,
    response_body_ciphertext,
    response_body_nonce,
    response_key_version,
    response_digest,
    updated_at,
    completed_at
) ON TABLE payments.idempotency_records FROM w2cpay_state_owner;

REVOKE SELECT ON TABLE
    pricing.exchange_rate_pairs,
    chain.chain_assets
FROM w2cpay_state_owner;

DROP TABLE wallet.wallet_daily_counters;
DROP TABLE payments.store_amount_suffix_policies;

ALTER TABLE payments.idempotency_records
    DROP CONSTRAINT ck_idempotency_records_payment_order_scope,
    DROP COLUMN payment_external_order_id;

-- Never restore v4 direct API core-table access. A downgrade removes the
-- executable create boundary while preserving least privilege.
REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE
    pricing.exchange_rate_pairs,
    pricing.exchange_rate_quotes,
    wallet.wallets,
    wallet.store_wallets,
    payments.payment_intents,
    payments.invoices,
    payments.amount_allocation_buckets,
    payments.invoice_amount_reservations,
    payments.payment_allocations,
    payments.manual_review_cases,
    payments.invoice_status_history,
    payments.idempotency_records
FROM w2cpay_api;

REVOKE CREATE ON SCHEMA payments, pricing FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
