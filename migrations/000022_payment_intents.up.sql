-- PostgreSQL-authoritative PaymentIntent creation boundary.
--
-- This migration deliberately separates:
--   TxA: idempotency claim/replay before rate-provider or token work; and
--   TxB: fenced, atomic quote/Wallet/suffix/Invoice completion.
--
-- Pricing currencies remain generic: both FIAT and CRYPTO registry entries
-- are admitted through the same rate-pair checks. V1 settlement is restricted
-- to the official USDT TRC20 asset registered for TRON mainnet.

BEGIN;

SET ROLE w2cpay_table_owner;

DO $preflight_payment_intent_idempotency$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.idempotency_records AS receipt
        WHERE receipt.route_scope = 'POST:/api/v1/payment-intents'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'pre-v23 PaymentIntent idempotency receipts require explicit migration';
    END IF;
END
$preflight_payment_intent_idempotency$;

ALTER TABLE payments.idempotency_records
    ADD COLUMN payment_external_order_id varchar(128);

ALTER TABLE payments.idempotency_records
    ADD CONSTRAINT ck_idempotency_records_payment_order_scope CHECK (
        (
            route_scope = 'POST:/api/v1/payment-intents'
            AND payment_external_order_id IS NOT NULL
            AND payment_external_order_id = btrim(payment_external_order_id)
            AND char_length(payment_external_order_id) BETWEEN 1 AND 128
        )
        OR (
            route_scope <> 'POST:/api/v1/payment-intents'
            AND payment_external_order_id IS NULL
        )
    );

CREATE TABLE payments.store_amount_suffix_policies (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    store_id uuid NOT NULL
        REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    config_version bigint NOT NULL,
    suffix_min_atomic numeric(78,0) NOT NULL,
    suffix_max_atomic numeric(78,0) NOT NULL,
    suffix_step_atomic numeric(78,0) NOT NULL,
    soft_limit integer NOT NULL,
    hard_limit integer NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_store_amount_suffix_policy_version UNIQUE (
        store_id, chain_asset_id, config_version
    ),
    CONSTRAINT ck_store_amount_suffix_policy_version CHECK (
        config_version >= 1
    ),
    CONSTRAINT ck_store_amount_suffix_policy_range CHECK (
        suffix_min_atomic >= 1
        AND suffix_max_atomic >= suffix_min_atomic
        AND suffix_step_atomic >= 1
        AND mod(
            suffix_max_atomic - suffix_min_atomic,
            suffix_step_atomic
        ) = 0
        AND (
            (suffix_max_atomic - suffix_min_atomic)
            / suffix_step_atomic
        ) + 1 BETWEEN 1 AND 10000
    ),
    CONSTRAINT ck_store_amount_suffix_policy_capacity CHECK (
        soft_limit >= 1
        AND hard_limit >= soft_limit
        AND hard_limit <= (
            (
                suffix_max_atomic - suffix_min_atomic
            ) / suffix_step_atomic
        ) + 1
    ),
    CONSTRAINT ck_store_amount_suffix_policy_status CHECK (
        status IN ('ACTIVE', 'DISABLED')
    )
);

CREATE UNIQUE INDEX uq_active_store_amount_suffix_policy
    ON payments.store_amount_suffix_policies (
        store_id, chain_asset_id
    )
    WHERE status = 'ACTIVE';

CREATE TABLE wallet.wallet_daily_counters (
    wallet_id uuid NOT NULL
        REFERENCES wallet.wallets(id) ON DELETE RESTRICT,
    business_date date NOT NULL,
    timezone_snapshot varchar(64) NOT NULL,
    reserved_amount_atomic numeric(78,0) NOT NULL DEFAULT 0,
    confirmed_received_amount_atomic numeric(78,0) NOT NULL DEFAULT 0,
    invoice_count bigint NOT NULL DEFAULT 0,
    version bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (wallet_id, business_date),
    CONSTRAINT ck_wallet_daily_counters_timezone CHECK (
        char_length(timezone_snapshot) BETWEEN 1 AND 64
    ),
    CONSTRAINT ck_wallet_daily_counters_amounts CHECK (
        reserved_amount_atomic >= 0
        AND confirmed_received_amount_atomic >= 0
    ),
    CONSTRAINT ck_wallet_daily_counters_count CHECK (
        invoice_count >= 0
    ),
    CONSTRAINT ck_wallet_daily_counters_version CHECK (
        version >= 1
    )
);

COMMENT ON TABLE payments.store_amount_suffix_policies IS
    'Versioned Store/settlement-asset unique-amount policy; no suffix range is hidden in application code';
COMMENT ON TABLE wallet.wallet_daily_counters IS
    'Authoritative Wallet business-day reservation/receipt counter used by payment admission';
COMMENT ON COLUMN wallet.wallets.daily_limit IS
    'NULL means no proven limit policy and is fail-closed for new PaymentIntent assignment';

-- Normalize the legacy v4 broad API mutation grants. Relation revokes do not
-- remove historical column grants, so both forms are removed.
REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE
    pricing.exchange_rate_pairs,
    pricing.exchange_rate_quotes,
    wallet.wallets,
    wallet.store_wallets,
    wallet.wallet_daily_counters,
    payments.payment_intents,
    payments.invoices,
    payments.amount_allocation_buckets,
    payments.invoice_amount_reservations,
    payments.payment_allocations,
    payments.manual_review_cases,
    payments.invoice_status_history,
    payments.idempotency_records,
    payments.store_amount_suffix_policies
FROM w2cpay_api;

DO $normalize_payment_api_column_acls$
DECLARE
    v_relation regclass;
    v_columns text;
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
        SELECT string_agg(
            pg_catalog.quote_ident(attribute.attname),
            ', ' ORDER BY attribute.attnum
        )
        INTO v_columns
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = v_relation
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped;

        EXECUTE pg_catalog.format(
            'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
            'ON TABLE %2$s FROM w2cpay_api',
            v_columns,
            v_relation
        );
    END LOOP;
END
$normalize_payment_api_column_acls$;

GRANT SELECT ON TABLE
    payments.store_amount_suffix_policies,
    wallet.wallet_daily_counters
TO w2cpay_readonly;

-- Exact state-owner capabilities for the functions below. Runtime LOGIN roles
-- never inherit this NOLOGIN owner.
GRANT USAGE ON SCHEMA
    merchant, pricing, chain, wallet, payments, infra
TO w2cpay_state_owner;

GRANT SELECT ON TABLE
    merchant.merchants,
    merchant.stores,
    merchant.api_keys,
    pricing.currencies,
    pricing.exchange_rate_pairs,
    pricing.exchange_rate_quotes,
    chain.chain_assets,
    wallet.wallets,
    wallet.store_wallets,
    wallet.wallet_daily_counters,
    payments.payment_intents,
    payments.invoices,
    payments.amount_allocation_buckets,
    payments.invoice_amount_reservations,
    payments.idempotency_records,
    payments.store_amount_suffix_policies
TO w2cpay_state_owner;

GRANT INSERT ON TABLE
    pricing.exchange_rate_quotes,
    wallet.wallet_daily_counters,
    payments.payment_intents,
    payments.invoices,
    payments.amount_allocation_buckets,
    payments.invoice_amount_reservations,
    payments.idempotency_records
TO w2cpay_state_owner;

GRANT UPDATE (
    consumed_at
) ON TABLE pricing.exchange_rate_quotes TO w2cpay_state_owner;

GRANT UPDATE (
    current_pending_count,
    assignment_sequence,
    version,
    last_assigned_at,
    updated_at
) ON TABLE wallet.wallets TO w2cpay_state_owner;

GRANT UPDATE (
    reserved_amount_atomic,
    invoice_count,
    version,
    updated_at
) ON TABLE wallet.wallet_daily_counters TO w2cpay_state_owner;

GRANT UPDATE (
    current_invoice_id,
    invoice_attempt_count,
    updated_at
) ON TABLE payments.payment_intents TO w2cpay_state_owner;

GRANT UPDATE (
    active_reservation_count,
    next_cursor,
    version,
    updated_at
) ON TABLE payments.amount_allocation_buckets TO w2cpay_state_owner;

GRANT UPDATE (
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
) ON TABLE payments.idempotency_records TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA payments, pricing TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- Private loader for the immutable creation projection. It intentionally
-- returns PENDING/version=1/zero received amounts even if the live Invoice has
-- subsequently advanced. Idempotency replay must reproduce creation, not a
-- later payment-status query.
CREATE FUNCTION payments.load_payment_intent_creation_projection_v1(
    p_payment_intent_id uuid,
    p_store_id uuid
)
RETURNS TABLE (
    result_payment_intent_id uuid,
    result_invoice_id uuid,
    result_payment_id varchar,
    result_invoice_no varchar,
    result_attempt_no integer,
    result_invoice_status varchar,
    result_invoice_version bigint,
    result_external_order_id varchar,
    result_pricing_currency_code varchar,
    result_pricing_amount numeric,
    result_network varchar,
    result_asset varchar,
    result_token_contract varchar,
    result_payment_address varchar,
    result_base_payment_amount numeric,
    result_expected_payment_amount numeric,
    result_received_payment_amount numeric,
    result_confirmed_payment_amount numeric,
    result_exchange_rate numeric,
    result_rate_source varchar,
    result_quote_expires_at timestamptz,
    result_quote_locked_at timestamptz,
    result_expires_at timestamptz,
    result_checkout_token_hash bytea,
    result_checkout_token_ciphertext bytea,
    result_checkout_token_nonce bytea,
    result_checkout_token_key_version integer,
    result_payment_created_at timestamptz,
    result_invoice_created_at timestamptz,
    result_chain_id varchar,
    result_token_standard varchar
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, pricing, pg_temp
SET row_security = on
AS $function$
    SELECT
        payment_intent.id,
        invoice.id,
        payment_intent.payment_id,
        invoice.invoice_no,
        invoice.attempt_no,
        'PENDING'::varchar,
        1::bigint,
        payment_intent.external_order_id,
        payment_intent.pricing_currency_code,
        payment_intent.pricing_amount,
        invoice.network,
        invoice.asset,
        invoice.token_contract,
        invoice.payment_address,
        invoice.base_payment_amount,
        invoice.expected_payment_amount,
        0::numeric,
        0::numeric,
        invoice.exchange_rate,
        invoice.rate_source,
        quote.expires_at,
        quote.created_at,
        invoice.expires_at,
        invoice.checkout_token_hash,
        invoice.checkout_token_ciphertext,
        invoice.checkout_token_nonce,
        invoice.checkout_token_key_version,
        payment_intent.created_at,
        invoice.created_at,
        chain_asset.chain_id,
        chain_asset.token_standard
    FROM payments.payment_intents AS payment_intent
    JOIN payments.invoices AS invoice
      ON invoice.payment_intent_id = payment_intent.id
     AND invoice.attempt_no = 1
    JOIN pricing.exchange_rate_quotes AS quote
      ON quote.id = invoice.exchange_rate_quote_id
    JOIN chain.chain_assets AS chain_asset
      ON chain_asset.id = invoice.chain_asset_id
    WHERE payment_intent.id = p_payment_intent_id
      AND payment_intent.store_id = p_store_id
$function$;

-- TxA. This is called and committed before any Rate Provider request or
-- Checkout Token generation. A completed idempotency key or an already-known
-- Store/external-order identity returns the immutable creation projection.
CREATE FUNCTION payments.claim_payment_intent_v1(
    p_api_key_id uuid,
    p_expected_merchant_id uuid,
    p_expected_store_id uuid,
    p_expected_api_key_version bigint,
    p_expected_merchant_version bigint,
    p_expected_store_version bigint,
    p_external_order_id varchar,
    p_idempotency_key_hash bytea,
    p_request_fingerprint char(64),
    p_lease_owner uuid,
    p_lease_seconds integer
)
RETURNS TABLE (
    result_status text,
    result_lease_owner uuid,
    result_lease_generation bigint,
    result_locked_until timestamptz,
    result_payment_intent_id uuid,
    result_invoice_id uuid,
    result_payment_id varchar,
    result_invoice_no varchar,
    result_attempt_no integer,
    result_invoice_status varchar,
    result_invoice_version bigint,
    result_external_order_id varchar,
    result_pricing_currency_code varchar,
    result_pricing_amount numeric,
    result_network varchar,
    result_asset varchar,
    result_token_contract varchar,
    result_payment_address varchar,
    result_base_payment_amount numeric,
    result_expected_payment_amount numeric,
    result_received_payment_amount numeric,
    result_confirmed_payment_amount numeric,
    result_exchange_rate numeric,
    result_rate_source varchar,
    result_quote_expires_at timestamptz,
    result_quote_locked_at timestamptz,
    result_expires_at timestamptz,
    result_checkout_token_hash bytea,
    result_checkout_token_ciphertext bytea,
    result_checkout_token_nonce bytea,
    result_checkout_token_key_version integer,
    result_payment_created_at timestamptz,
    result_invoice_created_at timestamptz,
    result_chain_id varchar,
    result_token_standard varchar
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, merchant, payments, pricing, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
    v_merchant record;
    v_store record;
    v_key record;
    v_receipt payments.idempotency_records%ROWTYPE;
    v_existing_intent record;
    v_projection record;
    v_inserted boolean := false;
    v_locked_until timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_api_key_id IS NULL
       OR p_api_key_id = v_zero_uuid
       OR p_expected_merchant_id IS NULL
       OR p_expected_merchant_id = v_zero_uuid
       OR p_expected_store_id IS NULL
       OR p_expected_store_id = v_zero_uuid
       OR p_expected_api_key_version IS NULL
       OR p_expected_api_key_version < 1
       OR p_expected_merchant_version IS NULL
       OR p_expected_merchant_version < 1
       OR p_expected_store_version IS NULL
       OR p_expected_store_version < 1
       OR p_external_order_id IS NULL
       OR p_external_order_id IS DISTINCT FROM btrim(p_external_order_id)
       OR char_length(p_external_order_id) NOT BETWEEN 1 AND 128
       OR p_idempotency_key_hash IS NULL
       OR octet_length(p_idempotency_key_hash) <> 32
       OR p_idempotency_key_hash = decode(repeat('00', 32), 'hex')
       OR p_request_fingerprint IS NULL
       OR p_request_fingerprint !~ '^[0-9a-f]{64}$'
       OR p_lease_owner IS NULL
       OR p_lease_owner = v_zero_uuid
       OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 5 AND 120
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::uuid, NULL::bigint, NULL::timestamptz,
            NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
            NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
            NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
            NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
            NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
            NULL::timestamptz, NULL::timestamptz,
            NULL::varchar, NULL::varchar;
        RETURN;
    END IF;

    -- Canonical payment-admission lock order.
    SELECT
        merchant_row.status,
        merchant_row.version
    INTO v_merchant
    FROM merchant.merchants AS merchant_row
    WHERE merchant_row.id = p_expected_merchant_id
    FOR SHARE;

    SELECT
        store_row.status,
        store_row.version
    INTO v_store
    FROM merchant.stores AS store_row
    WHERE store_row.id = p_expected_store_id
      AND store_row.merchant_id = p_expected_merchant_id
    FOR SHARE;

    SELECT
        api_key.status,
        api_key.version,
        api_key.expires_at,
        api_key.permissions
    INTO v_key
    FROM merchant.api_keys AS api_key
    WHERE api_key.id = p_api_key_id
      AND api_key.merchant_id = p_expected_merchant_id
      AND api_key.store_id = p_expected_store_id
    FOR SHARE;

    IF v_merchant.status IS DISTINCT FROM 'ACTIVE'
       OR v_merchant.version IS DISTINCT FROM p_expected_merchant_version
       OR v_store.status IS DISTINCT FROM 'ACTIVE'
       OR v_store.version IS DISTINCT FROM p_expected_store_version
       OR v_key.status IS DISTINCT FROM 'ACTIVE'
       OR v_key.version IS DISTINCT FROM p_expected_api_key_version
       OR (
           v_key.expires_at IS NOT NULL
           AND v_key.expires_at <= v_now
       )
       OR NOT (
           'payment_intent.create' = ANY(
               COALESCE(v_key.permissions, ARRAY[]::text[])
           )
       )
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::uuid, NULL::bigint, NULL::timestamptz,
            NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
            NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
            NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
            NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
            NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
            NULL::timestamptz, NULL::timestamptz,
            NULL::varchar, NULL::varchar;
        RETURN;
    END IF;

    v_locked_until :=
        v_now + pg_catalog.make_interval(secs => p_lease_seconds);

    INSERT INTO payments.idempotency_records (
        id,
        store_id,
        route_scope,
        payment_external_order_id,
        idempotency_key_hash,
        request_fingerprint,
        state,
        lease_owner,
        lease_generation,
        locked_until,
        attempt_count,
        expires_at,
        created_at,
        updated_at
    ) VALUES (
        infra.uuid_v7(),
        p_expected_store_id,
        'POST:/api/v1/payment-intents',
        p_external_order_id,
        p_idempotency_key_hash,
        p_request_fingerprint,
        'IN_PROGRESS',
        p_lease_owner,
        1,
        v_locked_until,
        1,
        v_now + interval '30 days',
        v_now,
        v_now
    )
    ON CONFLICT (
        store_id, route_scope, idempotency_key_hash
    ) DO NOTHING;
    v_inserted := FOUND;

    SELECT receipt.*
    INTO v_receipt
    FROM payments.idempotency_records AS receipt
    WHERE receipt.store_id = p_expected_store_id
      AND receipt.route_scope = 'POST:/api/v1/payment-intents'
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'idempotency claim disappeared';
    END IF;

    IF v_receipt.request_fingerprint IS DISTINCT FROM
       p_request_fingerprint
    THEN
        RETURN QUERY SELECT
            'IDEMPOTENCY_CONFLICT'::text,
            NULL::uuid, NULL::bigint, NULL::timestamptz,
            NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
            NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
            NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
            NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
            NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
            NULL::timestamptz, NULL::timestamptz,
            NULL::varchar, NULL::varchar;
        RETURN;
    END IF;

    IF v_receipt.payment_external_order_id IS DISTINCT FROM
       p_external_order_id
    THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'PaymentIntent idempotency order binding is inconsistent';
    END IF;

    IF v_receipt.state = 'COMPLETED' THEN
        IF v_receipt.resource_type IS DISTINCT FROM 'PAYMENT_INTENT'
           OR v_receipt.resource_id IS NULL
           OR v_receipt.response_headers_subset IS DISTINCT FROM
              '{"mode":"RESOURCE_RECONSTRUCT_V1"}'::jsonb
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'completed PaymentIntent receipt is invalid';
        END IF;

        SELECT projection.*
        INTO v_projection
        FROM payments.load_payment_intent_creation_projection_v1(
            v_receipt.resource_id,
            p_expected_store_id
        ) AS projection;

        IF NOT FOUND
           OR v_receipt.response_body_ciphertext IS DISTINCT FROM
              v_projection.result_checkout_token_ciphertext
           OR v_receipt.response_body_nonce IS DISTINCT FROM
              v_projection.result_checkout_token_nonce
           OR v_receipt.response_key_version IS DISTINCT FROM
              v_projection.result_checkout_token_key_version
           OR v_receipt.response_digest IS DISTINCT FROM
              v_projection.result_checkout_token_hash
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'PaymentIntent replay evidence is inconsistent';
        END IF;

        RETURN QUERY SELECT
            'REPLAYED'::text,
            NULL::uuid, NULL::bigint, NULL::timestamptz,
            v_projection.result_payment_intent_id,
            v_projection.result_invoice_id,
            v_projection.result_payment_id,
            v_projection.result_invoice_no,
            v_projection.result_attempt_no,
            v_projection.result_invoice_status,
            v_projection.result_invoice_version,
            v_projection.result_external_order_id,
            v_projection.result_pricing_currency_code,
            v_projection.result_pricing_amount,
            v_projection.result_network,
            v_projection.result_asset,
            v_projection.result_token_contract,
            v_projection.result_payment_address,
            v_projection.result_base_payment_amount,
            v_projection.result_expected_payment_amount,
            v_projection.result_received_payment_amount,
            v_projection.result_confirmed_payment_amount,
            v_projection.result_exchange_rate,
            v_projection.result_rate_source,
            v_projection.result_quote_expires_at,
            v_projection.result_quote_locked_at,
            v_projection.result_expires_at,
            v_projection.result_checkout_token_hash,
            v_projection.result_checkout_token_ciphertext,
            v_projection.result_checkout_token_nonce,
            v_projection.result_checkout_token_key_version,
            v_projection.result_payment_created_at,
            v_projection.result_invoice_created_at,
            v_projection.result_chain_id,
            v_projection.result_token_standard;
        RETURN;
    END IF;

    -- A different Idempotency-Key for an already committed Store order is a
    -- replay only when the canonical command fingerprint is identical.
    SELECT
        payment_intent.id,
        payment_intent.request_fingerprint
    INTO v_existing_intent
    FROM payments.payment_intents AS payment_intent
    WHERE payment_intent.store_id = p_expected_store_id
      AND payment_intent.external_order_id = p_external_order_id
    FOR SHARE;

    IF FOUND THEN
        IF v_existing_intent.request_fingerprint IS DISTINCT FROM
           p_request_fingerprint
        THEN
            IF v_inserted THEN
                UPDATE payments.idempotency_records AS receipt
                SET state = 'RETRYABLE',
                    lease_owner = NULL,
                    locked_until = NULL,
                    last_error_code = 'EXTERNAL_ORDER_CONFLICT',
                    updated_at = v_now
                WHERE receipt.id = v_receipt.id;
            END IF;

            RETURN QUERY SELECT
                'EXTERNAL_ORDER_CONFLICT'::text,
                NULL::uuid, NULL::bigint, NULL::timestamptz,
                NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
                NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
                NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
                NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
                NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
                NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
                NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
                NULL::timestamptz, NULL::timestamptz,
                NULL::varchar, NULL::varchar;
            RETURN;
        END IF;

        SELECT projection.*
        INTO v_projection
        FROM payments.load_payment_intent_creation_projection_v1(
            v_existing_intent.id,
            p_expected_store_id
        ) AS projection;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'existing PaymentIntent creation projection is unavailable';
        END IF;

        UPDATE payments.idempotency_records AS receipt
        SET state = 'COMPLETED',
            lease_owner = NULL,
            locked_until = NULL,
            resource_type = 'PAYMENT_INTENT',
            resource_id = v_projection.result_payment_intent_id,
            response_status = 201,
            response_headers_subset =
                '{"mode":"RESOURCE_RECONSTRUCT_V1"}'::jsonb,
            response_body_ciphertext =
                v_projection.result_checkout_token_ciphertext,
            response_body_nonce =
                v_projection.result_checkout_token_nonce,
            response_key_version =
                v_projection.result_checkout_token_key_version,
            response_digest =
                v_projection.result_checkout_token_hash,
            updated_at = v_now,
            completed_at = v_now
        WHERE receipt.id = v_receipt.id;

        RETURN QUERY SELECT
            'REPLAYED'::text,
            NULL::uuid, NULL::bigint, NULL::timestamptz,
            v_projection.result_payment_intent_id,
            v_projection.result_invoice_id,
            v_projection.result_payment_id,
            v_projection.result_invoice_no,
            v_projection.result_attempt_no,
            v_projection.result_invoice_status,
            v_projection.result_invoice_version,
            v_projection.result_external_order_id,
            v_projection.result_pricing_currency_code,
            v_projection.result_pricing_amount,
            v_projection.result_network,
            v_projection.result_asset,
            v_projection.result_token_contract,
            v_projection.result_payment_address,
            v_projection.result_base_payment_amount,
            v_projection.result_expected_payment_amount,
            v_projection.result_received_payment_amount,
            v_projection.result_confirmed_payment_amount,
            v_projection.result_exchange_rate,
            v_projection.result_rate_source,
            v_projection.result_quote_expires_at,
            v_projection.result_quote_locked_at,
            v_projection.result_expires_at,
            v_projection.result_checkout_token_hash,
            v_projection.result_checkout_token_ciphertext,
            v_projection.result_checkout_token_nonce,
            v_projection.result_checkout_token_key_version,
            v_projection.result_payment_created_at,
            v_projection.result_invoice_created_at,
            v_projection.result_chain_id,
            v_projection.result_token_standard;
        RETURN;
    END IF;

    IF v_inserted
       OR (
           v_receipt.state = 'IN_PROGRESS'
           AND v_receipt.lease_owner = p_lease_owner
           AND v_receipt.locked_until > v_now
       )
    THEN
        RETURN QUERY SELECT
            'CLAIMED'::text,
            p_lease_owner,
            v_receipt.lease_generation,
            v_receipt.locked_until,
            NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
            NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
            NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
            NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
            NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
            NULL::timestamptz, NULL::timestamptz,
            NULL::varchar, NULL::varchar;
        RETURN;
    END IF;

    IF v_receipt.state = 'IN_PROGRESS'
       AND v_receipt.locked_until > v_now
    THEN
        RETURN QUERY SELECT
            'IN_PROGRESS'::text,
            NULL::uuid,
            NULL::bigint,
            v_receipt.locked_until,
            NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
            NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
            NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
            NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
            NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
            NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
            NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
            NULL::timestamptz, NULL::timestamptz,
            NULL::varchar, NULL::varchar;
        RETURN;
    END IF;

    -- Expired IN_PROGRESS and explicit RETRYABLE claims are fenced takeovers.
    UPDATE payments.idempotency_records AS receipt
    SET state = 'IN_PROGRESS',
        lease_owner = p_lease_owner,
        lease_generation = receipt.lease_generation + 1,
        locked_until = v_locked_until,
        attempt_count = receipt.attempt_count + 1,
        last_error_code = NULL,
        updated_at = v_now
    WHERE receipt.id = v_receipt.id
      AND (
          receipt.state = 'RETRYABLE'
          OR (
              receipt.state = 'IN_PROGRESS'
              AND receipt.locked_until <= v_now
          )
      )
    RETURNING receipt.*
    INTO v_receipt;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '40001',
            MESSAGE = 'idempotency takeover lost serialization';
    END IF;

    RETURN QUERY SELECT
        'CLAIMED'::text,
        p_lease_owner,
        v_receipt.lease_generation,
        v_receipt.locked_until,
        NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
        NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
        NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
        NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
        NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
        NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
        NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
        NULL::timestamptz, NULL::timestamptz,
        NULL::varchar, NULL::varchar;
END
$function$;

CREATE FUNCTION payments.mark_payment_intent_retryable_v1(
    p_store_id uuid,
    p_idempotency_key_hash bytea,
    p_request_fingerprint char(64),
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_error_code varchar
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_updated boolean;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_store_id IS NULL
       OR p_idempotency_key_hash IS NULL
       OR octet_length(p_idempotency_key_hash) <> 32
       OR p_request_fingerprint IS NULL
       OR p_request_fingerprint !~ '^[0-9a-f]{64}$'
       OR p_lease_owner IS NULL
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
       OR p_error_code IS NULL
       OR p_error_code !~ '^[A-Z][A-Z0-9_]{2,63}$'
    THEN
        RETURN 'INELIGIBLE';
    END IF;

    UPDATE payments.idempotency_records AS receipt
    SET state = 'RETRYABLE',
        lease_owner = NULL,
        locked_until = NULL,
        last_error_code = p_error_code,
        updated_at = statement_timestamp()
    WHERE receipt.store_id = p_store_id
      AND receipt.route_scope = 'POST:/api/v1/payment-intents'
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
      AND receipt.request_fingerprint = p_request_fingerprint
      AND receipt.state = 'IN_PROGRESS'
      AND receipt.lease_owner = p_lease_owner
      AND receipt.lease_generation = p_lease_generation;
    v_updated := FOUND;

    IF v_updated THEN
        RETURN 'RETRYABLE';
    END IF;
    RETURN 'LOST_LEASE';
END
$function$;

CREATE FUNCTION pricing.round_payment_amount_v1(
    p_amount numeric,
    p_decimals smallint,
    p_rounding_mode varchar
)
RETURNS numeric
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_factor numeric;
    v_scaled numeric;
    v_floor numeric;
    v_fraction numeric;
    v_rounded numeric;
BEGIN
    IF p_amount <= 0
       OR p_decimals NOT BETWEEN 0 AND 18
       OR p_rounding_mode NOT IN ('CEILING', 'HALF_UP', 'HALF_EVEN')
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'invalid payment rounding input';
    END IF;

    v_factor := power(10::numeric, p_decimals);
    v_scaled := p_amount * v_factor;

    IF p_rounding_mode = 'CEILING' THEN
        v_rounded := ceil(v_scaled);
    ELSIF p_rounding_mode = 'HALF_UP' THEN
        v_rounded := round(v_scaled, 0);
    ELSE
        v_floor := floor(v_scaled);
        v_fraction := v_scaled - v_floor;
        IF v_fraction < 0.5 THEN
            v_rounded := v_floor;
        ELSIF v_fraction > 0.5 THEN
            v_rounded := v_floor + 1;
        ELSIF mod(v_floor, 2) = 0 THEN
            v_rounded := v_floor;
        ELSE
            v_rounded := v_floor + 1;
        END IF;
    END IF;

    RETURN v_rounded / v_factor;
END
$function$;

-- Typed NULL projection keeps business-error branches unambiguous without
-- using JSON numbers or float carriers.
CREATE FUNCTION payments.empty_payment_intent_creation_projection_v1()
RETURNS TABLE (
    result_payment_intent_id uuid,
    result_invoice_id uuid,
    result_payment_id varchar,
    result_invoice_no varchar,
    result_attempt_no integer,
    result_invoice_status varchar,
    result_invoice_version bigint,
    result_external_order_id varchar,
    result_pricing_currency_code varchar,
    result_pricing_amount numeric,
    result_network varchar,
    result_asset varchar,
    result_token_contract varchar,
    result_payment_address varchar,
    result_base_payment_amount numeric,
    result_expected_payment_amount numeric,
    result_received_payment_amount numeric,
    result_confirmed_payment_amount numeric,
    result_exchange_rate numeric,
    result_rate_source varchar,
    result_quote_expires_at timestamptz,
    result_quote_locked_at timestamptz,
    result_expires_at timestamptz,
    result_checkout_token_hash bytea,
    result_checkout_token_ciphertext bytea,
    result_checkout_token_nonce bytea,
    result_checkout_token_key_version integer,
    result_payment_created_at timestamptz,
    result_invoice_created_at timestamptz,
    result_chain_id varchar,
    result_token_standard varchar
)
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        NULL::uuid, NULL::uuid, NULL::varchar, NULL::varchar,
        NULL::integer, NULL::varchar, NULL::bigint, NULL::varchar,
        NULL::varchar, NULL::numeric, NULL::varchar, NULL::varchar,
        NULL::varchar, NULL::varchar, NULL::numeric, NULL::numeric,
        NULL::numeric, NULL::numeric, NULL::numeric, NULL::varchar,
        NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
        NULL::bytea, NULL::bytea, NULL::bytea, NULL::integer,
        NULL::timestamptz, NULL::timestamptz,
        NULL::varchar, NULL::varchar
$function$;

-- TxB. The caller obtains the quote candidate and generates opaque identifiers
-- and AEAD Checkout material only after TxA returned CLAIMED. This function
-- performs no network I/O and accepts no callback URL.
CREATE FUNCTION payments.create_payment_intent_v1(
    p_api_key_id uuid,
    p_expected_merchant_id uuid,
    p_expected_store_id uuid,
    p_expected_api_key_version bigint,
    p_expected_merchant_version bigint,
    p_expected_store_version bigint,
    p_external_order_id varchar,
    p_idempotency_key_hash bytea,
    p_request_fingerprint char(64),
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_payment_intent_id uuid,
    p_payment_id varchar,
    p_invoice_id uuid,
    p_invoice_no varchar,
    p_quote_id uuid,
    p_quote_no varchar,
    p_pricing_currency_code varchar,
    p_pricing_amount numeric,
    p_network varchar,
    p_asset varchar,
    p_description varchar,
    p_webhook_endpoint_no varchar,
    p_return_url text,
    p_expires_in integer,
    p_metadata jsonb,
    p_client_ip inet,
    p_rate_pair_id uuid,
    p_pair_config_version integer,
    p_rate numeric,
    p_source_name varchar,
    p_source_rates jsonb,
    p_source_observed_at timestamptz,
    p_source_valid_until timestamptz,
    p_quote_expires_at timestamptz,
    p_platform_markup_bps integer,
    p_merchant_markup_bps integer,
    p_store_markup_bps integer,
    p_rounding_mode varchar,
    p_calculated_payment_amount numeric,
    p_checkout_token_hash bytea,
    p_checkout_token_ciphertext bytea,
    p_checkout_token_nonce bytea,
    p_checkout_token_key_version integer
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean,
    result_payment_intent_id uuid,
    result_invoice_id uuid,
    result_payment_id varchar,
    result_invoice_no varchar,
    result_attempt_no integer,
    result_invoice_status varchar,
    result_invoice_version bigint,
    result_external_order_id varchar,
    result_pricing_currency_code varchar,
    result_pricing_amount numeric,
    result_network varchar,
    result_asset varchar,
    result_token_contract varchar,
    result_payment_address varchar,
    result_base_payment_amount numeric,
    result_expected_payment_amount numeric,
    result_received_payment_amount numeric,
    result_confirmed_payment_amount numeric,
    result_exchange_rate numeric,
    result_rate_source varchar,
    result_quote_expires_at timestamptz,
    result_quote_locked_at timestamptz,
    result_expires_at timestamptz,
    result_checkout_token_hash bytea,
    result_checkout_token_ciphertext bytea,
    result_checkout_token_nonce bytea,
    result_checkout_token_key_version integer,
    result_payment_created_at timestamptz,
    result_invoice_created_at timestamptz,
    result_chain_id varchar,
    result_token_standard varchar
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path =
    pg_catalog, merchant, pricing, chain, wallet, payments, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
    v_uuid_v7_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_official_contract constant varchar :=
        'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
    v_official_contract_canonical constant bytea :=
        decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex');
    v_merchant record;
    v_store record;
    v_key record;
    v_receipt payments.idempotency_records%ROWTYPE;
    v_existing_intent record;
    v_projection record;
    v_currency record;
    v_pair record;
    v_chain_asset record;
    v_settlement_currency record;
    v_policy record;
    v_wallet record;
    v_counter wallet.wallet_daily_counters%ROWTYPE;
    v_bucket payments.amount_allocation_buckets%ROWTYPE;
    v_business_date date;
    v_scale numeric;
    v_unrounded_payment_amount numeric;
    v_calculated_payment_amount numeric;
    v_base_amount_atomic numeric;
    v_expected_amount_atomic numeric;
    v_expected_payment_amount numeric;
    v_suffix_atomic numeric;
    v_suffix_index integer;
    v_probe integer;
    v_capacity integer;
    v_actual_bucket_count integer;
    v_actual_pending_count integer;
    v_actual_daily_reserved numeric;
    v_selected boolean := false;
    v_invoice_expires_at timestamptz;
    v_matching_until timestamptz;
    v_effective_return_url text;
    v_effective_expires_in integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_api_key_id IS NULL
       OR p_api_key_id = v_zero_uuid
       OR p_expected_merchant_id IS NULL
       OR p_expected_merchant_id = v_zero_uuid
       OR p_expected_store_id IS NULL
       OR p_expected_store_id = v_zero_uuid
       OR p_expected_api_key_version IS NULL
       OR p_expected_api_key_version < 1
       OR p_expected_merchant_version IS NULL
       OR p_expected_merchant_version < 1
       OR p_expected_store_version IS NULL
       OR p_expected_store_version < 1
       OR p_external_order_id IS NULL
       OR p_external_order_id IS DISTINCT FROM btrim(p_external_order_id)
       OR char_length(p_external_order_id) NOT BETWEEN 1 AND 128
       OR p_idempotency_key_hash IS NULL
       OR octet_length(p_idempotency_key_hash) <> 32
       OR p_idempotency_key_hash = decode(repeat('00', 32), 'hex')
       OR p_request_fingerprint IS NULL
       OR p_request_fingerprint !~ '^[0-9a-f]{64}$'
       OR p_lease_owner IS NULL
       OR p_lease_owner = v_zero_uuid
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
    THEN
        RETURN QUERY
        SELECT 'INELIGIBLE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    -- Revalidate the authentication snapshot in the canonical parent order.
    SELECT
        merchant_row.status,
        merchant_row.version,
        merchant_row.timezone,
        merchant_row.default_markup_bps
    INTO v_merchant
    FROM merchant.merchants AS merchant_row
    WHERE merchant_row.id = p_expected_merchant_id
    FOR SHARE;

    SELECT
        store_row.status,
        store_row.version,
        store_row.success_url,
        store_row.invoice_ttl_seconds,
        store_row.late_payment_window_seconds,
        store_row.markup_bps
    INTO v_store
    FROM merchant.stores AS store_row
    WHERE store_row.id = p_expected_store_id
      AND store_row.merchant_id = p_expected_merchant_id
    FOR SHARE;

    SELECT
        api_key.status,
        api_key.version,
        api_key.expires_at,
        api_key.permissions
    INTO v_key
    FROM merchant.api_keys AS api_key
    WHERE api_key.id = p_api_key_id
      AND api_key.merchant_id = p_expected_merchant_id
      AND api_key.store_id = p_expected_store_id
    FOR SHARE;

    IF v_merchant.status IS DISTINCT FROM 'ACTIVE'
       OR v_merchant.version IS DISTINCT FROM p_expected_merchant_version
       OR v_store.status IS DISTINCT FROM 'ACTIVE'
       OR v_store.version IS DISTINCT FROM p_expected_store_version
       OR v_key.status IS DISTINCT FROM 'ACTIVE'
       OR v_key.version IS DISTINCT FROM p_expected_api_key_version
       OR (
           v_key.expires_at IS NOT NULL
           AND v_key.expires_at <= v_now
       )
       OR NOT (
           'payment_intent.create' = ANY(
               COALESCE(v_key.permissions, ARRAY[]::text[])
           )
       )
    THEN
        RETURN QUERY
        SELECT 'INELIGIBLE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    SELECT receipt.*
    INTO v_receipt
    FROM payments.idempotency_records AS receipt
    WHERE receipt.store_id = p_expected_store_id
      AND receipt.route_scope = 'POST:/api/v1/payment-intents'
      AND receipt.idempotency_key_hash = p_idempotency_key_hash
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY
        SELECT 'LOST_LEASE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    IF v_receipt.request_fingerprint IS DISTINCT FROM
       p_request_fingerprint
    THEN
        RETURN QUERY
        SELECT 'IDEMPOTENCY_CONFLICT'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    IF v_receipt.payment_external_order_id IS DISTINCT FROM
       p_external_order_id
    THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'PaymentIntent idempotency order binding is inconsistent';
    END IF;

    IF v_receipt.state = 'COMPLETED' THEN
        IF v_receipt.resource_type IS DISTINCT FROM 'PAYMENT_INTENT'
           OR v_receipt.resource_id IS NULL
           OR v_receipt.response_headers_subset IS DISTINCT FROM
              '{"mode":"RESOURCE_RECONSTRUCT_V1"}'::jsonb
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'completed PaymentIntent receipt is invalid';
        END IF;

        SELECT projection.*
        INTO v_projection
        FROM payments.load_payment_intent_creation_projection_v1(
            v_receipt.resource_id,
            p_expected_store_id
        ) AS projection;

        IF NOT FOUND
           OR v_receipt.response_body_ciphertext IS DISTINCT FROM
              v_projection.result_checkout_token_ciphertext
           OR v_receipt.response_body_nonce IS DISTINCT FROM
              v_projection.result_checkout_token_nonce
           OR v_receipt.response_key_version IS DISTINCT FROM
              v_projection.result_checkout_token_key_version
           OR v_receipt.response_digest IS DISTINCT FROM
              v_projection.result_checkout_token_hash
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'PaymentIntent replay evidence is inconsistent';
        END IF;

        RETURN QUERY
        SELECT 'REPLAYED'::text, true, projection.*
        FROM payments.load_payment_intent_creation_projection_v1(
            v_receipt.resource_id,
            p_expected_store_id
        ) AS projection;
        RETURN;
    END IF;

    IF v_receipt.state IS DISTINCT FROM 'IN_PROGRESS'
       OR v_receipt.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_receipt.lease_generation IS DISTINCT FROM p_lease_generation
       OR v_receipt.locked_until IS NULL
       OR v_receipt.locked_until <= v_now
    THEN
        RETURN QUERY
        SELECT 'LOST_LEASE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    -- Different Idempotency-Keys for one Store order serialize here. The lock
    -- is transaction-scoped and never outlives this short core transaction.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            p_expected_store_id::text
            || ':'
            || char_length(p_external_order_id)::text
            || ':'
            || p_external_order_id,
            1463898691
        )
    );

    SELECT
        payment_intent.id,
        payment_intent.request_fingerprint
    INTO v_existing_intent
    FROM payments.payment_intents AS payment_intent
    WHERE payment_intent.store_id = p_expected_store_id
      AND payment_intent.external_order_id = p_external_order_id
    FOR SHARE;

    IF FOUND THEN
        IF v_existing_intent.request_fingerprint IS DISTINCT FROM
           p_request_fingerprint
        THEN
            UPDATE payments.idempotency_records AS receipt
            SET state = 'RETRYABLE',
                lease_owner = NULL,
                locked_until = NULL,
                last_error_code = 'EXTERNAL_ORDER_CONFLICT',
                updated_at = v_now
            WHERE receipt.id = v_receipt.id
              AND receipt.lease_owner = p_lease_owner
              AND receipt.lease_generation = p_lease_generation;

            RETURN QUERY
            SELECT
                'EXTERNAL_ORDER_CONFLICT'::text,
                false,
                empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

        SELECT projection.*
        INTO v_projection
        FROM payments.load_payment_intent_creation_projection_v1(
            v_existing_intent.id,
            p_expected_store_id
        ) AS projection;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'existing PaymentIntent creation projection is unavailable';
        END IF;

        UPDATE payments.idempotency_records AS receipt
        SET state = 'COMPLETED',
            lease_owner = NULL,
            locked_until = NULL,
            resource_type = 'PAYMENT_INTENT',
            resource_id = v_projection.result_payment_intent_id,
            response_status = 201,
            response_headers_subset =
                '{"mode":"RESOURCE_RECONSTRUCT_V1"}'::jsonb,
            response_body_ciphertext =
                v_projection.result_checkout_token_ciphertext,
            response_body_nonce =
                v_projection.result_checkout_token_nonce,
            response_key_version =
                v_projection.result_checkout_token_key_version,
            response_digest =
                v_projection.result_checkout_token_hash,
            updated_at = v_now,
            completed_at = v_now
        WHERE receipt.id = v_receipt.id
          AND receipt.lease_owner = p_lease_owner
          AND receipt.lease_generation = p_lease_generation;

        IF NOT FOUND THEN
            RETURN QUERY
            SELECT 'LOST_LEASE'::text, false, empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

        RETURN QUERY
        SELECT 'REPLAYED'::text, true, projection.*
        FROM payments.load_payment_intent_creation_projection_v1(
            v_existing_intent.id,
            p_expected_store_id
        ) AS projection;
        RETURN;
    END IF;

    v_effective_return_url := COALESCE(p_return_url, v_store.success_url);
    v_effective_expires_in := CASE
        WHEN p_expires_in = 0 THEN v_store.invoice_ttl_seconds
        ELSE p_expires_in
    END;

    -- The Webhook endpoint aggregate is intentionally not invented in this
    -- phase. Until an owned ACTIVE endpoint can be verified, non-NULL input
    -- has a stable fail-closed result and is never silently ignored.
    IF p_webhook_endpoint_no IS NOT NULL THEN
        RETURN QUERY
        SELECT
            'WEBHOOK_ENDPOINT_NOT_ALLOWED'::text,
            false,
            empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    IF p_return_url IS NOT NULL
       AND p_return_url IS DISTINCT FROM v_store.success_url
    THEN
        RETURN QUERY
        SELECT
            'RETURN_URL_NOT_ALLOWED'::text,
            false,
            empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    IF p_payment_intent_id IS NULL
       OR p_payment_intent_id::text !~ v_uuid_v7_pattern
       OR p_invoice_id IS NULL
       OR p_invoice_id::text !~ v_uuid_v7_pattern
       OR p_quote_id IS NULL
       OR p_quote_id::text !~ v_uuid_v7_pattern
       OR p_payment_intent_id IN (p_invoice_id, p_quote_id)
       OR p_invoice_id = p_quote_id
       OR p_payment_id IS NULL
       OR p_payment_id !~ '^pi_[0-9A-HJKMNP-TV-Z]{26}$'
       OR p_invoice_no IS NULL
       OR p_invoice_no !~ '^inv_[0-9A-HJKMNP-TV-Z]{26}$'
       OR p_quote_no IS NULL
       OR p_quote_no !~ '^q_[0-9A-HJKMNP-TV-Z]{26}$'
       OR p_pricing_currency_code IS NULL
       OR p_pricing_currency_code !~ '^[A-Z0-9]{2,20}$'
       OR p_pricing_amount IS NULL
       OR p_pricing_amount <= 0
       OR p_pricing_amount >= power(10::numeric, 20)
       OR p_network IS DISTINCT FROM 'TRON'
       OR p_asset IS DISTINCT FROM 'USDT'
       OR (
           p_description IS NOT NULL
           AND char_length(p_description) > 500
       )
       OR p_expires_in IS NULL
       OR (
           p_expires_in <> 0
           AND p_expires_in NOT BETWEEN
               60 AND v_store.invoice_ttl_seconds
       )
       OR p_metadata IS NULL
       OR jsonb_typeof(p_metadata) <> 'object'
       OR pg_column_size(p_metadata) > 16384
       OR p_client_ip IS NULL
       OR family(p_client_ip) NOT IN (4, 6)
       OR (
           family(p_client_ip) = 4
           AND masklen(p_client_ip) <> 32
       )
       OR (
           family(p_client_ip) = 6
           AND (
               masklen(p_client_ip) <> 128
               OR p_client_ip <<= '::/96'::cidr
               OR p_client_ip <<= '::ffff:0:0/96'::cidr
           )
       )
       OR p_checkout_token_hash IS NULL
       OR octet_length(p_checkout_token_hash) <> 32
       OR p_checkout_token_hash = decode(repeat('00', 32), 'hex')
       OR p_checkout_token_ciphertext IS NULL
       OR octet_length(p_checkout_token_ciphertext) NOT BETWEEN 16 AND 1024
       OR p_checkout_token_nonce IS NULL
       OR octet_length(p_checkout_token_nonce) <> 12
       OR p_checkout_token_nonce = decode(repeat('00', 12), 'hex')
       OR p_checkout_token_key_version IS NULL
       OR p_checkout_token_key_version < 1
    THEN
        RETURN QUERY
        SELECT 'INELIGIBLE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    SELECT
        currency.id,
        currency.code,
        currency.kind,
        currency.calculation_decimals,
        currency.status
    INTO v_currency
    FROM pricing.currencies AS currency
    WHERE currency.code = p_pricing_currency_code;

    IF NOT FOUND
       OR v_currency.status IS DISTINCT FROM 'ACTIVE'
       OR v_currency.kind NOT IN ('FIAT', 'CRYPTO')
       OR p_pricing_amount * power(
           10::numeric,
           v_currency.calculation_decimals
       ) <> trunc(
           p_pricing_amount * power(
               10::numeric,
               v_currency.calculation_decimals
           )
       )
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    SELECT
        pair.*
    INTO v_pair
    FROM pricing.exchange_rate_pairs AS pair
    WHERE pair.id = p_rate_pair_id
      AND pair.pricing_currency_id = v_currency.id;

    IF NOT FOUND
       OR v_pair.status IS DISTINCT FROM 'ACTIVE'
       OR v_pair.config_version IS DISTINCT FROM p_pair_config_version
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    SELECT
        chain_asset.*
    INTO v_chain_asset
    FROM chain.chain_assets AS chain_asset
    WHERE chain_asset.id = v_pair.payment_chain_asset_id;

    SELECT
        currency.code,
        currency.kind,
        currency.status
    INTO v_settlement_currency
    FROM pricing.currencies AS currency
    WHERE currency.id = v_chain_asset.currency_id;

    IF v_chain_asset.status IS DISTINCT FROM 'ACTIVE'
       OR v_chain_asset.network IS DISTINCT FROM 'TRON'
       OR lower(v_chain_asset.chain_id) IS DISTINCT FROM 'mainnet'
       OR v_chain_asset.asset_code IS DISTINCT FROM 'USDT'
       OR v_chain_asset.token_standard IS DISTINCT FROM 'TRC20'
       OR v_chain_asset.contract_address IS DISTINCT FROM
          v_official_contract
       OR v_chain_asset.contract_address_canonical IS DISTINCT FROM
          v_official_contract_canonical
       OR v_chain_asset.decimals IS DISTINCT FROM 6
       OR v_chain_asset.finality_policy IS DISTINCT FROM 'SOLIDIFIED'
       OR v_settlement_currency.code IS DISTINCT FROM 'USDT'
       OR v_settlement_currency.kind IS DISTINCT FROM 'CRYPTO'
       OR v_settlement_currency.status IS DISTINCT FROM 'ACTIVE'
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    IF p_rate IS NULL
       OR p_rate <= 0
       OR p_rate < v_pair.min_rate
       OR p_rate > v_pair.max_rate
       OR p_rate >= power(10::numeric, 20)
       OR p_rate * power(10::numeric, 18) <>
          trunc(p_rate * power(10::numeric, 18))
       OR p_source_name IS NULL
       OR p_source_name IS DISTINCT FROM btrim(p_source_name)
       OR char_length(p_source_name) NOT BETWEEN 1 AND 80
       OR p_source_rates IS NULL
       OR jsonb_typeof(p_source_rates) <> 'array'
       OR pg_column_size(p_source_rates) > 16384
       OR jsonb_array_length(p_source_rates) NOT BETWEEN
          v_pair.min_source_count AND 16
       OR p_source_observed_at IS NULL
       OR p_source_observed_at > v_now + interval '30 seconds'
       OR p_source_observed_at <
          v_now - pg_catalog.make_interval(
              secs => v_pair.max_quote_age_seconds
          )
       OR p_source_valid_until IS NULL
       OR p_source_valid_until <= p_source_observed_at
       OR p_source_valid_until >
          p_source_observed_at + pg_catalog.make_interval(
              secs => v_pair.max_quote_age_seconds
          )
       OR p_quote_expires_at IS NULL
       OR p_quote_expires_at > p_source_valid_until
       OR p_quote_expires_at <=
          v_now + pg_catalog.make_interval(
              secs => v_pair.quote_commit_margin_seconds
          )
       OR p_platform_markup_bps IS DISTINCT FROM 0
       OR p_merchant_markup_bps IS DISTINCT FROM
          v_merchant.default_markup_bps
       OR p_store_markup_bps IS DISTINCT FROM v_store.markup_bps
       OR p_platform_markup_bps + p_merchant_markup_bps
          + p_store_markup_bps > v_pair.max_total_markup_bps
       OR p_rounding_mode NOT IN ('CEILING', 'HALF_UP', 'HALF_EVEN')
       OR p_calculated_payment_amount IS NULL
       OR p_calculated_payment_amount <= 0
       OR p_calculated_payment_amount >= power(10::numeric, 20)
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_source_rates) AS source_rate(value)
        WHERE jsonb_typeof(source_rate.value) <> 'object'
           OR jsonb_typeof(source_rate.value->'source') <> 'string'
           OR char_length(source_rate.value->>'source') NOT BETWEEN 1 AND 80
           OR jsonb_typeof(source_rate.value->'trust_domain') <> 'string'
           OR char_length(source_rate.value->>'trust_domain')
              NOT BETWEEN 1 AND 120
           OR CASE
               WHEN jsonb_typeof(source_rate.value->'rate') = 'string'
                AND (source_rate.value->>'rate')
                    ~ '^(0|[1-9][0-9]{0,19})(\.[0-9]{1,18})?$'
               THEN
                   (source_rate.value->>'rate')::numeric <= 0
                   OR (
                       abs(
                           (source_rate.value->>'rate')::numeric
                           - p_rate
                       ) * 10000 / p_rate
                   ) > v_pair.max_source_deviation_bps
               ELSE true
           END
    )
       OR (
           SELECT count(DISTINCT source_rate.value->>'source')
           FROM jsonb_array_elements(p_source_rates)
               AS source_rate(value)
       ) < v_pair.min_source_count
       OR (
           SELECT count(DISTINCT source_rate.value->>'trust_domain')
           FROM jsonb_array_elements(p_source_rates)
               AS source_rate(value)
       ) < v_pair.min_source_count
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    v_unrounded_payment_amount :=
        (p_pricing_amount / p_rate)
        * (
            10000
            + p_platform_markup_bps
            + p_merchant_markup_bps
            + p_store_markup_bps
        ) / 10000;
    v_calculated_payment_amount :=
        pricing.round_payment_amount_v1(
            v_unrounded_payment_amount,
            v_chain_asset.decimals,
            p_rounding_mode
        );

    IF p_calculated_payment_amount IS DISTINCT FROM
       v_calculated_payment_amount
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    v_scale := power(10::numeric, v_chain_asset.decimals);
    v_base_amount_atomic := v_calculated_payment_amount * v_scale;
    IF v_base_amount_atomic <> trunc(v_base_amount_atomic)
       OR v_base_amount_atomic <= 0
    THEN
        RETURN QUERY
        SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    SELECT policy.*
    INTO v_policy
    FROM payments.store_amount_suffix_policies AS policy
    WHERE policy.store_id = p_expected_store_id
      AND policy.chain_asset_id = v_chain_asset.id
      AND policy.status = 'ACTIVE';

    IF NOT FOUND THEN
        RETURN QUERY
        SELECT 'CAPACITY_UNAVAILABLE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    v_capacity := (
        (
            v_policy.suffix_max_atomic - v_policy.suffix_min_atomic
        ) / v_policy.suffix_step_atomic
    )::integer + 1;
    v_business_date :=
        (v_now AT TIME ZONE v_merchant.timezone)::date;
    v_invoice_expires_at :=
        v_now + pg_catalog.make_interval(secs => v_effective_expires_in);
    v_matching_until :=
        v_invoice_expires_at + pg_catalog.make_interval(
            secs => v_store.late_payment_window_seconds
        );

    -- A bounded candidate loop avoids an unbounded lock convoy. Locked Wallets
    -- are skipped; each selected Wallet is rechecked under its row lock.
    FOR v_wallet IN
        SELECT wallet_row.*
        FROM wallet.wallets AS wallet_row
        JOIN wallet.store_wallets AS store_wallet
          ON store_wallet.wallet_id = wallet_row.id
         AND store_wallet.store_id = p_expected_store_id
         AND store_wallet.status = 'ACTIVE'
        WHERE wallet_row.merchant_id = p_expected_merchant_id
          AND wallet_row.chain_asset_id = v_chain_asset.id
          AND wallet_row.network = 'TRON'
          AND wallet_row.asset = 'USDT'
          AND wallet_row.address ~
              '^T[1-9A-HJ-NP-Za-km-z]{33}$'
          AND octet_length(wallet_row.address_canonical) = 21
          AND get_byte(wallet_row.address_canonical, 0) = 65
          AND wallet_row.status = 'ACTIVE'
          AND wallet_row.health_status = 'HEALTHY'
          AND wallet_row.ownership_status IN ('VERIFIED', 'EXEMPTED')
          AND wallet_row.compliance_status = 'CLEAR'
          AND wallet_row.compliance_valid_until > v_now
          AND wallet_row.daily_limit IS NOT NULL
          AND (
              wallet_row.minimum_amount IS NULL
              OR v_calculated_payment_amount >= wallet_row.minimum_amount
          )
          AND (
              wallet_row.maximum_amount IS NULL
              OR v_calculated_payment_amount <= wallet_row.maximum_amount
          )
          AND wallet_row.current_pending_count <
              wallet_row.max_pending_count
        ORDER BY
            wallet_row.current_pending_count ASC,
            wallet_row.last_assigned_at ASC NULLS FIRST,
            wallet_row.priority DESC,
            wallet_row.id
        LIMIT 32
        FOR UPDATE OF wallet_row SKIP LOCKED
    LOOP
        SELECT count(*)::integer
        INTO v_actual_pending_count
        FROM payments.invoices AS invoice
        WHERE invoice.wallet_id = v_wallet.id
          AND invoice.status IN (
              'PENDING', 'DETECTED', 'PARTIAL',
              'CONFIRMING', 'OVERPAID'
          );
        v_actual_pending_count :=
            greatest(
                v_actual_pending_count,
                v_wallet.current_pending_count
            );

        IF v_actual_pending_count >= v_wallet.max_pending_count THEN
            CONTINUE;
        END IF;

        INSERT INTO wallet.wallet_daily_counters (
            wallet_id,
            business_date,
            timezone_snapshot,
            reserved_amount_atomic,
            confirmed_received_amount_atomic,
            invoice_count,
            version,
            updated_at
        ) VALUES (
            v_wallet.id,
            v_business_date,
            v_merchant.timezone,
            0,
            0,
            0,
            1,
            v_now
        )
        ON CONFLICT (wallet_id, business_date) DO NOTHING;

        SELECT counter.*
        INTO v_counter
        FROM wallet.wallet_daily_counters AS counter
        WHERE counter.wallet_id = v_wallet.id
          AND counter.business_date = v_business_date
        FOR UPDATE;

        IF v_counter.timezone_snapshot IS DISTINCT FROM
           v_merchant.timezone
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'Wallet daily counter timezone requires reconciliation';
        END IF;

        SELECT COALESCE(sum(reservation.base_amount_atomic), 0)
        INTO v_actual_daily_reserved
        FROM payments.invoice_amount_reservations AS reservation
        WHERE reservation.wallet_id = v_wallet.id
          AND reservation.released_at IS NULL
          AND (
              reservation.reserved_at
              AT TIME ZONE v_counter.timezone_snapshot
          )::date = v_business_date;

        IF v_counter.reserved_amount_atomic <
           v_actual_daily_reserved
        THEN
            UPDATE wallet.wallet_daily_counters AS counter
            SET reserved_amount_atomic = v_actual_daily_reserved,
                version = counter.version + 1,
                updated_at = v_now
            WHERE counter.wallet_id = v_counter.wallet_id
              AND counter.business_date = v_counter.business_date
            RETURNING counter.*
            INTO v_counter;
        END IF;

        IF (
            v_counter.confirmed_received_amount_atomic
            + v_counter.reserved_amount_atomic
            + v_base_amount_atomic
        ) > v_wallet.daily_limit * v_scale
        THEN
            CONTINUE;
        END IF;

        INSERT INTO payments.amount_allocation_buckets (
            id,
            store_id,
            wallet_id,
            chain_asset_id,
            base_amount_atomic,
            suffix_config_version,
            suffix_min_atomic,
            suffix_max_atomic,
            suffix_step_atomic,
            theoretical_capacity,
            soft_limit,
            hard_limit,
            active_reservation_count,
            next_cursor,
            version,
            created_at,
            updated_at
        ) VALUES (
            infra.uuid_v7(),
            p_expected_store_id,
            v_wallet.id,
            v_chain_asset.id,
            v_base_amount_atomic,
            v_policy.config_version,
            v_policy.suffix_min_atomic,
            v_policy.suffix_max_atomic,
            v_policy.suffix_step_atomic,
            v_capacity,
            v_policy.soft_limit,
            v_policy.hard_limit,
            0,
            0,
            1,
            v_now,
            v_now
        )
        ON CONFLICT (
            store_id,
            wallet_id,
            chain_asset_id,
            base_amount_atomic,
            suffix_config_version
        ) DO NOTHING;

        SELECT bucket.*
        INTO v_bucket
        FROM payments.amount_allocation_buckets AS bucket
        WHERE bucket.store_id = p_expected_store_id
          AND bucket.wallet_id = v_wallet.id
          AND bucket.chain_asset_id = v_chain_asset.id
          AND bucket.base_amount_atomic = v_base_amount_atomic
          AND bucket.suffix_config_version = v_policy.config_version
        FOR UPDATE;

        IF v_bucket.suffix_min_atomic IS DISTINCT FROM
              v_policy.suffix_min_atomic
           OR v_bucket.suffix_max_atomic IS DISTINCT FROM
              v_policy.suffix_max_atomic
           OR v_bucket.suffix_step_atomic IS DISTINCT FROM
              v_policy.suffix_step_atomic
           OR v_bucket.theoretical_capacity IS DISTINCT FROM v_capacity
           OR v_bucket.soft_limit IS DISTINCT FROM v_policy.soft_limit
           OR v_bucket.hard_limit IS DISTINCT FROM v_policy.hard_limit
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'amount allocation bucket policy drift detected';
        END IF;

        SELECT count(*)::integer
        INTO v_actual_bucket_count
        FROM payments.invoice_amount_reservations AS reservation
        WHERE reservation.base_bucket_id = v_bucket.id
          AND reservation.released_at IS NULL;

        IF v_actual_bucket_count >= v_bucket.hard_limit THEN
            UPDATE payments.amount_allocation_buckets AS bucket
            SET active_reservation_count = v_actual_bucket_count,
                version = bucket.version + 1,
                updated_at = v_now
            WHERE bucket.id = v_bucket.id;
            CONTINUE;
        END IF;

        FOR v_probe IN 0..(v_capacity - 1)
        LOOP
            v_suffix_index :=
                (v_bucket.next_cursor + v_probe) % v_capacity;
            v_suffix_atomic :=
                v_policy.suffix_min_atomic
                + v_suffix_index * v_policy.suffix_step_atomic;
            v_expected_amount_atomic :=
                v_base_amount_atomic + v_suffix_atomic;

            IF NOT EXISTS (
                SELECT 1
                FROM payments.invoice_amount_reservations AS reservation
                WHERE reservation.wallet_id = v_wallet.id
                  AND reservation.chain_asset_id = v_chain_asset.id
                  AND reservation.expected_amount_atomic =
                      v_expected_amount_atomic
                  AND reservation.released_at IS NULL
            ) THEN
                v_selected := true;
                EXIT;
            END IF;
        END LOOP;

        IF v_selected THEN
            EXIT;
        END IF;
    END LOOP;

    IF NOT v_selected THEN
        RETURN QUERY
        SELECT 'CAPACITY_UNAVAILABLE'::text, false, empty_projection.*
        FROM payments.empty_payment_intent_creation_projection_v1()
            AS empty_projection;
        RETURN;
    END IF;

    v_expected_payment_amount :=
        v_expected_amount_atomic / v_scale;

    INSERT INTO pricing.exchange_rate_quotes (
        id,
        quote_no,
        pricing_currency_id,
        rate_pair_id,
        pair_config_version,
        payment_chain_asset_id,
        rate,
        source_name,
        source_rates,
        min_rate_snapshot,
        max_rate_snapshot,
        source_observed_at,
        source_valid_until,
        platform_markup_bps,
        merchant_markup_bps,
        store_markup_bps,
        rounding_mode,
        quoted_pricing_amount,
        calculated_payment_amount,
        expires_at,
        consumed_at,
        created_at
    ) VALUES (
        p_quote_id,
        p_quote_no,
        v_currency.id,
        v_pair.id,
        v_pair.config_version,
        v_chain_asset.id,
        p_rate,
        p_source_name,
        p_source_rates,
        v_pair.min_rate,
        v_pair.max_rate,
        p_source_observed_at,
        p_source_valid_until,
        p_platform_markup_bps,
        p_merchant_markup_bps,
        p_store_markup_bps,
        p_rounding_mode,
        p_pricing_amount,
        v_calculated_payment_amount,
        p_quote_expires_at,
        v_now,
        v_now
    );

    INSERT INTO payments.payment_intents (
        id,
        payment_id,
        merchant_id,
        store_id,
        external_order_id,
        pricing_currency_id,
        pricing_currency_code,
        pricing_amount,
        description,
        return_url,
        metadata,
        current_invoice_id,
        invoice_attempt_count,
        request_fingerprint,
        created_at,
        updated_at
    ) VALUES (
        p_payment_intent_id,
        p_payment_id,
        p_expected_merchant_id,
        p_expected_store_id,
        p_external_order_id,
        v_currency.id,
        v_currency.code,
        p_pricing_amount,
        p_description,
        v_effective_return_url,
        p_metadata,
        NULL,
        0,
        p_request_fingerprint,
        v_now,
        v_now
    );

    INSERT INTO payments.invoices (
        id,
        invoice_no,
        payment_intent_id,
        attempt_no,
        merchant_id,
        store_id,
        wallet_id,
        chain_asset_id,
        network,
        asset,
        token_contract,
        asset_decimals,
        base_payment_amount,
        expected_payment_amount,
        received_payment_amount,
        confirmed_payment_amount,
        base_amount_atomic,
        expected_amount_atomic,
        received_amount_atomic,
        confirmed_amount_atomic,
        payment_address,
        payment_address_canonical,
        exchange_rate_quote_id,
        exchange_rate,
        rate_source,
        quote_valid_until_at_creation,
        status,
        funding_outcome,
        review_required,
        invoice_version,
        checkout_token_hash,
        checkout_token_ciphertext,
        checkout_token_nonce,
        checkout_token_key_version,
        client_ip,
        metadata_snapshot,
        created_at,
        expires_at,
        matching_until,
        reuse_after,
        updated_at
    ) VALUES (
        p_invoice_id,
        p_invoice_no,
        p_payment_intent_id,
        1,
        p_expected_merchant_id,
        p_expected_store_id,
        v_wallet.id,
        v_chain_asset.id,
        v_chain_asset.network,
        v_chain_asset.asset_code,
        v_chain_asset.contract_address,
        v_chain_asset.decimals,
        v_calculated_payment_amount,
        v_expected_payment_amount,
        0,
        0,
        v_base_amount_atomic,
        v_expected_amount_atomic,
        0,
        0,
        v_wallet.address,
        v_wallet.address_canonical,
        p_quote_id,
        p_rate,
        p_source_name,
        p_quote_expires_at,
        'PENDING',
        'NONE',
        false,
        1,
        p_checkout_token_hash,
        p_checkout_token_ciphertext,
        p_checkout_token_nonce,
        p_checkout_token_key_version,
        p_client_ip,
        p_metadata,
        v_now,
        v_invoice_expires_at,
        v_matching_until,
        v_matching_until,
        v_now
    );

    INSERT INTO payments.invoice_amount_reservations (
        id,
        invoice_id,
        store_id,
        wallet_id,
        chain_asset_id,
        base_amount_atomic,
        expected_amount_atomic,
        base_bucket_id,
        suffix_config_version,
        suffix_units,
        suffix_scale,
        reserved_at,
        expires_at,
        reuse_after
    ) VALUES (
        infra.uuid_v7(),
        p_invoice_id,
        p_expected_store_id,
        v_wallet.id,
        v_chain_asset.id,
        v_base_amount_atomic,
        v_expected_amount_atomic,
        v_bucket.id,
        v_policy.config_version,
        v_suffix_index,
        v_chain_asset.decimals,
        v_now,
        v_invoice_expires_at,
        v_matching_until
    );

    UPDATE payments.amount_allocation_buckets AS bucket
    SET active_reservation_count = v_actual_bucket_count + 1,
        next_cursor = (v_suffix_index + 1) % v_capacity,
        version = bucket.version + 1,
        updated_at = v_now
    WHERE bucket.id = v_bucket.id;

    UPDATE wallet.wallet_daily_counters AS counter
    SET reserved_amount_atomic =
            counter.reserved_amount_atomic + v_base_amount_atomic,
        invoice_count = counter.invoice_count + 1,
        version = counter.version + 1,
        updated_at = v_now
    WHERE counter.wallet_id = v_wallet.id
      AND counter.business_date = v_business_date;

    UPDATE wallet.wallets AS wallet_row
    SET current_pending_count = v_actual_pending_count + 1,
        assignment_sequence = wallet_row.assignment_sequence + 1,
        version = wallet_row.version + 1,
        last_assigned_at = v_now,
        updated_at = v_now
    WHERE wallet_row.id = v_wallet.id;

    UPDATE payments.payment_intents AS payment_intent
    SET current_invoice_id = p_invoice_id,
        invoice_attempt_count = 1,
        updated_at = v_now
    WHERE payment_intent.id = p_payment_intent_id;

    UPDATE payments.idempotency_records AS receipt
    SET state = 'COMPLETED',
        lease_owner = NULL,
        locked_until = NULL,
        last_error_code = NULL,
        resource_type = 'PAYMENT_INTENT',
        resource_id = p_payment_intent_id,
        response_status = 201,
        response_headers_subset =
            '{"mode":"RESOURCE_RECONSTRUCT_V1"}'::jsonb,
        -- The carrier is the Invoice's real Checkout AEAD envelope. Replay
        -- reconstructs the immutable response projection and never stores a
        -- plaintext token or pretends this carrier is a full response body.
        response_body_ciphertext = p_checkout_token_ciphertext,
        response_body_nonce = p_checkout_token_nonce,
        response_key_version = p_checkout_token_key_version,
        response_digest = p_checkout_token_hash,
        updated_at = v_now,
        completed_at = v_now
    WHERE receipt.id = v_receipt.id
      AND receipt.state = 'IN_PROGRESS'
      AND receipt.lease_owner = p_lease_owner
      AND receipt.lease_generation = p_lease_generation;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '40001',
            MESSAGE = 'PaymentIntent completion lost its fencing token';
    END IF;

    RETURN QUERY
    SELECT 'CREATED'::text, false, projection.*
    FROM payments.load_payment_intent_creation_projection_v1(
        p_payment_intent_id,
        p_expected_store_id
    ) AS projection;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.load_payment_intent_creation_projection_v1(uuid, uuid)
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
    pricing.round_payment_amount_v1(numeric, smallint, varchar)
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

GRANT EXECUTE ON FUNCTION
    payments.load_payment_intent_creation_projection_v1(uuid, uuid),
    payments.empty_payment_intent_creation_projection_v1()
TO w2cpay_state_owner;

GRANT EXECUTE ON FUNCTION
    pricing.round_payment_amount_v1(numeric, smallint, varchar)
TO w2cpay_state_owner;

GRANT EXECUTE ON FUNCTION
    payments.claim_payment_intent_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, integer
    )
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION
    payments.mark_payment_intent_retryable_v1(
        uuid, bytea, character, uuid, bigint, varchar
    )
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION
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
TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA payments, pricing FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
