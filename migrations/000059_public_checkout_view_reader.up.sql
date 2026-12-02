-- STAGED (post-cutover) public-checkout read projection.
--
-- The public checkout view read path (internal/checkoutviewpg/repository.go) runs
-- raw table SQL on the APP pool (role w2cpay_api). Migration 000022 revoked all
-- SELECT from w2cpay_api on payments.invoices, payments.payment_intents and
-- payments.payment_allocations (000022:135-192), so on the release schema that
-- read path fails with 42501. The endpoint is currently gated fail-closed behind
-- W2CPAY_CHECKOUT_ENABLED (default off). This migration is the real fix: it moves
-- the read behind ONE SECURITY DEFINER function -- the same app-pool-calls-definer
-- paradigm as the 000058 observation reader -- and the app pool gets only EXECUTE.
--
-- OWNERSHIP. Unlike 000058 (a reference-table reader owned by w2cpay_table_owner),
-- checkout reads payments.invoices INCLUDING checkout_token_hash plus invoice/
-- payment amounts. That is the money-path family, whose functions
-- (create_payment_intent_v1, complete_*) are defined under SET ROLE
-- w2cpay_state_owner (000022:288..2441). checkout_token_hash is SELECT-able only by
-- w2cpay_state_owner (000003:9, 000022:217) and w2cpay_backup -- never by
-- w2cpay_api or w2cpay_readonly (000004:120-131 excludes it) -- so the definer's
-- owner MUST be w2cpay_state_owner and the app pool cannot be re-routed to readonly.
--
-- ONE NEW PERSISTENT GRANT. w2cpay_state_owner already holds SELECT on all of
-- checkout's relations (payments.invoices 000003:9/000022:217, payment_intents
-- 000022:216, payment_allocations 000003:9, merchant.merchants 000022:206,
-- merchant.stores 000022:207) EXCEPT chain.blockchain_transactions -- every
-- blockchain_transactions SELECT grant targets only w2cpay_api/watcher/readonly
-- (000004:48/71/117). This migration adds exactly that one narrow read grant to the
-- NOLOGIN owner role, run as the base-table owner w2cpay_table_owner (000002:9-18).
-- It also transiently lends w2cpay_state_owner CREATE on schema payments for the
-- function create and revokes it again below -- the unbroken convention at
-- 000003:255/799, 000022:285/2444, 000023:517/1843, 000055:32/274.
--
-- STAGING NOTE. Migration 000059 can only apply after the irreversible 000055-057
-- cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is INERT in ordinary
-- deployments; the consuming endpoint stays behind the default-OFF
-- W2CPAY_CHECKOUT_ENABLED flag. The function is a pure STABLE read: no writes, no
-- row locks, no dynamic SQL. An owner MUST security-review it (pinned search_path /
-- role check / 32-non-zero-byte token guard / REVOKE PUBLIC / STABLE / EXECUTE only
-- to w2cpay_api) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

GRANT SELECT ON chain.blockchain_transactions TO w2cpay_state_owner;
GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION payments.checkout_view_by_token_hash_v1(
    p_token_hash bytea
)
RETURNS TABLE (
    invoice_no text,
    external_order_id text,
    status text,
    network text,
    asset text,
    payment_address text,
    expected_payment_amount text,
    received_payment_amount text,
    funding_outcome text,
    pricing_amount text,
    pricing_currency_code text,
    expires_at timestamptz,
    paid_at timestamptz,
    merchant_name text,
    store_name text,
    store_logo_url text,
    return_url text,
    transactions jsonb
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, merchant, chain, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_token_hash IS NULL
       OR octet_length(p_token_hash) <> 32
       OR p_token_hash = decode(repeat('00', 32), 'hex')
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'checkout token hash must be 32 non-zero bytes';
    END IF;

    RETURN QUERY
    SELECT
        invoice.invoice_no::text,
        intent.external_order_id::text,
        invoice.status::text,
        invoice.network::text,
        invoice.asset::text,
        invoice.payment_address::text,
        invoice.expected_payment_amount::text,
        invoice.received_payment_amount::text,
        invoice.funding_outcome::text,
        intent.pricing_amount::text,
        intent.pricing_currency_code::text,
        invoice.expires_at,
        invoice.paid_at,
        merchant_row.name::text,
        store_row.name::text,
        store_row.logo_url::text,
        intent.return_url::text,
        COALESCE((
            SELECT jsonb_agg(
                       entry.item
                       ORDER BY entry.block_number, entry.event_index
                   )
            FROM (
                SELECT
                    jsonb_build_object(
                        'txid', tx.txid::text,
                        'amount', tx.amount::text
                    ) AS item,
                    tx.block_number,
                    tx.event_index
                FROM payments.payment_allocations AS allocation
                JOIN chain.blockchain_transactions AS tx
                  ON tx.id = allocation.blockchain_transaction_id
                WHERE allocation.invoice_id = invoice.id
                  AND allocation.status IN ('PROVISIONAL', 'CONFIRMED')
                  AND tx.transaction_status = 'SUCCESS'
                  AND tx.match_status IN ('PROVISIONAL', 'ALLOCATED')
                ORDER BY tx.block_number, tx.event_index
                LIMIT 32
            ) AS entry
        ), '[]'::jsonb)
    FROM payments.invoices AS invoice
    JOIN payments.payment_intents AS intent
      ON intent.id = invoice.payment_intent_id
    JOIN merchant.merchants AS merchant_row
      ON merchant_row.id = invoice.merchant_id
    JOIN merchant.stores AS store_row
      ON store_row.id = invoice.store_id
    WHERE invoice.checkout_token_hash = p_token_hash;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.checkout_view_by_token_hash_v1(bytea)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    payments.checkout_view_by_token_hash_v1(bytea)
TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
