-- Least-privilege grants for NOLOGIN capability roles.
-- LOGIN principals are created separately by db/provision-runtime-logins.sql.

REVOKE ALL ON SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM PUBLIC;

GRANT EXECUTE ON FUNCTION infra.uuid_v7()
    TO w2cpay_state_owner, w2cpay_api, w2cpay_watcher;

GRANT USAGE ON SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    TO w2cpay_api;
GRANT USAGE ON SCHEMA chain, wallet, payments, infra, audit
    TO w2cpay_watcher;
GRANT USAGE ON SCHEMA merchant, payments, infra, audit
    TO w2cpay_worker;
GRANT USAGE ON SCHEMA merchant, pricing, wallet, payments, chain, infra, audit
    TO w2cpay_readonly;
GRANT USAGE ON SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    TO w2cpay_backup;

-- API: authentication/RBAC and merchant configuration.
GRANT SELECT, INSERT ON auth.users TO w2cpay_api;
GRANT UPDATE (
    username, email, password_hash, role, status, two_factor_enabled,
    failed_login_count, locked_until, last_login_ip, last_login_at, updated_at
) ON auth.users TO w2cpay_api;
GRANT SELECT, INSERT, UPDATE ON auth.roles, auth.permissions,
    auth.role_permissions, auth.user_role_bindings,
    auth.user_mfa_methods, auth.auth_sessions, auth.auth_refresh_tokens,
    auth.mfa_challenges, auth.auth_security_events, auth.api_nonces
    TO w2cpay_api;
GRANT SELECT, INSERT ON auth.mfa_used_timesteps TO w2cpay_api;

GRANT SELECT, INSERT, UPDATE ON merchant.merchants, merchant.stores,
    merchant.store_allowed_origins, merchant.store_ip_rules, merchant.api_keys
    TO w2cpay_api;

GRANT SELECT ON pricing.currencies TO w2cpay_api;
GRANT SELECT, INSERT, UPDATE ON pricing.exchange_rate_pairs TO w2cpay_api;
GRANT SELECT, INSERT ON pricing.exchange_rate_quotes TO w2cpay_api;

GRANT SELECT ON chain.chain_assets, chain.blockchain_transactions TO w2cpay_api;
GRANT SELECT, INSERT, UPDATE ON wallet.wallets, wallet.store_wallets,
    wallet.wallet_verification_challenges TO w2cpay_api;
GRANT SELECT ON wallet.wallet_compliance_checks TO w2cpay_api;

GRANT SELECT, INSERT ON payments.payment_intents, payments.invoices,
    payments.amount_allocation_buckets, payments.invoice_amount_reservations,
    payments.idempotency_records TO w2cpay_api;
GRANT UPDATE ON payments.payment_intents, payments.amount_allocation_buckets,
    payments.invoice_amount_reservations, payments.idempotency_records
    TO w2cpay_api;
GRANT SELECT ON payments.payment_allocations,
    payments.invoice_status_history TO w2cpay_api;
GRANT SELECT, INSERT ON payments.manual_review_cases TO w2cpay_api;
GRANT UPDATE (assigned_user_id, status) ON payments.manual_review_cases
    TO w2cpay_api;
GRANT SELECT ON infra.outbox_events TO w2cpay_api;
GRANT SELECT, INSERT ON audit.audit_logs TO w2cpay_api;
GRANT SELECT, INSERT, UPDATE ON infra.system_settings TO w2cpay_api;

-- Watcher: chain ingestion and provisional allocation only. It cannot modify
-- merchant secrets or any protected Invoice column.
GRANT SELECT ON chain.chain_assets TO w2cpay_watcher;
GRANT SELECT, INSERT ON chain.blockchain_transactions TO w2cpay_watcher;
GRANT UPDATE (
    block_number, block_hash, transaction_status, confirmation_status,
    finality_status, match_status, raw_payload, confirmed_at
) ON chain.blockchain_transactions TO w2cpay_watcher;
GRANT SELECT ON wallet.wallets, wallet.store_wallets,
    wallet.wallet_compliance_checks TO w2cpay_watcher;
GRANT INSERT ON wallet.wallet_compliance_checks TO w2cpay_watcher;
GRANT UPDATE (
    health_status, compliance_status, compliance_checked_at,
    compliance_valid_until, status, quarantined_at, quarantine_reason,
    health_checked_at, updated_at, version
) ON wallet.wallets TO w2cpay_watcher;
GRANT SELECT ON payments.payment_intents, payments.invoices,
    payments.invoice_amount_reservations, payments.payment_allocations,
    payments.manual_review_cases TO w2cpay_watcher;
GRANT INSERT ON payments.payment_allocations,
    payments.manual_review_cases TO w2cpay_watcher;
GRANT UPDATE (status, updated_at) ON payments.payment_allocations
    TO w2cpay_watcher;

-- Worker: Outbox dispatch and unfunded expiry. Delivery details will be added
-- in the Webhook migration.
GRANT SELECT ON merchant.merchants, merchant.stores TO w2cpay_worker;
GRANT SELECT ON payments.payment_intents, payments.invoices,
    payments.invoice_status_history TO w2cpay_worker;
GRANT SELECT ON infra.outbox_events TO w2cpay_worker;
GRANT UPDATE (
    state, attempt_count, available_at, locked_by, locked_until,
    last_error_code, published_at
) ON infra.outbox_events TO w2cpay_worker;

-- Human read-only role excludes password hashes, encrypted secrets, bearer
-- checkout material and encrypted replay bodies.
GRANT SELECT (
    id, username, email, role, status, two_factor_enabled,
    failed_login_count, locked_until, last_login_ip, last_login_at,
    created_at, updated_at
) ON auth.users TO w2cpay_readonly;
GRANT SELECT ON merchant.merchants, merchant.stores,
    merchant.store_allowed_origins, merchant.store_ip_rules,
    pricing.currencies, pricing.exchange_rate_pairs,
    wallet.wallets, wallet.store_wallets, wallet.wallet_compliance_checks,
    payments.payment_intents, payments.invoice_amount_reservations,
    payments.amount_allocation_buckets, payments.payment_allocations,
    payments.manual_review_cases, payments.invoice_status_history,
    chain.chain_assets, chain.blockchain_transactions,
    audit.audit_logs
    TO w2cpay_readonly;
GRANT SELECT (
    id, invoice_no, payment_intent_id, attempt_no, supersedes_invoice_id,
    merchant_id, store_id, wallet_id, chain_asset_id, network, asset,
    token_contract, asset_decimals, base_payment_amount,
    expected_payment_amount, received_payment_amount,
    confirmed_payment_amount, base_amount_atomic, expected_amount_atomic,
    received_amount_atomic, confirmed_amount_atomic, payment_address,
    exchange_rate_quote_id, exchange_rate, rate_source,
    quote_valid_until_at_creation, status, funding_outcome, review_required,
    invoice_version, client_ip, created_at, detected_at, paid_at, expires_at,
    expired_at, cancelled_at, matching_until, reuse_after, updated_at
) ON payments.invoices TO w2cpay_readonly;
GRANT SELECT (
    id, key_id, merchant_id, store_id, secret_fingerprint, permissions,
    allowed_ips, status, expires_at, last_used_at, revoked_at, created_at
) ON merchant.api_keys TO w2cpay_readonly;
GRANT SELECT (
    id, quote_no, pricing_currency_id, rate_pair_id, pair_config_version,
    payment_chain_asset_id, rate, source_name, min_rate_snapshot,
    max_rate_snapshot, source_observed_at, source_valid_until,
    platform_markup_bps, merchant_markup_bps, store_markup_bps,
    rounding_mode, quoted_pricing_amount, calculated_payment_amount,
    expires_at, consumed_at, created_at
) ON pricing.exchange_rate_quotes TO w2cpay_readonly;

-- Backup has read access to encrypted-at-rest values, but no write or owner
-- membership. The backup job should connect only from the private network.
GRANT SELECT ON ALL TABLES IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    TO w2cpay_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    TO w2cpay_backup;
GRANT USAGE ON SCHEMA public TO w2cpay_backup;
DO $grant_migration_table$
BEGIN
    IF to_regclass('public.schema_migrations') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON TABLE public.schema_migrations TO w2cpay_backup';
    END IF;
END
$grant_migration_table$;

-- Explicit defense in depth: no runtime capability can UPDATE the Invoice
-- table at table level or any protected column.
REVOKE UPDATE ON payments.invoices
    FROM w2cpay_api, w2cpay_watcher, w2cpay_worker,
         w2cpay_readonly, w2cpay_backup;
REVOKE UPDATE (
    status,
    received_payment_amount,
    confirmed_payment_amount,
    received_amount_atomic,
    confirmed_amount_atomic,
    funding_outcome,
    review_required,
    invoice_version,
    detected_at,
    paid_at,
    expired_at,
    cancelled_at
) ON payments.invoices
    FROM w2cpay_api, w2cpay_watcher, w2cpay_worker,
         w2cpay_readonly, w2cpay_backup;

GRANT EXECUTE ON FUNCTION payments.cancel_unfunded_invoice(
    uuid, bigint, uuid, text
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION payments.resolve_manual_review_no_valid_payment(
    uuid, bigint, uuid, uuid, varchar, text
) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION payments.expire_unfunded_invoice(
    uuid, bigint, text
) TO w2cpay_worker;

-- Future tables default to private. Only the backup capability receives a
-- default read grant; every runtime mutation grant must arrive in a reviewed
-- migration.
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner
    IN SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner
    IN SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    GRANT SELECT ON TABLES TO w2cpay_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner
    IN SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    GRANT SELECT ON SEQUENCES TO w2cpay_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner
    IN SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
