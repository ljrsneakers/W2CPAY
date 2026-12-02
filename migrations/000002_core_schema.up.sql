-- Core PostgreSQL 16 schema for W2C Crypto Pay.
-- Run in a dedicated application database after 000001_bootstrap_roles.

CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS infra AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS pricing AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS merchant AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS chain AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS wallet AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS payments AUTHORIZATION w2cpay_table_owner;
CREATE SCHEMA IF NOT EXISTS audit AUTHORIZATION w2cpay_table_owner;

SET ROLE w2cpay_table_owner;

CREATE FUNCTION infra.uuid_v7()
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
PARALLEL SAFE
SET search_path = pg_catalog, public
AS $function$
DECLARE
    unix_ms_hex text;
    random_hex text;
    variant_nibble text;
BEGIN
    unix_ms_hex := lpad(
        to_hex(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint),
        12,
        '0'
    );
    random_hex := encode(public.gen_random_bytes(10), 'hex');
    variant_nibble := substr(
        '89ab',
        (get_byte(public.gen_random_bytes(1), 0) % 4) + 1,
        1
    );

    RETURN (
        substr(unix_ms_hex, 1, 8) || '-' ||
        substr(unix_ms_hex, 9, 4) || '-' ||
        '7' || substr(random_hex, 1, 3) || '-' ||
        variant_nibble || substr(random_hex, 4, 3) || '-' ||
        substr(random_hex, 7, 12)
    )::uuid;
END
$function$;

COMMENT ON FUNCTION infra.uuid_v7() IS
    'RFC 9562 UUIDv7 generator for database-created support records.';

CREATE TABLE pricing.currencies (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    code varchar(20) NOT NULL,
    kind varchar(12) NOT NULL,
    name varchar(80) NOT NULL,
    symbol varchar(16) NOT NULL DEFAULT '',
    display_decimals smallint NOT NULL,
    calculation_decimals smallint NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_currencies_code UNIQUE (code),
    CONSTRAINT ck_currencies_code_upper CHECK (code = upper(code)),
    CONSTRAINT ck_currencies_kind CHECK (kind IN ('FIAT', 'CRYPTO')),
    CONSTRAINT ck_currencies_decimals CHECK (
        display_decimals BETWEEN 0 AND 18
        AND calculation_decimals BETWEEN display_decimals AND 18
    ),
    CONSTRAINT ck_currencies_status CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT ck_currencies_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE chain.chain_assets (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    currency_id uuid NOT NULL REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    network varchar(20) NOT NULL,
    chain_id varchar(64) NOT NULL,
    asset_code varchar(20) NOT NULL,
    token_standard varchar(20) NOT NULL,
    contract_address varchar(96) NOT NULL,
    contract_address_canonical bytea NOT NULL,
    decimals smallint NOT NULL,
    finality_policy varchar(24) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    config_version integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_chain_assets_contract UNIQUE (
        network, chain_id, contract_address_canonical
    ),
    CONSTRAINT uq_chain_assets_code UNIQUE (network, chain_id, asset_code),
    CONSTRAINT ck_chain_assets_network CHECK (network = upper(network)),
    CONSTRAINT ck_chain_assets_asset_code CHECK (asset_code = upper(asset_code)),
    CONSTRAINT ck_chain_assets_decimals CHECK (decimals BETWEEN 0 AND 36),
    CONSTRAINT ck_chain_assets_status CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT ck_chain_assets_config_version CHECK (config_version >= 1)
);

CREATE TABLE auth.users (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    username public.citext NOT NULL,
    email public.citext NOT NULL,
    password_hash text NOT NULL,
    role varchar(32),
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    two_factor_enabled boolean NOT NULL DEFAULT false,
    failed_login_count integer NOT NULL DEFAULT 0,
    locked_until timestamptz,
    last_login_ip inet,
    last_login_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_users_username UNIQUE (username),
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT ck_users_username_length CHECK (char_length(username::text) BETWEEN 3 AND 64),
    CONSTRAINT ck_users_email_length CHECK (char_length(email::text) BETWEEN 3 AND 254),
    CONSTRAINT ck_users_password_hash CHECK (char_length(password_hash) BETWEEN 20 AND 512),
    CONSTRAINT ck_users_status CHECK (status IN ('ACTIVE', 'LOCKED', 'DISABLED')),
    CONSTRAINT ck_users_failed_login_count CHECK (failed_login_count >= 0)
);

CREATE TABLE auth.roles (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    code varchar(64) NOT NULL UNIQUE,
    name varchar(100) NOT NULL,
    scope_type varchar(16) NOT NULL,
    is_system boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_roles_scope_type CHECK (scope_type IN ('PLATFORM', 'MERCHANT'))
);

CREATE TABLE auth.permissions (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    code varchar(96) NOT NULL UNIQUE,
    description varchar(255) NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE auth.role_permissions (
    role_id uuid NOT NULL REFERENCES auth.roles(id) ON DELETE RESTRICT,
    permission_id uuid NOT NULL REFERENCES auth.permissions(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE merchant.merchants (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    merchant_no varchar(32) NOT NULL UNIQUE,
    name varchar(160) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    timezone varchar(64) NOT NULL DEFAULT 'UTC',
    default_pricing_currency_id uuid NOT NULL
        REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    default_markup_bps integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_merchants_id_pair UNIQUE (id, default_pricing_currency_id),
    CONSTRAINT ck_merchants_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED')),
    CONSTRAINT ck_merchants_markup CHECK (default_markup_bps BETWEEN 0 AND 10000),
    CONSTRAINT ck_merchants_name CHECK (char_length(name) BETWEEN 1 AND 160)
);

CREATE TABLE merchant.stores (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_no varchar(32) NOT NULL,
    name varchar(160) NOT NULL,
    domain varchar(253) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    success_url text,
    cancel_url text,
    logo_url text,
    default_pricing_currency_id uuid NOT NULL
        REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    matching_mode varchar(24) NOT NULL DEFAULT 'SHARED_EXACT',
    invoice_ttl_seconds integer NOT NULL DEFAULT 900,
    late_payment_window_seconds integer NOT NULL DEFAULT 86400,
    markup_bps integer NOT NULL DEFAULT 0,
    checkout_settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_stores_merchant_no UNIQUE (merchant_id, store_no),
    CONSTRAINT uq_stores_id_merchant UNIQUE (id, merchant_id),
    CONSTRAINT ck_stores_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED')),
    CONSTRAINT ck_stores_matching_mode CHECK (
        matching_mode IN ('SHARED_EXACT', 'EXCLUSIVE_ADDRESS')
    ),
    CONSTRAINT ck_stores_invoice_ttl CHECK (invoice_ttl_seconds BETWEEN 60 AND 86400),
    CONSTRAINT ck_stores_late_window CHECK (
        late_payment_window_seconds BETWEEN 0 AND 2592000
    ),
    CONSTRAINT ck_stores_markup CHECK (markup_bps BETWEEN 0 AND 10000),
    CONSTRAINT ck_stores_checkout_settings CHECK (
        jsonb_typeof(checkout_settings) = 'object'
        AND pg_column_size(checkout_settings) <= 16384
    ),
    CONSTRAINT ck_stores_domain CHECK (
        domain = lower(domain)
        AND domain !~ '[:/]'
        AND char_length(domain) BETWEEN 1 AND 253
    )
);

CREATE TABLE auth.user_role_bindings (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
    role_id uuid NOT NULL REFERENCES auth.roles(id) ON DELETE RESTRICT,
    merchant_id uuid REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    scope jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_user_role_bindings_scope CHECK (jsonb_typeof(scope) = 'object')
);

CREATE UNIQUE INDEX uq_user_role_bindings_scope
    ON auth.user_role_bindings (user_id, role_id, merchant_id) NULLS NOT DISTINCT;

CREATE TABLE auth.user_mfa_methods (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
    method_type varchar(16) NOT NULL,
    secret_ciphertext bytea NOT NULL,
    secret_nonce bytea NOT NULL,
    secret_key_version integer NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    verified_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_user_mfa_methods_type CHECK (method_type IN ('TOTP')),
    CONSTRAINT ck_user_mfa_methods_status CHECK (
        status IN ('PENDING', 'ACTIVE', 'REVOKED')
    ),
    CONSTRAINT ck_user_mfa_methods_key_version CHECK (secret_key_version >= 1)
);

CREATE UNIQUE INDEX uq_active_totp_method
    ON auth.user_mfa_methods (user_id, method_type)
    WHERE status = 'ACTIVE';

CREATE TABLE auth.auth_sessions (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
    family_id uuid NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    device_fingerprint_hash bytea,
    created_ip inet,
    last_seen_ip inet,
    user_agent_hash bytea,
    mfa_satisfied_at timestamptz,
    expires_at timestamptz NOT NULL,
    compromised_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_auth_sessions_family UNIQUE (family_id),
    CONSTRAINT ck_auth_sessions_status CHECK (
        status IN ('ACTIVE', 'COMPROMISED', 'REVOKED', 'EXPIRED')
    ),
    CONSTRAINT ck_auth_sessions_expiry CHECK (expires_at > created_at)
);

CREATE TABLE auth.auth_refresh_tokens (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    session_id uuid NOT NULL REFERENCES auth.auth_sessions(id) ON DELETE RESTRICT,
    family_id uuid NOT NULL,
    parent_token_id uuid REFERENCES auth.auth_refresh_tokens(id) ON DELETE RESTRICT,
    replacement_token_id uuid REFERENCES auth.auth_refresh_tokens(id) ON DELETE RESTRICT,
    token_hash bytea NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz,
    reuse_detected_at timestamptz,
    CONSTRAINT uq_auth_refresh_tokens_hash UNIQUE (token_hash),
    CONSTRAINT uq_auth_refresh_replacement UNIQUE (replacement_token_id),
    CONSTRAINT ck_auth_refresh_tokens_status CHECK (
        status IN ('ACTIVE', 'USED', 'REVOKED', 'EXPIRED')
    ),
    CONSTRAINT ck_auth_refresh_tokens_expiry CHECK (expires_at > issued_at)
);

CREATE INDEX ix_auth_refresh_tokens_family
    ON auth.auth_refresh_tokens (family_id, issued_at DESC);

CREATE TABLE auth.mfa_challenges (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
    session_id uuid REFERENCES auth.auth_sessions(id) ON DELETE RESTRICT,
    purpose varchar(32) NOT NULL,
    action_code varchar(96) NOT NULL,
    resource_type varchar(64),
    resource_id uuid,
    request_hash bytea,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    attempt_count integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_mfa_challenges_purpose CHECK (purpose IN ('LOGIN', 'STEP_UP')),
    CONSTRAINT ck_mfa_challenges_status CHECK (
        status IN ('PENDING', 'CONSUMED', 'FAILED', 'EXPIRED')
    ),
    CONSTRAINT ck_mfa_challenges_attempts CHECK (
        attempt_count >= 0 AND max_attempts BETWEEN 1 AND 20
    ),
    CONSTRAINT ck_mfa_challenges_expiry CHECK (expires_at > created_at)
);

CREATE TABLE auth.mfa_used_timesteps (
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
    mfa_method_id uuid NOT NULL REFERENCES auth.user_mfa_methods(id) ON DELETE RESTRICT,
    totp_time_step bigint NOT NULL,
    challenge_id uuid REFERENCES auth.mfa_challenges(id) ON DELETE RESTRICT,
    used_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (user_id, totp_time_step),
    CONSTRAINT ck_mfa_used_timesteps_nonnegative CHECK (totp_time_step >= 0)
);

CREATE TABLE auth.auth_security_events (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    user_id uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
    session_id uuid REFERENCES auth.auth_sessions(id) ON DELETE RESTRICT,
    event_type varchar(64) NOT NULL,
    ip_address inet,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_auth_security_events_details CHECK (jsonb_typeof(details) = 'object')
);

CREATE TABLE merchant.store_allowed_origins (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    scheme varchar(8) NOT NULL DEFAULT 'https',
    host varchar(253) NOT NULL,
    port integer NOT NULL DEFAULT 443,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    verified_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_store_allowed_origins UNIQUE (store_id, scheme, host, port),
    CONSTRAINT ck_store_allowed_origins_scheme CHECK (scheme = 'https'),
    CONSTRAINT ck_store_allowed_origins_host CHECK (
        host = lower(host) AND host !~ '[:/]'
    ),
    CONSTRAINT ck_store_allowed_origins_port CHECK (port BETWEEN 1 AND 65535),
    CONSTRAINT ck_store_allowed_origins_status CHECK (
        status IN ('PENDING', 'ACTIVE', 'DISABLED')
    )
);

CREATE TABLE merchant.store_ip_rules (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    cidr cidr NOT NULL,
    action varchar(8) NOT NULL DEFAULT 'ALLOW',
    description varchar(255) NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_store_ip_rules UNIQUE (store_id, cidr),
    CONSTRAINT ck_store_ip_rules_action CHECK (action = 'ALLOW')
);

CREATE TABLE merchant.api_keys (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL,
    key_id varchar(48) NOT NULL UNIQUE,
    secret_ciphertext bytea NOT NULL,
    secret_nonce bytea NOT NULL,
    secret_key_version integer NOT NULL,
    secret_hash bytea NOT NULL,
    secret_fingerprint char(16) NOT NULL,
    permissions text[] NOT NULL DEFAULT '{}'::text[],
    allowed_ips cidr[] NOT NULL DEFAULT '{}'::cidr[],
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    expires_at timestamptz,
    last_used_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_api_keys_store_merchant FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT ck_api_keys_key_version CHECK (secret_key_version >= 1),
    CONSTRAINT ck_api_keys_status CHECK (
        status IN ('ACTIVE', 'ROTATING', 'REVOKED', 'EXPIRED')
    ),
    CONSTRAINT ck_api_keys_secret_material CHECK (
        octet_length(secret_ciphertext) >= 16
        AND octet_length(secret_nonce) >= 12
        AND octet_length(secret_hash) >= 32
    )
);

CREATE TABLE wallet.wallets (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    network varchar(20) NOT NULL,
    asset varchar(20) NOT NULL,
    address varchar(96) NOT NULL,
    address_canonical bytea NOT NULL,
    label varchar(120),
    priority integer NOT NULL DEFAULT 0,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    health_status varchar(20) NOT NULL DEFAULT 'UNKNOWN',
    ownership_status varchar(20) NOT NULL DEFAULT 'PENDING',
    ownership_verified_at timestamptz,
    ownership_method varchar(32),
    compliance_status varchar(20) NOT NULL DEFAULT 'UNKNOWN',
    compliance_checked_at timestamptz,
    compliance_valid_until timestamptz,
    quarantined_at timestamptz,
    quarantine_reason text,
    daily_limit numeric(38,18),
    minimum_amount numeric(38,18),
    maximum_amount numeric(38,18),
    max_pending_count integer NOT NULL DEFAULT 1000,
    current_pending_count integer NOT NULL DEFAULT 0,
    assignment_sequence bigint NOT NULL DEFAULT 0,
    version bigint NOT NULL DEFAULT 1,
    last_assigned_at timestamptz,
    health_checked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_wallets_asset_address UNIQUE (chain_asset_id, address_canonical),
    CONSTRAINT uq_wallets_id_merchant UNIQUE (id, merchant_id),
    CONSTRAINT ck_wallets_status CHECK (
        status IN ('ACTIVE', 'PAUSED', 'QUARANTINED', 'DISABLED')
    ),
    CONSTRAINT ck_wallets_health CHECK (
        health_status IN ('UNKNOWN', 'HEALTHY', 'DEGRADED', 'UNHEALTHY')
    ),
    CONSTRAINT ck_wallets_ownership CHECK (
        ownership_status IN ('PENDING', 'VERIFIED', 'EXEMPTED', 'FAILED')
    ),
    CONSTRAINT ck_wallets_compliance CHECK (
        compliance_status IN ('CLEAR', 'BLACKLISTED', 'UNKNOWN')
    ),
    CONSTRAINT ck_wallets_amount_bounds CHECK (
        (daily_limit IS NULL OR daily_limit > 0)
        AND (minimum_amount IS NULL OR minimum_amount > 0)
        AND (maximum_amount IS NULL OR maximum_amount > 0)
        AND (
            minimum_amount IS NULL OR maximum_amount IS NULL
            OR minimum_amount <= maximum_amount
        )
    ),
    CONSTRAINT ck_wallets_pending CHECK (
        max_pending_count >= 0
        AND current_pending_count BETWEEN 0 AND max_pending_count
    ),
    CONSTRAINT ck_wallets_version CHECK (version >= 1)
);

CREATE TABLE wallet.store_wallets (
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    wallet_id uuid NOT NULL REFERENCES wallet.wallets(id) ON DELETE RESTRICT,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (store_id, wallet_id),
    CONSTRAINT ck_store_wallets_status CHECK (status IN ('ACTIVE', 'DISABLED'))
);

CREATE TABLE wallet.wallet_compliance_checks (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    wallet_id uuid NOT NULL REFERENCES wallet.wallets(id) ON DELETE RESTRICT,
    check_type varchar(32) NOT NULL DEFAULT 'TETHER_BLACKLIST',
    result varchar(20) NOT NULL,
    provider varchar(80) NOT NULL,
    trust_domain varchar(120) NOT NULL,
    block_number bigint,
    block_hash varchar(128),
    evidence_hash bytea,
    checked_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    error_code varchar(64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_wallet_compliance_checks_type CHECK (check_type = 'TETHER_BLACKLIST'),
    CONSTRAINT ck_wallet_compliance_checks_result CHECK (
        result IN ('CLEAR', 'BLACKLISTED', 'UNKNOWN')
    ),
    CONSTRAINT ck_wallet_compliance_checks_validity CHECK (valid_until >= checked_at)
);

CREATE INDEX ix_wallet_compliance_checks_latest
    ON wallet.wallet_compliance_checks (wallet_id, checked_at DESC);

CREATE TABLE wallet.wallet_verification_challenges (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    wallet_id uuid NOT NULL REFERENCES wallet.wallets(id) ON DELETE RESTRICT,
    message_hash bytea NOT NULL,
    nonce_hash bytea NOT NULL UNIQUE,
    method varchar(32) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    attempt_count integer NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_wallet_verification_method CHECK (
        method IN ('SIGNATURE', 'CHAIN_EVENT', 'MANUAL_EXEMPTION')
    ),
    CONSTRAINT ck_wallet_verification_status CHECK (
        status IN ('PENDING', 'VERIFIED', 'EXPIRED', 'FAILED', 'EXEMPTED')
    ),
    CONSTRAINT ck_wallet_verification_attempts CHECK (attempt_count >= 0),
    CONSTRAINT ck_wallet_verification_evidence CHECK (jsonb_typeof(evidence) = 'object')
);

CREATE TABLE pricing.exchange_rate_pairs (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    pricing_currency_id uuid NOT NULL REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    payment_chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    direction varchar(48) NOT NULL DEFAULT 'PRICING_UNITS_PER_PAYMENT_UNIT',
    min_rate numeric(38,18) NOT NULL,
    max_rate numeric(38,18) NOT NULL,
    max_quote_age_seconds integer NOT NULL,
    min_source_count smallint NOT NULL DEFAULT 1,
    max_source_deviation_bps integer NOT NULL,
    max_total_markup_bps integer NOT NULL,
    quote_commit_margin_seconds integer NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    config_version integer NOT NULL DEFAULT 1,
    updated_by uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_exchange_rate_pairs UNIQUE (
        pricing_currency_id, payment_chain_asset_id
    ),
    CONSTRAINT ck_exchange_rate_pairs_direction CHECK (
        direction = 'PRICING_UNITS_PER_PAYMENT_UNIT'
    ),
    CONSTRAINT ck_exchange_rate_pairs_bounds CHECK (
        min_rate > 0 AND max_rate >= min_rate
    ),
    CONSTRAINT ck_exchange_rate_pairs_policy CHECK (
        max_quote_age_seconds BETWEEN 1 AND 86400
        AND min_source_count BETWEEN 1 AND 16
        AND max_source_deviation_bps BETWEEN 0 AND 10000
        AND max_total_markup_bps BETWEEN 0 AND 10000
        AND quote_commit_margin_seconds BETWEEN 0 AND max_quote_age_seconds
        AND config_version >= 1
    ),
    CONSTRAINT ck_exchange_rate_pairs_status CHECK (status IN ('ACTIVE', 'DISABLED'))
);

CREATE TABLE pricing.exchange_rate_quotes (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    quote_no varchar(40) NOT NULL UNIQUE,
    pricing_currency_id uuid NOT NULL REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    rate_pair_id uuid NOT NULL REFERENCES pricing.exchange_rate_pairs(id) ON DELETE RESTRICT,
    pair_config_version integer NOT NULL,
    payment_chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    rate numeric(38,18) NOT NULL,
    source_name varchar(80) NOT NULL,
    source_rates jsonb NOT NULL DEFAULT '[]'::jsonb,
    min_rate_snapshot numeric(38,18) NOT NULL,
    max_rate_snapshot numeric(38,18) NOT NULL,
    source_observed_at timestamptz NOT NULL,
    source_valid_until timestamptz NOT NULL,
    platform_markup_bps integer NOT NULL DEFAULT 0,
    merchant_markup_bps integer NOT NULL DEFAULT 0,
    store_markup_bps integer NOT NULL DEFAULT 0,
    rounding_mode varchar(16) NOT NULL DEFAULT 'CEILING',
    quoted_pricing_amount numeric(38,18) NOT NULL,
    calculated_payment_amount numeric(38,18) NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_exchange_rate_quotes_rate CHECK (
        rate > 0 AND rate BETWEEN min_rate_snapshot AND max_rate_snapshot
    ),
    CONSTRAINT ck_exchange_rate_quotes_amounts CHECK (
        quoted_pricing_amount > 0 AND calculated_payment_amount > 0
    ),
    CONSTRAINT ck_exchange_rate_quotes_source_rates CHECK (
        jsonb_typeof(source_rates) = 'array'
        AND pg_column_size(source_rates) <= 16384
    ),
    CONSTRAINT ck_exchange_rate_quotes_markup CHECK (
        platform_markup_bps BETWEEN 0 AND 10000
        AND merchant_markup_bps BETWEEN 0 AND 10000
        AND store_markup_bps BETWEEN 0 AND 10000
    ),
    CONSTRAINT ck_exchange_rate_quotes_rounding CHECK (
        rounding_mode IN ('CEILING', 'HALF_UP', 'HALF_EVEN')
    ),
    CONSTRAINT ck_exchange_rate_quotes_validity CHECK (
        source_valid_until >= source_observed_at
        AND expires_at >= created_at
    )
);

CREATE TABLE payments.payment_intents (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    payment_id varchar(40) NOT NULL UNIQUE,
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL,
    external_order_id varchar(128) NOT NULL,
    pricing_currency_id uuid NOT NULL REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    pricing_currency_code varchar(20) NOT NULL,
    pricing_amount numeric(38,18) NOT NULL,
    description varchar(500),
    return_url text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    current_invoice_id uuid,
    invoice_attempt_count integer NOT NULL DEFAULT 0,
    request_fingerprint char(64) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_payment_intents_store_merchant FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT uq_payment_intents_external_order UNIQUE (store_id, external_order_id),
    CONSTRAINT uq_payment_intents_identity UNIQUE (id, store_id, merchant_id),
    CONSTRAINT ck_payment_intents_pricing_amount CHECK (pricing_amount > 0),
    CONSTRAINT ck_payment_intents_currency_code CHECK (
        pricing_currency_code = upper(pricing_currency_code)
    ),
    CONSTRAINT ck_payment_intents_attempt_count CHECK (invoice_attempt_count >= 0),
    CONSTRAINT ck_payment_intents_metadata CHECK (
        jsonb_typeof(metadata) = 'object'
        AND pg_column_size(metadata) <= 16384
    ),
    CONSTRAINT ck_payment_intents_fingerprint CHECK (
        request_fingerprint ~ '^[0-9a-f]{64}$'
    )
);

CREATE TABLE payments.invoices (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    invoice_no varchar(40) NOT NULL UNIQUE,
    payment_intent_id uuid NOT NULL,
    attempt_no integer NOT NULL,
    supersedes_invoice_id uuid,
    reissue_reason text,
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL,
    wallet_id uuid NOT NULL,
    chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    network varchar(20) NOT NULL,
    asset varchar(20) NOT NULL,
    token_contract varchar(96) NOT NULL,
    asset_decimals smallint NOT NULL,
    base_payment_amount numeric(38,18) NOT NULL,
    expected_payment_amount numeric(38,18) NOT NULL,
    received_payment_amount numeric(38,18) NOT NULL DEFAULT 0,
    confirmed_payment_amount numeric(38,18) NOT NULL DEFAULT 0,
    base_amount_atomic numeric(78,0) NOT NULL,
    expected_amount_atomic numeric(78,0) NOT NULL,
    received_amount_atomic numeric(78,0) NOT NULL DEFAULT 0,
    confirmed_amount_atomic numeric(78,0) NOT NULL DEFAULT 0,
    payment_address varchar(96) NOT NULL,
    payment_address_canonical bytea NOT NULL,
    exchange_rate_quote_id uuid NOT NULL UNIQUE
        REFERENCES pricing.exchange_rate_quotes(id) ON DELETE RESTRICT,
    exchange_rate numeric(38,18) NOT NULL,
    rate_source varchar(80) NOT NULL,
    quote_valid_until_at_creation timestamptz NOT NULL,
    status varchar(24) NOT NULL DEFAULT 'PENDING',
    funding_outcome varchar(16) NOT NULL DEFAULT 'NONE',
    review_required boolean NOT NULL DEFAULT false,
    invoice_version bigint NOT NULL DEFAULT 1,
    checkout_token_hash bytea NOT NULL UNIQUE,
    checkout_token_ciphertext bytea NOT NULL,
    checkout_token_nonce bytea NOT NULL,
    checkout_token_key_version integer NOT NULL,
    client_ip inet,
    metadata_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    detected_at timestamptz,
    paid_at timestamptz,
    expires_at timestamptz NOT NULL,
    expired_at timestamptz,
    cancelled_at timestamptz,
    matching_until timestamptz NOT NULL,
    reuse_after timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_invoices_payment_intent FOREIGN KEY (
        payment_intent_id, store_id, merchant_id
    ) REFERENCES payments.payment_intents(id, store_id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT fk_invoices_wallet_merchant FOREIGN KEY (wallet_id, merchant_id)
        REFERENCES wallet.wallets(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT fk_invoices_store_merchant FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT uq_invoices_attempt UNIQUE (payment_intent_id, attempt_no),
    CONSTRAINT uq_invoices_id_intent UNIQUE (id, payment_intent_id),
    CONSTRAINT fk_invoices_supersedes_same_intent FOREIGN KEY (
        supersedes_invoice_id, payment_intent_id
    ) REFERENCES payments.invoices(id, payment_intent_id) ON DELETE RESTRICT,
    CONSTRAINT ck_invoices_attempt CHECK (
        attempt_no >= 1
        AND (
            (attempt_no = 1 AND supersedes_invoice_id IS NULL AND reissue_reason IS NULL)
            OR
            (attempt_no > 1 AND supersedes_invoice_id IS NOT NULL
                AND char_length(reissue_reason) BETWEEN 8 AND 1000)
        )
    ),
    CONSTRAINT ck_invoices_asset_decimals CHECK (asset_decimals BETWEEN 0 AND 36),
    CONSTRAINT ck_invoices_amounts CHECK (
        base_payment_amount > 0
        AND expected_payment_amount > 0
        AND received_payment_amount >= 0
        AND confirmed_payment_amount >= 0
        AND confirmed_payment_amount <= received_payment_amount
        AND base_amount_atomic > 0
        AND expected_amount_atomic > 0
        AND received_amount_atomic >= 0
        AND confirmed_amount_atomic >= 0
        AND confirmed_amount_atomic <= received_amount_atomic
    ),
    CONSTRAINT ck_invoices_status CHECK (
        status IN (
            'PENDING', 'DETECTED', 'PARTIAL', 'CONFIRMING', 'PAID',
            'OVERPAID', 'EXPIRED', 'CANCELLED', 'MANUAL_REVIEW', 'REFUNDED'
        )
    ),
    CONSTRAINT ck_invoices_funding_outcome CHECK (
        funding_outcome IN ('NONE', 'PARTIAL', 'EXACT', 'OVERPAID')
    ),
    CONSTRAINT ck_invoices_version CHECK (invoice_version >= 1),
    CONSTRAINT ck_invoices_checkout_key CHECK (
        checkout_token_key_version >= 1
        AND octet_length(checkout_token_hash) >= 32
        AND octet_length(checkout_token_ciphertext) >= 16
        AND octet_length(checkout_token_nonce) >= 12
    ),
    CONSTRAINT ck_invoices_windows CHECK (
        expires_at > created_at
        AND matching_until >= expires_at
        AND reuse_after >= matching_until
    ),
    CONSTRAINT ck_invoices_metadata CHECK (
        jsonb_typeof(metadata_snapshot) = 'object'
        AND pg_column_size(metadata_snapshot) <= 16384
    )
);

ALTER TABLE payments.payment_intents
    ADD CONSTRAINT fk_payment_intents_current_invoice
    FOREIGN KEY (current_invoice_id, id)
    REFERENCES payments.invoices(id, payment_intent_id)
    ON DELETE RESTRICT
    DEFERRABLE INITIALLY DEFERRED;

CREATE UNIQUE INDEX uq_current_receivable_invoice
    ON payments.invoices (payment_intent_id)
    WHERE status IN ('PENDING', 'DETECTED', 'PARTIAL', 'CONFIRMING', 'OVERPAID');

CREATE INDEX ix_invoices_store_created
    ON payments.invoices (store_id, created_at DESC);
CREATE INDEX ix_invoices_store_status_created
    ON payments.invoices (store_id, status, created_at DESC);
CREATE INDEX ix_invoices_wallet_status_expiry
    ON payments.invoices (wallet_id, status, expires_at);
CREATE INDEX ix_invoices_matching
    ON payments.invoices (
        payment_address_canonical, chain_asset_id, created_at, matching_until
    );
CREATE INDEX ix_invoices_expiry
    ON payments.invoices (status, expires_at)
    WHERE status IN ('PENDING', 'DETECTED', 'PARTIAL', 'CONFIRMING');

CREATE TABLE payments.amount_allocation_buckets (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    wallet_id uuid NOT NULL REFERENCES wallet.wallets(id) ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    base_amount_atomic numeric(78,0) NOT NULL,
    suffix_config_version bigint NOT NULL,
    suffix_min_atomic numeric(78,0) NOT NULL,
    suffix_max_atomic numeric(78,0) NOT NULL,
    suffix_step_atomic numeric(78,0) NOT NULL,
    theoretical_capacity integer NOT NULL,
    soft_limit integer NOT NULL,
    hard_limit integer NOT NULL,
    active_reservation_count integer NOT NULL DEFAULT 0,
    next_cursor integer NOT NULL DEFAULT 0,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_amount_allocation_buckets UNIQUE (
        store_id, wallet_id, chain_asset_id, base_amount_atomic, suffix_config_version
    ),
    CONSTRAINT ck_amount_allocation_buckets_amounts CHECK (
        base_amount_atomic > 0
        AND suffix_min_atomic >= 0
        AND suffix_max_atomic >= suffix_min_atomic
        AND suffix_step_atomic > 0
    ),
    CONSTRAINT ck_amount_allocation_buckets_capacity CHECK (
        theoretical_capacity > 0
        AND soft_limit BETWEEN 0 AND theoretical_capacity
        AND hard_limit BETWEEN soft_limit AND theoretical_capacity
        AND active_reservation_count BETWEEN 0 AND theoretical_capacity
        AND next_cursor >= 0
        AND version >= 1
        AND suffix_config_version >= 1
    )
);

CREATE TABLE payments.invoice_amount_reservations (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    invoice_id uuid NOT NULL UNIQUE REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    wallet_id uuid NOT NULL REFERENCES wallet.wallets(id) ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    base_amount_atomic numeric(78,0) NOT NULL,
    expected_amount_atomic numeric(78,0) NOT NULL,
    base_bucket_id uuid NOT NULL
        REFERENCES payments.amount_allocation_buckets(id) ON DELETE RESTRICT,
    suffix_config_version bigint NOT NULL,
    suffix_units integer NOT NULL,
    suffix_scale smallint NOT NULL,
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    reuse_after timestamptz NOT NULL,
    released_at timestamptz,
    release_reason varchar(64),
    CONSTRAINT ck_invoice_amount_reservations_amounts CHECK (
        base_amount_atomic > 0
        AND expected_amount_atomic > 0
        AND suffix_units >= 0
        AND suffix_scale BETWEEN 0 AND 18
        AND suffix_config_version >= 1
    ),
    CONSTRAINT ck_invoice_amount_reservations_window CHECK (
        expires_at >= reserved_at AND reuse_after >= expires_at
    ),
    CONSTRAINT ck_invoice_amount_reservations_release CHECK (
        (released_at IS NULL AND release_reason IS NULL)
        OR
        (released_at IS NOT NULL AND release_reason IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_active_wallet_amount
    ON payments.invoice_amount_reservations (
        wallet_id, chain_asset_id, expected_amount_atomic
    )
    WHERE released_at IS NULL;

CREATE INDEX ix_invoice_reservations_base_occupancy
    ON payments.invoice_amount_reservations (
        store_id, base_amount_atomic, released_at
    );

CREATE TABLE chain.blockchain_transactions (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    network varchar(20) NOT NULL,
    chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    txid char(64) NOT NULL,
    event_index integer NOT NULL,
    block_number bigint NOT NULL,
    block_hash varchar(128) NOT NULL,
    token_contract varchar(96) NOT NULL,
    from_address varchar(96) NOT NULL,
    to_address varchar(96) NOT NULL,
    from_address_canonical bytea NOT NULL,
    to_address_canonical bytea NOT NULL,
    amount numeric(38,18) NOT NULL,
    amount_atomic numeric(78,0) NOT NULL,
    transaction_status varchar(20) NOT NULL,
    confirmation_status varchar(20) NOT NULL DEFAULT 'OBSERVED',
    finality_status varchar(20) NOT NULL DEFAULT 'PENDING',
    match_status varchar(24) NOT NULL DEFAULT 'UNMATCHED',
    block_timestamp timestamptz NOT NULL,
    raw_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    confirmed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_blockchain_transactions_event UNIQUE (network, txid, event_index),
    CONSTRAINT ck_blockchain_transactions_txid CHECK (txid ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_blockchain_transactions_numbers CHECK (
        event_index >= 0 AND block_number >= 0 AND amount > 0 AND amount_atomic > 0
    ),
    CONSTRAINT ck_blockchain_transactions_status CHECK (
        transaction_status IN ('SUCCESS', 'FAILED')
        AND confirmation_status IN ('OBSERVED', 'CONFIRMING', 'CONFIRMED', 'REORGED')
        AND finality_status IN ('PENDING', 'SATISFIED', 'CONFLICT', 'REVOKED')
        AND match_status IN (
            'UNMATCHED', 'PROVISIONAL', 'ALLOCATED', 'AMBIGUOUS', 'IGNORED'
        )
    ),
    CONSTRAINT ck_blockchain_transactions_payload CHECK (
        jsonb_typeof(raw_payload) = 'object'
        AND pg_column_size(raw_payload) <= 262144
    )
);

CREATE INDEX ix_blockchain_transactions_destination
    ON chain.blockchain_transactions (
        chain_asset_id, to_address_canonical, block_timestamp
    );

CREATE TABLE payments.payment_allocations (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    invoice_id uuid NOT NULL REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    blockchain_transaction_id uuid NOT NULL
        REFERENCES chain.blockchain_transactions(id) ON DELETE RESTRICT,
    allocated_amount_atomic numeric(78,0) NOT NULL,
    match_method varchar(24) NOT NULL,
    status varchar(20) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_payment_allocations_event UNIQUE (blockchain_transaction_id),
    CONSTRAINT ck_payment_allocations_amount CHECK (allocated_amount_atomic > 0),
    CONSTRAINT ck_payment_allocations_match_method CHECK (
        match_method IN ('EXACT_AMOUNT', 'EXCLUSIVE_ADDRESS', 'MANUAL_VERIFIED')
    ),
    CONSTRAINT ck_payment_allocations_status CHECK (
        status IN ('PROVISIONAL', 'CONFIRMED', 'REJECTED', 'REVOKED')
    )
);

CREATE INDEX ix_payment_allocations_invoice
    ON payments.payment_allocations (invoice_id, status);

CREATE TABLE payments.manual_review_cases (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    case_no varchar(40) NOT NULL UNIQUE,
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    invoice_id uuid REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    transaction_id uuid REFERENCES chain.blockchain_transactions(id) ON DELETE RESTRICT,
    reason_code varchar(64) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'OPEN',
    risk_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    assigned_user_id uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
    opened_from_status varchar(24),
    original_cancellation_valid boolean NOT NULL DEFAULT false,
    watcher_safe_at timestamptz,
    pending_chain_work boolean NOT NULL DEFAULT true,
    resolution_type varchar(64),
    resolution_code varchar(64),
    resolution_reason text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    resolved_at timestamptz,
    CONSTRAINT ck_manual_review_cases_status CHECK (
        status IN ('OPEN', 'IN_PROGRESS', 'RESOLVED', 'CANCELLED')
    ),
    CONSTRAINT ck_manual_review_cases_risk CHECK (jsonb_typeof(risk_snapshot) = 'object'),
    CONSTRAINT ck_manual_review_cases_resolution CHECK (
        (status IN ('OPEN', 'IN_PROGRESS')
            AND resolved_at IS NULL
            AND resolution_type IS NULL
            AND resolution_code IS NULL
            AND resolution_reason IS NULL)
        OR
        (status IN ('RESOLVED', 'CANCELLED')
            AND resolved_at IS NOT NULL
            AND resolution_type IS NOT NULL
            AND resolution_code IS NOT NULL
            AND resolution_reason IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_open_manual_review_invoice
    ON payments.manual_review_cases (invoice_id)
    WHERE invoice_id IS NOT NULL AND status IN ('OPEN', 'IN_PROGRESS');

CREATE TABLE payments.invoice_status_history (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    invoice_id uuid NOT NULL REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    from_status varchar(24),
    to_status varchar(24) NOT NULL,
    invoice_version bigint NOT NULL,
    cause_type varchar(20) NOT NULL,
    cause_id uuid,
    actor_type varchar(16) NOT NULL,
    actor_user_id uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
    reason_code varchar(64) NOT NULL,
    reason text,
    snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_invoice_status_history_version UNIQUE (invoice_id, invoice_version),
    CONSTRAINT ck_invoice_status_history_version CHECK (invoice_version >= 1),
    CONSTRAINT ck_invoice_status_history_cause CHECK (
        cause_type IN ('CHAIN_EVENT', 'EXPIRY', 'ADMIN', 'REORG', 'SYSTEM')
    ),
    CONSTRAINT ck_invoice_status_history_actor CHECK (
        (actor_type = 'SYSTEM' AND actor_user_id IS NULL)
        OR (actor_type = 'USER' AND actor_user_id IS NOT NULL)
    ),
    CONSTRAINT ck_invoice_status_history_snapshot CHECK (
        jsonb_typeof(snapshot) = 'object'
        AND pg_column_size(snapshot) <= 16384
    )
);

CREATE TABLE payments.idempotency_records (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    store_id uuid NOT NULL REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    route_scope varchar(96) NOT NULL,
    idempotency_key_hash bytea NOT NULL,
    request_fingerprint char(64) NOT NULL,
    state varchar(20) NOT NULL,
    lease_owner uuid,
    lease_generation bigint NOT NULL DEFAULT 1,
    locked_until timestamptz,
    attempt_count integer NOT NULL DEFAULT 1,
    last_error_code varchar(64),
    resource_type varchar(32),
    resource_id uuid,
    response_status integer,
    response_headers_subset jsonb,
    response_body_ciphertext bytea,
    response_body_nonce bytea,
    response_key_version integer,
    response_digest bytea,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz,
    CONSTRAINT uq_idempotency_records_key UNIQUE (
        store_id, route_scope, idempotency_key_hash
    ),
    CONSTRAINT ck_idempotency_records_state CHECK (
        state IN ('IN_PROGRESS', 'RETRYABLE', 'COMPLETED')
    ),
    CONSTRAINT ck_idempotency_records_fingerprint CHECK (
        request_fingerprint ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_idempotency_records_fencing CHECK (
        lease_generation >= 1 AND attempt_count >= 1
    ),
    CONSTRAINT ck_idempotency_records_lease CHECK (
        (state = 'IN_PROGRESS' AND lease_owner IS NOT NULL AND locked_until IS NOT NULL)
        OR
        (state = 'RETRYABLE' AND completed_at IS NULL)
        OR
        (state = 'COMPLETED'
            AND completed_at IS NOT NULL
            AND resource_type IS NOT NULL
            AND resource_id IS NOT NULL
            AND response_status BETWEEN 200 AND 299
            AND response_body_ciphertext IS NOT NULL
            AND response_body_nonce IS NOT NULL
            AND response_key_version >= 1
            AND response_digest IS NOT NULL)
    ),
    CONSTRAINT ck_idempotency_records_expiry CHECK (expires_at > created_at)
);

CREATE INDEX ix_idempotency_records_recovery
    ON payments.idempotency_records (state, locked_until)
    WHERE state IN ('IN_PROGRESS', 'RETRYABLE');

CREATE TABLE auth.api_nonces (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    api_key_id uuid NOT NULL REFERENCES merchant.api_keys(id) ON DELETE RESTRICT,
    nonce_hash bytea NOT NULL,
    request_timestamp timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_api_nonces UNIQUE (api_key_id, nonce_hash),
    CONSTRAINT ck_api_nonces_expiry CHECK (expires_at > created_at)
);

CREATE INDEX ix_api_nonces_expiry ON auth.api_nonces (expires_at);

CREATE TABLE infra.outbox_events (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    event_id varchar(40) NOT NULL UNIQUE,
    aggregate_type varchar(32) NOT NULL,
    aggregate_id uuid NOT NULL,
    aggregate_version bigint NOT NULL,
    event_type varchar(96) NOT NULL,
    payload jsonb NOT NULL,
    state varchar(20) NOT NULL DEFAULT 'PENDING',
    attempt_count integer NOT NULL DEFAULT 0,
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    locked_by uuid,
    locked_until timestamptz,
    last_error_code varchar(64),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_outbox_aggregate_event UNIQUE (
        aggregate_type, aggregate_id, aggregate_version, event_type
    ),
    CONSTRAINT ck_outbox_events_version CHECK (aggregate_version >= 1),
    CONSTRAINT ck_outbox_events_payload CHECK (
        jsonb_typeof(payload) = 'object'
        AND pg_column_size(payload) <= 65536
    ),
    CONSTRAINT ck_outbox_events_state CHECK (
        state IN ('PENDING', 'PROCESSING', 'PUBLISHED', 'FAILED', 'DEAD')
    ),
    CONSTRAINT ck_outbox_events_attempts CHECK (attempt_count >= 0),
    CONSTRAINT ck_outbox_events_lock CHECK (
        (state = 'PROCESSING' AND locked_by IS NOT NULL AND locked_until IS NOT NULL)
        OR state <> 'PROCESSING'
    )
);

CREATE INDEX ix_outbox_events_dispatch
    ON infra.outbox_events (available_at, created_at)
    WHERE state IN ('PENDING', 'FAILED');

CREATE TABLE audit.audit_logs (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    user_id uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
    merchant_id uuid REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid REFERENCES merchant.stores(id) ON DELETE RESTRICT,
    action varchar(96) NOT NULL,
    resource_type varchar(64) NOT NULL,
    resource_id uuid,
    old_data jsonb,
    new_data jsonb,
    reason text,
    mfa_step_up_id uuid REFERENCES auth.mfa_challenges(id) ON DELETE RESTRICT,
    ip_address inet,
    user_agent varchar(512),
    request_id varchar(64),
    prev_hash bytea,
    entry_hash bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_audit_logs_old_data CHECK (
        old_data IS NULL OR jsonb_typeof(old_data) = 'object'
    ),
    CONSTRAINT ck_audit_logs_new_data CHECK (
        new_data IS NULL OR jsonb_typeof(new_data) = 'object'
    )
);

CREATE INDEX ix_audit_logs_scope_time
    ON audit.audit_logs (merchant_id, store_id, created_at DESC);
CREATE INDEX ix_audit_logs_resource
    ON audit.audit_logs (resource_type, resource_id, created_at DESC);

CREATE TABLE infra.system_settings (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    scope_type varchar(20) NOT NULL,
    scope_id uuid,
    setting_key varchar(128) NOT NULL,
    setting_value jsonb NOT NULL,
    is_encrypted boolean NOT NULL DEFAULT false,
    key_version integer,
    version bigint NOT NULL DEFAULT 1,
    updated_by uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_system_settings_scope CHECK (
        scope_type IN ('PLATFORM', 'MERCHANT', 'STORE')
        AND ((scope_type = 'PLATFORM' AND scope_id IS NULL)
            OR (scope_type <> 'PLATFORM' AND scope_id IS NOT NULL))
    ),
    CONSTRAINT ck_system_settings_encryption CHECK (
        (is_encrypted AND key_version IS NOT NULL AND key_version >= 1)
        OR (NOT is_encrypted AND key_version IS NULL)
    ),
    CONSTRAINT ck_system_settings_version CHECK (version >= 1)
);

CREATE UNIQUE INDEX uq_system_settings_scope
    ON infra.system_settings (
        scope_type,
        COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid),
        setting_key
    );

RESET ROLE;
