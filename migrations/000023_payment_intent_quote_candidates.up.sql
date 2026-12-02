-- PostgreSQL-authoritative, currency-kind-neutral quote candidate reader.
--
-- Rate ingestion remains an independent privileged boundary. API traffic can
-- only execute the SECURITY DEFINER reader below and cannot read or mutate raw
-- observations. FIAT and CRYPTO pricing currencies share the same path.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE TABLE pricing.exchange_rate_observations (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    rate_pair_id uuid NOT NULL
        REFERENCES pricing.exchange_rate_pairs(id) ON DELETE RESTRICT,
    pair_config_version integer NOT NULL,
    source_name varchar(80) NOT NULL,
    trust_domain varchar(120) NOT NULL,
    source_kind varchar(24) NOT NULL,
    rate numeric(38,18) NOT NULL,
    observed_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    evidence_sha256 bytea NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    CONSTRAINT uq_exchange_rate_observation UNIQUE (
        rate_pair_id,
        pair_config_version,
        source_name,
        observed_at
    ),
    CONSTRAINT ck_exchange_rate_observation_version CHECK (
        pair_config_version >= 1
    ),
    CONSTRAINT ck_exchange_rate_observation_names CHECK (
        source_name = btrim(source_name)
        AND char_length(source_name) BETWEEN 1 AND 80
        AND trust_domain = lower(btrim(trust_domain))
        AND char_length(trust_domain) BETWEEN 1 AND 120
    ),
    CONSTRAINT ck_exchange_rate_observation_kind CHECK (
        source_kind IN ('MARKET', 'MANUAL_FIXED')
    ),
    CONSTRAINT ck_exchange_rate_observation_rate CHECK (
        rate > 0
        AND rate < power(10::numeric, 20)
    ),
    CONSTRAINT ck_exchange_rate_observation_validity CHECK (
        valid_until > observed_at
    ),
    CONSTRAINT ck_exchange_rate_observation_evidence CHECK (
        jsonb_typeof(evidence) = 'object'
        AND pg_column_size(evidence) <= 16384
        AND octet_length(evidence_sha256) = 32
    ),
    CONSTRAINT ck_exchange_rate_observation_status CHECK (
        (
            status = 'ACTIVE'
            AND revoked_at IS NULL
        )
        OR (
            status = 'REVOKED'
            AND revoked_at IS NOT NULL
        )
    )
);

CREATE INDEX ix_active_exchange_rate_observations
    ON pricing.exchange_rate_observations (
        rate_pair_id,
        pair_config_version,
        valid_until DESC,
        observed_at DESC
    )
    WHERE status = 'ACTIVE';

CREATE TABLE pricing.payment_intent_quote_candidates (
    id uuid PRIMARY KEY,
    merchant_id uuid NOT NULL
        REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL,
    merchant_version bigint NOT NULL,
    store_version bigint NOT NULL,
    pricing_currency_id uuid NOT NULL
        REFERENCES pricing.currencies(id) ON DELETE RESTRICT,
    pricing_currency_code varchar(20) NOT NULL,
    pricing_amount numeric(38,18) NOT NULL,
    network varchar(20) NOT NULL,
    asset varchar(20) NOT NULL,
    payment_chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    rate_pair_id uuid NOT NULL
        REFERENCES pricing.exchange_rate_pairs(id) ON DELETE RESTRICT,
    pair_config_version integer NOT NULL,
    min_rate_snapshot numeric(38,18) NOT NULL,
    max_rate_snapshot numeric(38,18) NOT NULL,
    max_quote_age_seconds integer NOT NULL,
    min_source_count smallint NOT NULL,
    max_source_deviation_bps integer NOT NULL,
    max_total_markup_bps integer NOT NULL,
    quote_commit_margin_seconds integer NOT NULL,
    rate numeric(38,18) NOT NULL,
    source_name varchar(80) NOT NULL,
    source_rates jsonb NOT NULL,
    source_observed_at timestamptz NOT NULL,
    source_valid_until timestamptz NOT NULL,
    quote_expires_at timestamptz NOT NULL,
    platform_markup_bps integer NOT NULL,
    merchant_markup_bps integer NOT NULL,
    store_markup_bps integer NOT NULL,
    rounding_mode varchar(16) NOT NULL,
    calculated_payment_amount numeric(38,18) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    consume_before timestamptz NOT NULL,
    consumed_at timestamptz,
    consumed_quote_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_quote_candidate_store_merchant
        FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_quote_candidate_consumed_quote
        FOREIGN KEY (consumed_quote_id)
        REFERENCES pricing.exchange_rate_quotes(id)
        ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT ck_quote_candidate_versions CHECK (
        merchant_version >= 1
        AND store_version >= 1
        AND pair_config_version >= 1
    ),
    CONSTRAINT ck_quote_candidate_identifiers CHECK (
        pricing_currency_code = upper(pricing_currency_code)
        AND network = upper(network)
        AND asset = upper(asset)
    ),
    CONSTRAINT ck_quote_candidate_amounts CHECK (
        pricing_amount > 0
        AND pricing_amount < power(10::numeric, 20)
        AND rate > 0
        AND rate BETWEEN min_rate_snapshot AND max_rate_snapshot
        AND calculated_payment_amount > 0
        AND calculated_payment_amount < power(10::numeric, 20)
    ),
    CONSTRAINT ck_quote_candidate_policy CHECK (
        max_quote_age_seconds BETWEEN 1 AND 86400
        AND min_source_count BETWEEN 1 AND 16
        AND max_source_deviation_bps BETWEEN 0 AND 10000
        AND max_total_markup_bps BETWEEN 0 AND 10000
        AND quote_commit_margin_seconds
            BETWEEN 0 AND max_quote_age_seconds
        AND platform_markup_bps BETWEEN 0 AND 10000
        AND merchant_markup_bps BETWEEN 0 AND 10000
        AND store_markup_bps BETWEEN 0 AND 10000
        AND platform_markup_bps + merchant_markup_bps
            + store_markup_bps <= max_total_markup_bps
    ),
    CONSTRAINT ck_quote_candidate_sources CHECK (
        source_name = btrim(source_name)
        AND char_length(source_name) BETWEEN 1 AND 80
        AND jsonb_typeof(source_rates) = 'array'
        AND jsonb_array_length(source_rates) BETWEEN 1 AND 16
        AND pg_column_size(source_rates) <= 16384
    ),
    CONSTRAINT ck_quote_candidate_rounding CHECK (
        rounding_mode IN ('CEILING', 'HALF_UP', 'HALF_EVEN')
    ),
    CONSTRAINT ck_quote_candidate_validity CHECK (
        source_valid_until > source_observed_at
        AND quote_expires_at <= source_valid_until
        AND consume_before <= quote_expires_at
        AND consume_before > created_at
    ),
    CONSTRAINT ck_quote_candidate_status CHECK (
        (
            status = 'ACTIVE'
            AND consumed_at IS NULL
            AND consumed_quote_id IS NULL
        )
        OR (
            status = 'CONSUMED'
            AND consumed_at IS NOT NULL
            AND consumed_quote_id IS NOT NULL
            AND consumed_at >= created_at
            AND consumed_at < consume_before
        )
    )
);

CREATE INDEX ix_active_payment_intent_quote_candidates
    ON pricing.payment_intent_quote_candidates (
        consume_before,
        merchant_id,
        store_id
    )
    WHERE status = 'ACTIVE';

COMMENT ON TABLE pricing.exchange_rate_observations IS
    'Append-only trusted rate evidence; API runtime has no direct relation privileges';
COMMENT ON COLUMN pricing.exchange_rate_observations.rate IS
    'Pricing currency units per one payment asset unit';
COMMENT ON TABLE pricing.payment_intent_quote_candidates IS
    'Short-lived one-time database-authoritative pricing snapshots; API runtime has no direct relation privileges';

REVOKE ALL PRIVILEGES ON TABLE
    pricing.exchange_rate_observations
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup;

REVOKE ALL PRIVILEGES ON TABLE
    pricing.payment_intent_quote_candidates
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup;

DO $normalize_rate_observation_api_column_acls$
DECLARE
    v_columns text;
BEGIN
    SELECT string_agg(
        pg_catalog.quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid =
          'pricing.exchange_rate_observations'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;

    EXECUTE pg_catalog.format(
        'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
        'ON TABLE pricing.exchange_rate_observations FROM w2cpay_api',
        v_columns
    );
END
$normalize_rate_observation_api_column_acls$;

DO $normalize_quote_candidate_api_column_acls$
DECLARE
    v_columns text;
BEGIN
    SELECT string_agg(
        pg_catalog.quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid =
          'pricing.payment_intent_quote_candidates'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;

    EXECUTE pg_catalog.format(
        'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
        'ON TABLE pricing.payment_intent_quote_candidates FROM w2cpay_api',
        v_columns
    );
END
$normalize_quote_candidate_api_column_acls$;

GRANT SELECT (
    id,
    rate_pair_id,
    pair_config_version,
    source_name,
    trust_domain,
    source_kind,
    rate,
    observed_at,
    valid_until,
    status,
    created_at,
    revoked_at
) ON pricing.exchange_rate_observations
TO w2cpay_readonly;

GRANT SELECT ON TABLE
    pricing.exchange_rate_observations
TO w2cpay_state_owner;

GRANT SELECT ON TABLE
    pricing.exchange_rate_observations,
    pricing.payment_intent_quote_candidates
TO w2cpay_backup;

GRANT SELECT, INSERT ON TABLE
    pricing.payment_intent_quote_candidates
TO w2cpay_state_owner;

GRANT UPDATE (
    status,
    consumed_at,
    consumed_quote_id
) ON pricing.payment_intent_quote_candidates
TO w2cpay_state_owner;

-- The completion function is owned by w2cpay_state_owner, which deliberately
-- has no UPDATE privilege on rate/configuration columns (the pre-existing
-- currencies.updated_at lock column is not configuration authority). This
-- narrowly scoped table-owner helper acquires FOR SHARE locks without
-- broadening that role. Locks are taken in one deterministic order so a
-- concurrent revoke or configuration change must serialize before a quote is
-- accepted.
CREATE FUNCTION pricing.lock_payment_intent_quote_dependencies_v1(
    p_candidate_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_uuid_v7_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_candidate record;
    v_settlement_currency_id uuid;
    v_expected_count integer;
    v_distinct_count integer;
    v_locked_count integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_candidate_id IS NULL THEN
        RETURN false;
    END IF;

    SELECT
        candidate.rate_pair_id,
        candidate.payment_chain_asset_id,
        candidate.pricing_currency_id,
        candidate.source_name,
        candidate.source_rates
    INTO v_candidate
    FROM pricing.payment_intent_quote_candidates AS candidate
    WHERE candidate.id = p_candidate_id;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    PERFORM rate_pair.id
    FROM pricing.exchange_rate_pairs AS rate_pair
    WHERE rate_pair.id = v_candidate.rate_pair_id
    FOR SHARE OF rate_pair;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    SELECT chain_asset.currency_id
    INTO v_settlement_currency_id
    FROM chain.chain_assets AS chain_asset
    WHERE chain_asset.id = v_candidate.payment_chain_asset_id
    FOR SHARE OF chain_asset;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    SELECT count(*)::integer
    INTO v_locked_count
    FROM (
        SELECT currency.id
        FROM pricing.currencies AS currency
        WHERE currency.id IN (
            v_candidate.pricing_currency_id,
            v_settlement_currency_id
        )
        ORDER BY currency.id
        FOR SHARE OF currency
    ) AS locked_currency;

    v_expected_count := CASE
        WHEN v_candidate.pricing_currency_id =
             v_settlement_currency_id
        THEN 1
        ELSE 2
    END;
    IF v_locked_count <> v_expected_count THEN
        RETURN false;
    END IF;

    IF v_candidate.source_name = 'IDENTITY' THEN
        RETURN true;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(v_candidate.source_rates)
            AS source_rate(value)
        WHERE jsonb_typeof(source_rate.value) <> 'object'
           OR source_rate.value->>'observation_id' IS NULL
           OR source_rate.value->>'observation_id'
              !~ v_uuid_v7_pattern
    ) THEN
        RETURN false;
    END IF;

    SELECT
        count(*)::integer,
        count(
            DISTINCT source_rate.value->>'observation_id'
        )::integer
    INTO v_expected_count, v_distinct_count
    FROM jsonb_array_elements(v_candidate.source_rates)
        AS source_rate(value);

    IF v_expected_count < 1
       OR v_distinct_count <> v_expected_count
    THEN
        RETURN false;
    END IF;

    SELECT count(*)::integer
    INTO v_locked_count
    FROM (
        SELECT observation.id
        FROM pricing.exchange_rate_observations AS observation
        JOIN (
            SELECT DISTINCT
                (source_rate.value->>'observation_id')::uuid AS id
            FROM jsonb_array_elements(v_candidate.source_rates)
                AS source_rate(value)
        ) AS reference
          ON reference.id = observation.id
        ORDER BY observation.id
        FOR SHARE OF observation
    ) AS locked_observation;

    RETURN v_locked_count = v_expected_count;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.lock_payment_intent_quote_dependencies_v1(uuid)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    pricing.lock_payment_intent_quote_dependencies_v1(uuid)
TO w2cpay_state_owner;

-- Expired, unconsumed candidates are short-lived coordination state rather
-- than financial evidence. The Worker removes them in bounded SKIP LOCKED
-- batches; consumed candidates and their quote provenance are retained.
CREATE FUNCTION pricing.purge_expired_payment_intent_quote_candidates_v1(
    p_limit integer
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_deleted integer;
    v_now timestamptz := clock_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_worker',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'Worker runtime role required';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'candidate purge limit must be between 1 and 10000';
    END IF;

    WITH expired_candidate AS MATERIALIZED (
        SELECT candidate.id
        FROM pricing.payment_intent_quote_candidates AS candidate
        WHERE candidate.status = 'ACTIVE'
          AND candidate.consume_before <= v_now
        ORDER BY candidate.consume_before, candidate.id
        FOR UPDATE OF candidate SKIP LOCKED
        LIMIT p_limit
    )
    DELETE FROM pricing.payment_intent_quote_candidates AS candidate
    USING expired_candidate
    WHERE candidate.id = expired_candidate.id;

    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.purge_expired_payment_intent_quote_candidates_v1(integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT USAGE ON SCHEMA pricing TO w2cpay_worker;

GRANT EXECUTE ON FUNCTION
    pricing.purge_expired_payment_intent_quote_candidates_v1(integer)
TO w2cpay_worker;

GRANT CREATE ON SCHEMA pricing, payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION pricing.prepare_payment_intent_quote_candidate_v1(
    p_expected_merchant_id uuid,
    p_expected_store_id uuid,
    p_expected_merchant_version bigint,
    p_expected_store_version bigint,
    p_pricing_currency_code varchar,
    p_pricing_amount numeric,
    p_network varchar,
    p_asset varchar
)
RETURNS TABLE (
    result_status text,
    result_rate_pair_id uuid,
    result_pair_config_version integer,
    result_rate numeric,
    result_source_name varchar,
    result_source_rates jsonb,
    result_source_observed_at timestamptz,
    result_source_valid_until timestamptz,
    result_quote_expires_at timestamptz,
    result_platform_markup_bps integer,
    result_merchant_markup_bps integer,
    result_store_markup_bps integer,
    result_rounding_mode varchar,
    result_calculated_payment_amount numeric
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path =
    pg_catalog, merchant, pricing, chain, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
    v_official_contract constant varchar :=
        'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
    v_official_contract_canonical constant bytea :=
        decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex');
    v_merchant record;
    v_store record;
    v_currency record;
    v_settlement_currency record;
    v_chain_asset record;
    v_pair record;
    v_rates numeric[];
    v_source_count integer;
    v_manual_source_count integer;
    v_rate numeric;
    v_source_name varchar;
    v_source_rates jsonb;
    v_source_observed_at timestamptz;
    v_source_valid_until timestamptz;
    v_quote_expires_at timestamptz;
    v_calculated_payment_amount numeric;
    v_candidate_id uuid;
    v_candidate_consume_before timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_expected_merchant_id IS NULL
       OR p_expected_merchant_id = v_zero_uuid
       OR p_expected_store_id IS NULL
       OR p_expected_store_id = v_zero_uuid
       OR p_expected_merchant_version IS NULL
       OR p_expected_merchant_version < 1
       OR p_expected_store_version IS NULL
       OR p_expected_store_version < 1
       OR p_pricing_currency_code IS NULL
       OR p_pricing_currency_code !~ '^[A-Z0-9]{2,20}$'
       OR p_pricing_amount IS NULL
       OR p_pricing_amount <= 0
       OR p_pricing_amount >= power(10::numeric, 20)
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    SELECT
        merchant.status,
        merchant.version,
        merchant.default_markup_bps
    INTO v_merchant
    FROM merchant.merchants AS merchant
    WHERE merchant.id = p_expected_merchant_id
    FOR SHARE;

    SELECT
        store.status,
        store.version,
        store.markup_bps
    INTO v_store
    FROM merchant.stores AS store
    WHERE store.id = p_expected_store_id
      AND store.merchant_id = p_expected_merchant_id
    FOR SHARE;

    -- FOR SHARE can wait behind a concurrent tenant update. All freshness
    -- calculations below must use wall-clock time after those locks are held.
    v_now := clock_timestamp();

    IF v_merchant.status IS DISTINCT FROM 'ACTIVE'
       OR v_merchant.version IS DISTINCT FROM
          p_expected_merchant_version
       OR v_store.status IS DISTINCT FROM 'ACTIVE'
       OR v_store.version IS DISTINCT FROM p_expected_store_version
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    IF p_network IS DISTINCT FROM 'TRON'
       OR p_asset IS DISTINCT FROM 'USDT'
    THEN
        RETURN QUERY SELECT
            'PAYMENT_METHOD_UNSUPPORTED'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    SELECT currency.*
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
        RETURN QUERY SELECT
            'PRICING_CURRENCY_UNSUPPORTED'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    SELECT
        chain_asset.*,
        settlement_currency.code AS settlement_currency_code,
        settlement_currency.kind AS settlement_currency_kind,
        settlement_currency.status AS settlement_currency_status
    INTO v_chain_asset
    FROM chain.chain_assets AS chain_asset
    JOIN pricing.currencies AS settlement_currency
      ON settlement_currency.id = chain_asset.currency_id
    WHERE chain_asset.network = 'TRON'
      AND chain_asset.chain_id = 'mainnet'
      AND chain_asset.asset_code = 'USDT';

    IF NOT FOUND
       OR v_chain_asset.status IS DISTINCT FROM 'ACTIVE'
       OR v_chain_asset.token_standard IS DISTINCT FROM 'TRC20'
       OR v_chain_asset.contract_address IS DISTINCT FROM
          v_official_contract
       OR v_chain_asset.contract_address_canonical IS DISTINCT FROM
          v_official_contract_canonical
       OR v_chain_asset.decimals IS DISTINCT FROM 6
       OR v_chain_asset.finality_policy IS DISTINCT FROM 'SOLIDIFIED'
       OR v_chain_asset.settlement_currency_code IS DISTINCT FROM 'USDT'
       OR v_chain_asset.settlement_currency_kind IS DISTINCT FROM 'CRYPTO'
       OR v_chain_asset.settlement_currency_status IS DISTINCT FROM 'ACTIVE'
    THEN
        RETURN QUERY SELECT
            'PAYMENT_METHOD_UNSUPPORTED'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    SELECT pair.*
    INTO v_pair
    FROM pricing.exchange_rate_pairs AS pair
    WHERE pair.pricing_currency_id = v_currency.id
      AND pair.payment_chain_asset_id = v_chain_asset.id;

    IF NOT FOUND
       OR v_pair.status IS DISTINCT FROM 'ACTIVE'
       OR v_pair.direction IS DISTINCT FROM
          'PRICING_UNITS_PER_PAYMENT_UNIT'
       OR v_merchant.default_markup_bps + v_store.markup_bps >
          v_pair.max_total_markup_bps
       OR v_pair.max_quote_age_seconds <=
          v_pair.quote_commit_margin_seconds
    THEN
        RETURN QUERY SELECT
            'QUOTE_UNAVAILABLE'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    IF v_currency.id = v_chain_asset.currency_id THEN
        IF v_pair.min_source_count > 1
           OR 1::numeric < v_pair.min_rate
           OR 1::numeric > v_pair.max_rate
        THEN
            RETURN QUERY SELECT
                'QUOTE_UNAVAILABLE'::text,
                NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
                NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
                NULL::timestamptz, NULL::integer, NULL::integer,
                NULL::integer, NULL::varchar, NULL::numeric;
            RETURN;
        END IF;

        v_rate := 1;
        v_source_name := 'IDENTITY';
        v_source_rates := jsonb_build_array(
            jsonb_build_object(
                'source', 'IDENTITY',
                'trust_domain', 'internal.identity',
                'rate', '1',
                'source_kind', 'IDENTITY'
            )
        );
        v_source_observed_at := v_now;
        v_source_valid_until :=
            v_now + pg_catalog.make_interval(
                secs => v_pair.max_quote_age_seconds
            );
    ELSE
        WITH latest_per_source AS (
            SELECT DISTINCT ON (observation.source_name)
                observation.source_name,
                observation.trust_domain,
                observation.source_kind,
                observation.rate,
                observation.observed_at,
                observation.valid_until,
                observation.id,
                observation.evidence_sha256,
                observation.created_at
            FROM pricing.exchange_rate_observations AS observation
            WHERE observation.rate_pair_id = v_pair.id
              AND observation.pair_config_version =
                  v_pair.config_version
              AND observation.status = 'ACTIVE'
              AND observation.observed_at <= v_now + interval '30 seconds'
              AND observation.observed_at >=
                  v_now - pg_catalog.make_interval(
                      secs => v_pair.max_quote_age_seconds
                  )
              AND observation.valid_until >
                  v_now + pg_catalog.make_interval(
                      secs => v_pair.quote_commit_margin_seconds
                  )
              AND observation.valid_until <=
                  observation.observed_at
                  + pg_catalog.make_interval(
                      secs => v_pair.max_quote_age_seconds
                  )
            ORDER BY
                observation.source_name,
                observation.observed_at DESC,
                observation.created_at DESC,
                observation.id DESC
        ),
        latest_per_domain AS (
            SELECT DISTINCT ON (latest_source.trust_domain)
                latest_source.*
            FROM latest_per_source AS latest_source
            ORDER BY
                latest_source.trust_domain,
                latest_source.observed_at DESC,
                latest_source.created_at DESC,
                latest_source.id DESC
        ),
        bounded AS (
            SELECT latest_per_domain.*
            FROM latest_per_domain
            ORDER BY
                latest_per_domain.source_name,
                latest_per_domain.trust_domain
            LIMIT 16
        )
        SELECT
            count(*)::integer,
            count(*) FILTER (
                WHERE bounded.source_kind = 'MANUAL_FIXED'
            )::integer,
            array_agg(bounded.rate ORDER BY bounded.rate),
            min(bounded.observed_at),
            min(bounded.valid_until),
            jsonb_agg(
                jsonb_build_object(
                    'source', bounded.source_name,
                    'trust_domain', bounded.trust_domain,
                    'rate', bounded.rate::text,
                    'source_kind', bounded.source_kind,
                    'observation_id', bounded.id::text,
                    'evidence_sha256',
                        encode(bounded.evidence_sha256, 'hex')
                )
                ORDER BY bounded.source_name, bounded.trust_domain
            )
        INTO
            v_source_count,
            v_manual_source_count,
            v_rates,
            v_source_observed_at,
            v_source_valid_until,
            v_source_rates
        FROM bounded;

        IF v_source_count < v_pair.min_source_count
           OR v_source_count IS DISTINCT FROM (
               SELECT count(DISTINCT source_rate.value->>'source')
               FROM jsonb_array_elements(v_source_rates)
                    AS source_rate(value)
           )
           OR v_source_count IS DISTINCT FROM (
               SELECT count(
                   DISTINCT source_rate.value->>'trust_domain'
               )
               FROM jsonb_array_elements(v_source_rates)
                    AS source_rate(value)
           )
           OR (
               v_manual_source_count > 0
               AND (
                   v_manual_source_count <> v_source_count
                   OR v_source_count <> 1
                   OR v_pair.min_source_count <> 1
               )
           )
        THEN
            RETURN QUERY SELECT
                'QUOTE_UNAVAILABLE'::text,
                NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
                NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
                NULL::timestamptz, NULL::integer, NULL::integer,
                NULL::integer, NULL::varchar, NULL::numeric;
            RETURN;
        END IF;

        IF mod(v_source_count, 2) = 1 THEN
            v_rate := v_rates[(v_source_count + 1) / 2];
        ELSE
            v_rate := round((
                v_rates[v_source_count / 2]
                + v_rates[(v_source_count / 2) + 1]
            ) / 2, 18);
        END IF;
        v_source_name := CASE
            WHEN v_manual_source_count = 1 THEN 'MANUAL_FIXED'
            ELSE 'COMPOSITE_' || v_source_count::text
        END;

        IF v_rate < v_pair.min_rate
           OR v_rate > v_pair.max_rate
           OR EXISTS (
               SELECT 1
               FROM unnest(v_rates) AS candidate(rate)
               WHERE abs(candidate.rate - v_rate) * 10000 / v_rate >
                     v_pair.max_source_deviation_bps
           )
        THEN
            RETURN QUERY SELECT
                'QUOTE_UNAVAILABLE'::text,
                NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
                NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
                NULL::timestamptz, NULL::integer, NULL::integer,
                NULL::integer, NULL::varchar, NULL::numeric;
            RETURN;
        END IF;
    END IF;

    v_quote_expires_at := least(
        v_source_valid_until,
        v_now + pg_catalog.make_interval(
            secs => least(v_pair.max_quote_age_seconds, 300)
        )
    );
    IF v_quote_expires_at <=
       v_now + pg_catalog.make_interval(
           secs => v_pair.quote_commit_margin_seconds
       )
    THEN
        RETURN QUERY SELECT
            'QUOTE_UNAVAILABLE'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    v_calculated_payment_amount :=
        pricing.round_payment_amount_v1(
            (p_pricing_amount / v_rate)
            * (
                10000
                + v_merchant.default_markup_bps
                + v_store.markup_bps
            ) / 10000,
            v_chain_asset.decimals,
            'CEILING'
        );

    -- exchange_rate_quotes.calculated_payment_amount is numeric(38,18), so a
    -- value at or above 10^20 cannot be represented. Reject it here with the
    -- stable quote status instead of returning an unusable candidate that TxB
    -- would later reject (or that a caller could accidentally attempt to
    -- persist).
    IF v_calculated_payment_amount <= 0
       OR v_calculated_payment_amount >= power(10::numeric, 20)
       OR v_calculated_payment_amount * power(
           10::numeric,
           v_chain_asset.decimals
       ) <> trunc(
           v_calculated_payment_amount * power(
               10::numeric,
               v_chain_asset.decimals
           )
       )
    THEN
        RETURN QUERY SELECT
            'QUOTE_UNAVAILABLE'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    -- Observation selection and provider I/O may consume part of the quote
    -- lifetime. Refresh the wall clock immediately before signing the
    -- candidate and refuse an already-stale snapshot.
    v_now := clock_timestamp();
    v_quote_expires_at := least(
        v_source_valid_until,
        v_now + pg_catalog.make_interval(
            secs => least(v_pair.max_quote_age_seconds, 300)
        )
    );
    IF v_source_observed_at > v_now + interval '30 seconds'
       OR v_source_observed_at <
          v_now - pg_catalog.make_interval(
              secs => v_pair.max_quote_age_seconds
          )
       OR v_source_valid_until <=
          v_now + pg_catalog.make_interval(
              secs => v_pair.quote_commit_margin_seconds
          )
       OR v_quote_expires_at <=
          v_now + pg_catalog.make_interval(
              secs => v_pair.quote_commit_margin_seconds
          )
    THEN
        RETURN QUERY SELECT
            'QUOTE_UNAVAILABLE'::text,
            NULL::uuid, NULL::integer, NULL::numeric, NULL::varchar,
            NULL::jsonb, NULL::timestamptz, NULL::timestamptz,
            NULL::timestamptz, NULL::integer, NULL::integer,
            NULL::integer, NULL::varchar, NULL::numeric;
        RETURN;
    END IF;

    v_candidate_id := infra.uuid_v7();
    SELECT jsonb_agg(
        source_rate.value || jsonb_build_object(
            'candidate_id',
            v_candidate_id::text
        )
        ORDER BY source_rate.ordinality
    )
    INTO v_source_rates
    FROM jsonb_array_elements(v_source_rates)
         WITH ORDINALITY AS source_rate(value, ordinality);

    v_candidate_consume_before := least(
        v_quote_expires_at,
        v_now + interval '60 seconds'
    );

    INSERT INTO pricing.payment_intent_quote_candidates (
        id,
        merchant_id,
        store_id,
        merchant_version,
        store_version,
        pricing_currency_id,
        pricing_currency_code,
        pricing_amount,
        network,
        asset,
        payment_chain_asset_id,
        rate_pair_id,
        pair_config_version,
        min_rate_snapshot,
        max_rate_snapshot,
        max_quote_age_seconds,
        min_source_count,
        max_source_deviation_bps,
        max_total_markup_bps,
        quote_commit_margin_seconds,
        rate,
        source_name,
        source_rates,
        source_observed_at,
        source_valid_until,
        quote_expires_at,
        platform_markup_bps,
        merchant_markup_bps,
        store_markup_bps,
        rounding_mode,
        calculated_payment_amount,
        status,
        consume_before,
        created_at
    ) VALUES (
        v_candidate_id,
        p_expected_merchant_id,
        p_expected_store_id,
        p_expected_merchant_version,
        p_expected_store_version,
        v_currency.id,
        v_currency.code,
        p_pricing_amount,
        'TRON',
        'USDT',
        v_chain_asset.id,
        v_pair.id,
        v_pair.config_version,
        v_pair.min_rate,
        v_pair.max_rate,
        v_pair.max_quote_age_seconds,
        v_pair.min_source_count,
        v_pair.max_source_deviation_bps,
        v_pair.max_total_markup_bps,
        v_pair.quote_commit_margin_seconds,
        v_rate,
        v_source_name,
        v_source_rates,
        v_source_observed_at,
        v_source_valid_until,
        v_quote_expires_at,
        0,
        v_merchant.default_markup_bps,
        v_store.markup_bps,
        'CEILING',
        v_calculated_payment_amount,
        'ACTIVE',
        v_candidate_consume_before,
        v_now
    );

    RETURN QUERY SELECT
        'OK'::text,
        v_pair.id,
        v_pair.config_version,
        v_rate,
        v_source_name,
        v_source_rates,
        v_source_observed_at,
        v_source_valid_until,
        v_quote_expires_at,
        0,
        v_merchant.default_markup_bps,
        v_store.markup_bps,
        'CEILING'::varchar,
        v_calculated_payment_amount;
END
$function$;

-- Preserve the reviewed v22 aggregate mutation as an owner-only internal
-- primitive. The public API signature below becomes the authoritative
-- candidate fence without requiring a Go call-site change.
ALTER FUNCTION payments.create_payment_intent_v1(
    uuid, uuid, uuid, bigint, bigint, bigint, varchar,
    bytea, character, uuid, bigint,
    uuid, varchar, uuid, varchar, uuid, varchar,
    varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
    jsonb, inet, uuid, integer, numeric, varchar, jsonb,
    timestamptz, timestamptz, timestamptz,
    integer, integer, integer, varchar, numeric,
    bytea, bytea, bytea, integer
)
RENAME TO create_payment_intent_unverified_v1;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.create_payment_intent_unverified_v1(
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
    payments.create_payment_intent_unverified_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, bigint,
        uuid, varchar, uuid, varchar, uuid, varchar,
        varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
        jsonb, inet, uuid, integer, numeric, varchar, jsonb,
        timestamptz, timestamptz, timestamptz,
        integer, integer, integer, varchar, numeric,
        bytea, bytea, bytea, integer
    )
TO w2cpay_state_owner;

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
    v_uuid_v7_pattern constant text :=
        '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    v_official_contract constant varchar :=
        'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
    v_official_contract_canonical constant bytea :=
        decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex');
    v_replay_path boolean;
    v_candidate_id_text text;
    v_candidate_id uuid;
    v_candidate record;
    v_merchant record;
    v_store record;
    v_currency record;
    v_settlement_currency record;
    v_pair record;
    v_chain_asset record;
    v_candidate_element_count integer;
    v_candidate_id_count integer;
    v_candidate_distinct_count integer;
    v_observation_count integer;
    v_min_observed_at timestamptz;
    v_min_valid_until timestamptz;
    v_completion record;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    -- Completed receipts and an already-existing Store order can never create
    -- a second aggregate. Let the reviewed internal function reconstruct the
    -- immutable response (or return its existing conflict) without requiring
    -- a fresh or still-active one-time candidate.
    SELECT
        EXISTS (
            SELECT 1
            FROM payments.idempotency_records AS receipt
            WHERE receipt.store_id = p_expected_store_id
              AND receipt.route_scope =
                  'POST:/api/v1/payment-intents'
              AND receipt.idempotency_key_hash =
                  p_idempotency_key_hash
              AND receipt.state = 'COMPLETED'
        )
        OR EXISTS (
            SELECT 1
            FROM payments.payment_intents AS payment_intent
            WHERE payment_intent.store_id = p_expected_store_id
              AND payment_intent.external_order_id =
                  p_external_order_id
        )
    INTO v_replay_path;

    IF NOT v_replay_path THEN
        IF p_source_rates IS NULL
           OR jsonb_typeof(p_source_rates) <> 'array'
           OR jsonb_array_length(p_source_rates) NOT BETWEEN 1 AND 16
        THEN
            RETURN QUERY
            SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

        SELECT
            count(*)::integer,
            count(source_rate.value->>'candidate_id')::integer,
            count(
                DISTINCT source_rate.value->>'candidate_id'
            )::integer,
            min(source_rate.value->>'candidate_id')
        INTO
            v_candidate_element_count,
            v_candidate_id_count,
            v_candidate_distinct_count,
            v_candidate_id_text
        FROM jsonb_array_elements(p_source_rates)
            AS source_rate(value);

        IF v_candidate_element_count <>
              jsonb_array_length(p_source_rates)
           OR v_candidate_id_count <> v_candidate_element_count
           OR v_candidate_distinct_count <> 1
           OR v_candidate_id_text IS NULL
           OR v_candidate_id_text !~ v_uuid_v7_pattern
        THEN
            RETURN QUERY
            SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

        v_candidate_id := v_candidate_id_text::uuid;

        SELECT candidate.*
        INTO v_candidate
        FROM pricing.payment_intent_quote_candidates AS candidate
        WHERE candidate.id = v_candidate_id
        FOR UPDATE;

        IF v_candidate.id IS NULL
           OR NOT pricing.lock_payment_intent_quote_dependencies_v1(
               v_candidate.id
           )
        THEN
            RETURN QUERY
            SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

        -- Candidate and every mutable quote dependency are now locked. Refresh
        -- after any lock wait so an invocation cannot carry its statement
        -- start time across the actual consumption deadline.
        v_now := clock_timestamp();

        SELECT
            merchant.status,
            merchant.version,
            merchant.default_markup_bps
        INTO v_merchant
        FROM merchant.merchants AS merchant
        WHERE merchant.id = p_expected_merchant_id;

        SELECT
            store.merchant_id,
            store.status,
            store.version,
            store.markup_bps
        INTO v_store
        FROM merchant.stores AS store
        WHERE store.id = p_expected_store_id;

        SELECT
            currency.id,
            currency.code,
            currency.kind,
            currency.status
        INTO v_currency
        FROM pricing.currencies AS currency
        WHERE currency.id = v_candidate.pricing_currency_id;

        SELECT pair.*
        INTO v_pair
        FROM pricing.exchange_rate_pairs AS pair
        WHERE pair.id = v_candidate.rate_pair_id;

        SELECT chain_asset.*
        INTO v_chain_asset
        FROM chain.chain_assets AS chain_asset
        WHERE chain_asset.id =
              v_candidate.payment_chain_asset_id;

        SELECT
            currency.code,
            currency.kind,
            currency.status
        INTO v_settlement_currency
        FROM pricing.currencies AS currency
        WHERE currency.id = v_chain_asset.currency_id;

        IF v_candidate.status IS DISTINCT FROM 'ACTIVE'
           OR v_candidate.consume_before <= v_now
           OR v_candidate.merchant_id IS DISTINCT FROM
              p_expected_merchant_id
           OR v_candidate.store_id IS DISTINCT FROM p_expected_store_id
           OR v_candidate.merchant_version IS DISTINCT FROM
              p_expected_merchant_version
           OR v_candidate.store_version IS DISTINCT FROM
              p_expected_store_version
           OR v_candidate.pricing_currency_code IS DISTINCT FROM
              p_pricing_currency_code
           OR v_candidate.pricing_amount IS DISTINCT FROM
              p_pricing_amount
           OR v_candidate.network IS DISTINCT FROM p_network
           OR v_candidate.asset IS DISTINCT FROM p_asset
           OR v_candidate.rate_pair_id IS DISTINCT FROM p_rate_pair_id
           OR v_candidate.pair_config_version IS DISTINCT FROM
              p_pair_config_version
           OR v_candidate.rate IS DISTINCT FROM p_rate
           OR v_candidate.source_name IS DISTINCT FROM p_source_name
           OR v_candidate.source_rates IS DISTINCT FROM p_source_rates
           OR v_candidate.source_observed_at IS DISTINCT FROM
              p_source_observed_at
           OR v_candidate.source_valid_until IS DISTINCT FROM
              p_source_valid_until
           OR v_candidate.quote_expires_at IS DISTINCT FROM
              p_quote_expires_at
           OR v_candidate.platform_markup_bps IS DISTINCT FROM
              p_platform_markup_bps
           OR v_candidate.merchant_markup_bps IS DISTINCT FROM
              p_merchant_markup_bps
           OR v_candidate.store_markup_bps IS DISTINCT FROM
              p_store_markup_bps
           OR v_candidate.rounding_mode IS DISTINCT FROM
              p_rounding_mode
           OR v_candidate.calculated_payment_amount IS DISTINCT FROM
              p_calculated_payment_amount
           OR p_quote_id IS NULL
           OR p_quote_id::text !~ v_uuid_v7_pattern
           OR v_merchant.status IS DISTINCT FROM 'ACTIVE'
           OR v_merchant.version IS DISTINCT FROM
              v_candidate.merchant_version
           OR v_merchant.default_markup_bps IS DISTINCT FROM
              v_candidate.merchant_markup_bps
           OR v_store.merchant_id IS DISTINCT FROM
              v_candidate.merchant_id
           OR v_store.status IS DISTINCT FROM 'ACTIVE'
           OR v_store.version IS DISTINCT FROM
              v_candidate.store_version
           OR v_store.markup_bps IS DISTINCT FROM
              v_candidate.store_markup_bps
           OR v_currency.code IS DISTINCT FROM
              v_candidate.pricing_currency_code
           OR v_currency.kind NOT IN ('FIAT', 'CRYPTO')
           OR v_currency.status IS DISTINCT FROM 'ACTIVE'
           OR v_pair.status IS DISTINCT FROM 'ACTIVE'
           OR v_pair.pricing_currency_id IS DISTINCT FROM
              v_candidate.pricing_currency_id
           OR v_pair.payment_chain_asset_id IS DISTINCT FROM
              v_candidate.payment_chain_asset_id
           OR v_pair.config_version IS DISTINCT FROM
              v_candidate.pair_config_version
           OR v_pair.min_rate IS DISTINCT FROM
              v_candidate.min_rate_snapshot
           OR v_pair.max_rate IS DISTINCT FROM
              v_candidate.max_rate_snapshot
           OR v_pair.max_quote_age_seconds IS DISTINCT FROM
              v_candidate.max_quote_age_seconds
           OR v_pair.min_source_count IS DISTINCT FROM
              v_candidate.min_source_count
           OR v_pair.max_source_deviation_bps IS DISTINCT FROM
              v_candidate.max_source_deviation_bps
           OR v_pair.max_total_markup_bps IS DISTINCT FROM
              v_candidate.max_total_markup_bps
           OR v_pair.quote_commit_margin_seconds IS DISTINCT FROM
              v_candidate.quote_commit_margin_seconds
           OR v_chain_asset.currency_id IS NULL
           OR v_chain_asset.network IS DISTINCT FROM 'TRON'
           OR v_chain_asset.chain_id IS DISTINCT FROM 'mainnet'
           OR v_chain_asset.asset_code IS DISTINCT FROM 'USDT'
           OR v_chain_asset.token_standard IS DISTINCT FROM 'TRC20'
           OR v_chain_asset.contract_address IS DISTINCT FROM
              v_official_contract
           OR v_chain_asset.contract_address_canonical IS DISTINCT FROM
              v_official_contract_canonical
           OR v_chain_asset.decimals IS DISTINCT FROM 6
           OR v_chain_asset.finality_policy IS DISTINCT FROM
              'SOLIDIFIED'
           OR v_chain_asset.status IS DISTINCT FROM 'ACTIVE'
           OR v_settlement_currency.code IS DISTINCT FROM 'USDT'
           OR v_settlement_currency.kind IS DISTINCT FROM 'CRYPTO'
           OR v_settlement_currency.status IS DISTINCT FROM 'ACTIVE'
           OR v_candidate.quote_expires_at <=
              v_now + pg_catalog.make_interval(
                  secs => v_candidate.quote_commit_margin_seconds
              )
        THEN
            RETURN QUERY
            SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

        IF v_candidate.source_name = 'IDENTITY' THEN
            IF v_candidate.pricing_currency_id IS DISTINCT FROM
               v_chain_asset.currency_id
               OR v_candidate.rate IS DISTINCT FROM 1::numeric
               OR jsonb_array_length(v_candidate.source_rates) <> 1
               OR NOT v_candidate.source_rates @>
                  jsonb_build_array(
                      jsonb_build_object(
                          'candidate_id', v_candidate.id::text,
                          'source', 'IDENTITY',
                          'trust_domain', 'internal.identity',
                          'rate', '1',
                          'source_kind', 'IDENTITY'
                      )
                  )
            THEN
                RETURN QUERY
                SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
                FROM payments.empty_payment_intent_creation_projection_v1()
                    AS empty_projection;
                RETURN;
            END IF;
        ELSE
            IF EXISTS (
                SELECT 1
                FROM jsonb_array_elements(v_candidate.source_rates)
                    AS source_rate(value)
                WHERE jsonb_typeof(source_rate.value) <> 'object'
                   OR (source_rate.value->>'candidate_id')
                      IS DISTINCT FROM v_candidate.id::text
                   OR (source_rate.value->>'observation_id')
                      !~ v_uuid_v7_pattern
                   OR NOT EXISTS (
                       SELECT 1
                       FROM pricing.exchange_rate_observations
                           AS observation
                       WHERE observation.id =
                             (source_rate.value->>
                              'observation_id')::uuid
                         AND observation.rate_pair_id =
                             v_candidate.rate_pair_id
                         AND observation.pair_config_version =
                             v_candidate.pair_config_version
                         AND observation.source_name =
                             source_rate.value->>'source'
                         AND observation.trust_domain =
                             source_rate.value->>'trust_domain'
                         AND observation.source_kind =
                             source_rate.value->>'source_kind'
                         AND observation.rate::text =
                             source_rate.value->>'rate'
                         AND encode(
                                 observation.evidence_sha256,
                                 'hex'
                             ) =
                             source_rate.value->>'evidence_sha256'
                         AND observation.status = 'ACTIVE'
                         AND observation.observed_at <=
                             v_now + interval '30 seconds'
                         AND observation.observed_at >=
                             v_now - pg_catalog.make_interval(
                                 secs =>
                                     v_candidate.max_quote_age_seconds
                             )
                         AND observation.valid_until >
                             v_now + pg_catalog.make_interval(
                                 secs =>
                                     v_candidate.quote_commit_margin_seconds
                             )
                         AND observation.valid_until <=
                             observation.observed_at
                             + pg_catalog.make_interval(
                                 secs =>
                                     v_candidate.max_quote_age_seconds
                             )
                   )
            ) THEN
                RETURN QUERY
                SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
                FROM payments.empty_payment_intent_creation_projection_v1()
                    AS empty_projection;
                RETURN;
            END IF;

            SELECT
                count(*)::integer,
                min(observation.observed_at),
                min(observation.valid_until)
            INTO
                v_observation_count,
                v_min_observed_at,
                v_min_valid_until
            FROM jsonb_array_elements(v_candidate.source_rates)
                AS source_rate(value)
            JOIN pricing.exchange_rate_observations AS observation
              ON observation.id =
                 (source_rate.value->>'observation_id')::uuid;

            IF v_observation_count IS DISTINCT FROM
               jsonb_array_length(v_candidate.source_rates)
               OR v_min_observed_at IS DISTINCT FROM
                  v_candidate.source_observed_at
               OR v_min_valid_until IS DISTINCT FROM
                  v_candidate.source_valid_until
            THEN
                RETURN QUERY
                SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
                FROM payments.empty_payment_intent_creation_projection_v1()
                    AS empty_projection;
                RETURN;
            END IF;
        END IF;

        -- JSON/evidence validation can itself wait behind an observation
        -- revoke. Recheck all wall-clock fences immediately before entering
        -- the mutating completion function.
        v_now := clock_timestamp();
        IF v_candidate.consume_before <= v_now
           OR v_candidate.source_observed_at >
              v_now + interval '30 seconds'
           OR v_candidate.source_observed_at <
              v_now - pg_catalog.make_interval(
                  secs => v_candidate.max_quote_age_seconds
              )
           OR v_candidate.source_valid_until <=
              v_now + pg_catalog.make_interval(
                  secs => v_candidate.quote_commit_margin_seconds
              )
           OR v_candidate.quote_expires_at <=
              v_now + pg_catalog.make_interval(
                  secs => v_candidate.quote_commit_margin_seconds
              )
        THEN
            RETURN QUERY
            SELECT 'QUOTE_INVALID'::text, false, empty_projection.*
            FROM payments.empty_payment_intent_creation_projection_v1()
                AS empty_projection;
            RETURN;
        END IF;

    END IF;

    SELECT completion.*
    INTO v_completion
    FROM payments.create_payment_intent_unverified_v1(
        p_api_key_id,
        p_expected_merchant_id,
        p_expected_store_id,
        p_expected_api_key_version,
        p_expected_merchant_version,
        p_expected_store_version,
        p_external_order_id,
        p_idempotency_key_hash,
        p_request_fingerprint,
        p_lease_owner,
        p_lease_generation,
        p_payment_intent_id,
        p_payment_id,
        p_invoice_id,
        p_invoice_no,
        p_quote_id,
        p_quote_no,
        p_pricing_currency_code,
        p_pricing_amount,
        p_network,
        p_asset,
        p_description,
        p_webhook_endpoint_no,
        p_return_url,
        p_expires_in,
        p_metadata,
        p_client_ip,
        p_rate_pair_id,
        p_pair_config_version,
        p_rate,
        p_source_name,
        p_source_rates,
        p_source_observed_at,
        p_source_valid_until,
        p_quote_expires_at,
        p_platform_markup_bps,
        p_merchant_markup_bps,
        p_store_markup_bps,
        p_rounding_mode,
        p_calculated_payment_amount,
        p_checkout_token_hash,
        p_checkout_token_ciphertext,
        p_checkout_token_nonce,
        p_checkout_token_key_version
    ) AS completion;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'PaymentIntent internal completion returned no result';
    END IF;

    IF NOT v_replay_path
       AND v_completion.result_status = 'CREATED'
    THEN
        -- Completion may have waited for the idempotency, Wallet, or suffix
        -- locks. If the acceptance fence elapsed, abort the whole transaction
        -- so the newly inserted quote/invoice/outbox cannot commit.
        v_now := clock_timestamp();
        IF v_candidate.consume_before <= v_now
           OR v_candidate.quote_expires_at <=
              v_now + pg_catalog.make_interval(
                  secs => v_candidate.quote_commit_margin_seconds
              )
        THEN
            RAISE EXCEPTION USING ERRCODE = '40001',
                MESSAGE = 'quote candidate expired during completion';
        END IF;

        UPDATE pricing.payment_intent_quote_candidates AS candidate
        SET status = 'CONSUMED',
            consumed_at = v_now,
            consumed_quote_id = p_quote_id
        WHERE candidate.id = v_candidate.id
          AND candidate.status = 'ACTIVE'
          AND candidate.consume_before > v_now
          AND candidate.quote_expires_at >
              v_now + pg_catalog.make_interval(
                  secs => candidate.quote_commit_margin_seconds
              );

        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '40001',
                MESSAGE = 'quote candidate consumption lost its fence';
        END IF;
    END IF;

    RETURN QUERY SELECT
        v_completion.result_status,
        v_completion.result_replayed,
        v_completion.result_payment_intent_id,
        v_completion.result_invoice_id,
        v_completion.result_payment_id,
        v_completion.result_invoice_no,
        v_completion.result_attempt_no,
        v_completion.result_invoice_status,
        v_completion.result_invoice_version,
        v_completion.result_external_order_id,
        v_completion.result_pricing_currency_code,
        v_completion.result_pricing_amount,
        v_completion.result_network,
        v_completion.result_asset,
        v_completion.result_token_contract,
        v_completion.result_payment_address,
        v_completion.result_base_payment_amount,
        v_completion.result_expected_payment_amount,
        v_completion.result_received_payment_amount,
        v_completion.result_confirmed_payment_amount,
        v_completion.result_exchange_rate,
        v_completion.result_rate_source,
        v_completion.result_quote_expires_at,
        v_completion.result_quote_locked_at,
        v_completion.result_expires_at,
        v_completion.result_checkout_token_hash,
        v_completion.result_checkout_token_ciphertext,
        v_completion.result_checkout_token_nonce,
        v_completion.result_checkout_token_key_version,
        v_completion.result_payment_created_at,
        v_completion.result_invoice_created_at,
        v_completion.result_chain_id,
        v_completion.result_token_standard;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.prepare_payment_intent_quote_candidate_v1(
        uuid, uuid, bigint, bigint, varchar, numeric, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    pricing.prepare_payment_intent_quote_candidate_v1(
        uuid, uuid, bigint, bigint, varchar, numeric, varchar, varchar
    )
TO w2cpay_api;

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

REVOKE CREATE ON SCHEMA pricing, payments FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
