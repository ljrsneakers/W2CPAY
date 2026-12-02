\set ON_ERROR_STOP on

-- PostgreSQL-authoritative quote-candidate and raw-rate ACL tests.
-- Run only against an isolated PostgreSQL 16 database migrated through 000023.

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

CREATE FUNCTION pg_temp.complete_candidate(
    p_api_key_id uuid,
    p_merchant_id uuid,
    p_store_id uuid,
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
    p_checkout_token_nonce bytea
)
RETURNS TABLE (
    result_status text,
    result_replayed boolean
)
LANGUAGE sql
SECURITY INVOKER
SET search_path = pg_catalog, payments, pg_temp
AS $function$
    SELECT
        completion.result_status,
        completion.result_replayed
    FROM payments.create_payment_intent_v1(
        p_api_key_id,
        p_merchant_id,
        p_store_id,
        1,
        1,
        1,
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
        'TRON',
        'USDT',
        NULL,
        NULL,
        NULL,
        900,
        '{}'::jsonb,
        '203.0.113.23'::inet,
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
        1
    ) AS completion;
$function$;

DO $catalog_boundary$
DECLARE
    v_function regprocedure :=
        'pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,character varying,numeric,character varying,character varying)'::regprocedure;
    v_create regprocedure :=
        'payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
    v_internal regprocedure :=
        'payments.create_payment_intent_unverified_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
    v_dependency_lock regprocedure :=
        'pricing.lock_payment_intent_quote_dependencies_v1(uuid)'::regprocedure;
    v_candidate_purge regprocedure :=
        'pricing.purge_expired_payment_intent_quote_candidates_v1(integer)'::regprocedure;
    v_role name;
    v_owner name;
    v_table_owner name;
    v_config text[];
    v_definition text;
BEGIN
    IF to_regclass('pricing.exchange_rate_observations') IS NULL
       OR to_regclass(
           'pricing.payment_intent_quote_candidates'
       ) IS NULL
    THEN
        RAISE EXCEPTION 'quote evidence relations are incomplete';
    END IF;

    SELECT owner_role.rolname
    INTO v_table_owner
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = relation.relowner
    WHERE relation.oid =
          'pricing.exchange_rate_observations'::regclass;

    IF v_table_owner IS DISTINCT FROM 'w2cpay_table_owner' THEN
        RAISE EXCEPTION
            'raw observation relation owner drifted: %',
            v_table_owner;
    END IF;

    SELECT owner_role.rolname
    INTO v_table_owner
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = relation.relowner
    WHERE relation.oid =
          'pricing.payment_intent_quote_candidates'::regclass;

    IF v_table_owner IS DISTINCT FROM 'w2cpay_table_owner' THEN
        RAISE EXCEPTION
            'quote-candidate relation owner drifted: %',
            v_table_owner;
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'pricing.exchange_rate_observations'::regclass
          AND constraint_row.conname IN (
              'uq_exchange_rate_observation',
              'ck_exchange_rate_observation_version',
              'ck_exchange_rate_observation_names',
              'ck_exchange_rate_observation_kind',
              'ck_exchange_rate_observation_rate',
              'ck_exchange_rate_observation_validity',
              'ck_exchange_rate_observation_evidence',
              'ck_exchange_rate_observation_status'
          )
    ) <> 8 THEN
        RAISE EXCEPTION 'raw observation constraints are incomplete';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'pricing.payment_intent_quote_candidates'::regclass
          AND constraint_row.conname IN (
              'fk_quote_candidate_store_merchant',
              'fk_quote_candidate_consumed_quote',
              'ck_quote_candidate_versions',
              'ck_quote_candidate_identifiers',
              'ck_quote_candidate_amounts',
              'ck_quote_candidate_policy',
              'ck_quote_candidate_sources',
              'ck_quote_candidate_rounding',
              'ck_quote_candidate_validity',
              'ck_quote_candidate_status'
          )
    ) <> 10 THEN
        RAISE EXCEPTION 'quote-candidate constraints are incomplete';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_row
        WHERE constraint_row.conrelid =
              'pricing.payment_intent_quote_candidates'::regclass
          AND constraint_row.conname =
              'fk_quote_candidate_consumed_quote'
          AND constraint_row.contype = 'f'
          AND constraint_row.condeferrable
          AND constraint_row.condeferred
    ) THEN
        RAISE EXCEPTION
            'candidate-to-immutable-quote FK is not initially deferred';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_indexes AS index_row
        WHERE index_row.schemaname = 'pricing'
          AND index_row.indexname =
              'ix_active_exchange_rate_observations'
          AND index_row.indexdef LIKE '%WHERE%'
          AND index_row.indexdef LIKE '%''ACTIVE''%'
    ) THEN
        RAISE EXCEPTION 'active observation lookup index is absent';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_indexes AS index_row
        WHERE index_row.schemaname = 'pricing'
          AND index_row.indexname =
              'ix_active_payment_intent_quote_candidates'
          AND index_row.indexdef LIKE '%WHERE%'
          AND index_row.indexdef LIKE '%''ACTIVE''%'
    ) THEN
        RAISE EXCEPTION 'active quote-candidate index is absent';
    END IF;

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
           WHERE setting.value LIKE
                 'search_path=pg_catalog,%pg_temp'
       )
       OR position('SECURITY DEFINER' IN v_definition) = 0
       OR position('pg_has_role(' IN v_definition) = 0
       OR position('session_user' IN v_definition) = 0
       OR position('DISTINCT ON (observation.source_name)' IN
                   v_definition) = 0
       OR position('DISTINCT ON (latest_source.trust_domain)' IN
                   v_definition) = 0
       OR position('observation.pair_config_version' IN
                   v_definition) = 0
       OR position('v_pair.config_version' IN v_definition) = 0
       OR position('v_pair.max_source_deviation_bps' IN
                   v_definition) = 0
       OR position('v_calculated_payment_amount >=' IN
                   v_definition) = 0
       OR position('power(10::numeric, 20)' IN
                   v_definition) = 0
       OR position(
           'INSERT INTO pricing.payment_intent_quote_candidates'
           IN v_definition
       ) = 0
       OR position('candidate_id' IN v_definition) = 0
    THEN
        RAISE EXCEPTION
            'quote-candidate function security or precision guard drifted';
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
        RAISE EXCEPTION 'PUBLIC can execute quote-candidate function';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_state_owner',
        'w2cpay_table_owner',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF has_function_privilege(v_role, v_function, 'EXECUTE') THEN
            RAISE EXCEPTION
                '% can execute quote-candidate function',
                v_role;
        END IF;
    END LOOP;

    IF NOT has_function_privilege(
        'w2cpay_api',
        v_function,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'API cannot execute quote-candidate function';
    END IF;

    SELECT
        owner_role.rolname,
        procedure.proconfig,
        pg_catalog.pg_get_functiondef(procedure.oid)
    INTO v_owner, v_config, v_definition
    FROM pg_catalog.pg_proc AS procedure
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = v_dependency_lock;

    IF v_owner IS DISTINCT FROM 'w2cpay_table_owner'
       OR NOT ('row_security=on' = ANY(v_config))
       OR NOT (
           'search_path=pg_catalog, pricing, chain, pg_temp' =
           ANY(v_config)
       )
       OR position('SECURITY DEFINER' IN v_definition) = 0
       OR position('pg_has_role(' IN v_definition) = 0
       OR position('session_user' IN v_definition) = 0
       OR position('FOR SHARE OF rate_pair' IN v_definition) = 0
       OR position('FOR SHARE OF chain_asset' IN v_definition) = 0
       OR position('FOR SHARE OF currency' IN v_definition) = 0
       OR position('FOR SHARE OF observation' IN v_definition) = 0
       OR position('ORDER BY currency.id' IN v_definition) = 0
       OR position('ORDER BY observation.id' IN v_definition) = 0
       OR position('v_locked_count = v_expected_count' IN
                   v_definition) = 0
    THEN
        RAISE EXCEPTION
            'quote dependency-lock helper boundary drifted';
    END IF;

    IF NOT has_function_privilege(
        'w2cpay_state_owner',
        v_dependency_lock,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'state owner cannot execute dependency-lock helper';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF has_function_privilege(
            v_role,
            v_dependency_lock,
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION
                '% can bypass the dependency-lock helper boundary',
                v_role;
        END IF;
    END LOOP;

    SELECT
        owner_role.rolname,
        procedure.proconfig,
        pg_catalog.pg_get_functiondef(procedure.oid)
    INTO v_owner, v_config, v_definition
    FROM pg_catalog.pg_proc AS procedure
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = v_candidate_purge;

    IF v_owner IS DISTINCT FROM 'w2cpay_table_owner'
       OR NOT ('row_security=on' = ANY(v_config))
       OR NOT (
           'search_path=pg_catalog, pricing, pg_temp' =
           ANY(v_config)
       )
       OR position('SECURITY DEFINER' IN v_definition) = 0
       OR position('pg_has_role(' IN v_definition) = 0
       OR position('session_user' IN v_definition) = 0
       OR position('p_limit NOT BETWEEN 1 AND 10000' IN
                   v_definition) = 0
       OR position('candidate.status = ''ACTIVE''' IN
                   v_definition) = 0
       OR position('candidate.consume_before <= v_now' IN
                   v_definition) = 0
       OR position('SKIP LOCKED' IN v_definition) = 0
       OR position('LIMIT p_limit' IN v_definition) = 0
       OR position(
           'DELETE FROM pricing.payment_intent_quote_candidates'
           IN v_definition
       ) = 0
    THEN
        RAISE EXCEPTION
            'expired quote-candidate purge boundary drifted';
    END IF;

    IF NOT has_schema_privilege(
           'w2cpay_worker', 'pricing', 'USAGE'
       )
       OR NOT has_function_privilege(
           'w2cpay_worker', v_candidate_purge, 'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_worker',
           'pricing.payment_intent_quote_candidates',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_worker',
           'pricing.payment_intent_quote_candidates',
           'DELETE'
       )
       OR has_any_column_privilege(
           'w2cpay_worker',
           'pricing.payment_intent_quote_candidates',
           'SELECT'
       )
    THEN
        RAISE EXCEPTION
            'Worker quote-candidate purge capability drifted';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_state_owner',
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF has_function_privilege(
            v_role,
            v_candidate_purge,
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION
                '% can execute the Worker-only candidate purge',
                v_role;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                procedure.proacl,
                pg_catalog.acldefault('f', procedure.proowner)
            )
        ) AS privilege
        WHERE procedure.oid IN (
            v_dependency_lock::oid,
            v_candidate_purge::oid
        )
          AND privilege.grantee = 0
          AND privilege.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'PUBLIC can execute a quote dependency maintenance helper';
    END IF;

    SELECT
        owner_role.rolname,
        procedure.proconfig,
        pg_catalog.pg_get_functiondef(procedure.oid)
    INTO v_owner, v_config, v_definition
    FROM pg_catalog.pg_proc AS procedure
    JOIN pg_catalog.pg_roles AS owner_role
      ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = v_create;

    IF v_owner IS DISTINCT FROM 'w2cpay_state_owner'
       OR NOT ('row_security=on' = ANY(v_config))
       OR position('SECURITY DEFINER' IN v_definition) = 0
       OR position(
           'payment_intent_quote_candidates'
           IN v_definition
       ) = 0
       OR position('FOR UPDATE' IN v_definition) = 0
       OR position(
           'lock_payment_intent_quote_dependencies_v1'
           IN v_definition
       ) = 0
       OR (
           SELECT count(*)
           FROM pg_catalog.regexp_matches(
               v_definition,
               'clock_timestamp\(\)',
               'g'
           )
       ) < 3
       OR position(
           'quote candidate expired during completion'
           IN v_definition
       ) = 0
       OR position('create_payment_intent_unverified_v1' IN
                   v_definition) = 0
       OR position('status = ''CONSUMED''' IN v_definition) = 0
    THEN
        RAISE EXCEPTION
            'authoritative PaymentIntent wrapper drifted';
    END IF;

    IF NOT has_function_privilege(
        'w2cpay_api', v_create, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_state_owner', v_create, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_api', v_internal, 'EXECUTE'
    ) OR NOT has_function_privilege(
        'w2cpay_state_owner', v_internal, 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'PaymentIntent wrapper/internal executable boundary drifted';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF has_function_privilege(
            v_role, v_internal, 'EXECUTE'
        ) THEN
            RAISE EXCEPTION
                '% can bypass the authoritative wrapper',
                v_role;
        END IF;
    END LOOP;

    IF NOT has_table_privilege(
        'w2cpay_backup',
        'pricing.exchange_rate_observations',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_backup',
        'pricing.payment_intent_quote_candidates',
        'SELECT'
    ) OR has_column_privilege(
        'w2cpay_readonly',
        'pricing.exchange_rate_observations',
        'evidence',
        'SELECT'
    ) OR has_column_privilege(
        'w2cpay_readonly',
        'pricing.exchange_rate_observations',
        'evidence_sha256',
        'SELECT'
    ) OR NOT has_column_privilege(
        'w2cpay_readonly',
        'pricing.exchange_rate_observations',
        'rate',
        'SELECT'
    ) THEN
        RAISE EXCEPTION
            'backup or human-read evidence ACL drifted';
    END IF;
END
$catalog_boundary$;

DO $state_owner_dependency_update_boundary$
DECLARE
    v_relation regclass;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'pricing.exchange_rate_pairs'::regclass,
        'chain.chain_assets'::regclass,
        'pricing.exchange_rate_observations'::regclass
    ]
    LOOP
        IF has_table_privilege(
               'w2cpay_state_owner', v_relation, 'UPDATE'
           )
           OR has_any_column_privilege(
               'w2cpay_state_owner', v_relation, 'UPDATE'
           )
        THEN
            RAISE EXCEPTION
                'state owner retains dependency UPDATE capability on %',
                v_relation;
        END IF;
    END LOOP;

    -- v18 deliberately granted only currencies.updated_at so its existing
    -- admin-tenant SECURITY DEFINER functions can acquire FOR SHARE locks.
    -- v23 must neither widen that historical lock-only capability to the
    -- relation nor grant UPDATE on any pricing/configuration column.
    IF has_table_privilege(
           'w2cpay_state_owner',
           'pricing.currencies',
           'UPDATE'
       )
       OR NOT has_column_privilege(
           'w2cpay_state_owner',
           'pricing.currencies',
           'updated_at',
           'UPDATE'
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_attribute AS attribute
           WHERE attribute.attrelid = 'pricing.currencies'::regclass
             AND attribute.attnum > 0
             AND NOT attribute.attisdropped
             AND attribute.attname <> 'updated_at'
             AND has_column_privilege(
                 'w2cpay_state_owner',
                 'pricing.currencies',
                 attribute.attname,
                 'UPDATE'
             )
       )
    THEN
        RAISE EXCEPTION
            'state owner currency lock-only UPDATE boundary drifted';
    END IF;
END
$state_owner_dependency_update_boundary$;

DO $api_direct_acl_boundary$
DECLARE
    v_relation regclass;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'pricing.exchange_rate_observations'::regclass,
        'pricing.payment_intent_quote_candidates'::regclass,
        'pricing.exchange_rate_pairs'::regclass
    ]
    LOOP
        IF has_table_privilege(
               'w2cpay_api', v_relation, 'SELECT'
           )
           OR has_table_privilege(
               'w2cpay_api', v_relation, 'INSERT'
           )
           OR has_table_privilege(
               'w2cpay_api', v_relation, 'UPDATE'
           )
           OR has_table_privilege(
               'w2cpay_api', v_relation, 'DELETE'
           )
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
                'API retains direct raw pricing capability on %',
                v_relation;
        END IF;
    END LOOP;
END
$api_direct_acl_boundary$;

BEGIN;

SELECT
    infra.uuid_v7() AS usd_id,
    infra.uuid_v7() AS btc_id,
    infra.uuid_v7() AS usdt_id,
    infra.uuid_v7() AS tiny_id,
    infra.uuid_v7() AS chain_asset_id,
    infra.uuid_v7() AS merchant_id,
    infra.uuid_v7() AS store_id,
    infra.uuid_v7() AS api_key_id,
    infra.uuid_v7() AS issuance_id,
    infra.uuid_v7() AS wallet_id,
    infra.uuid_v7() AS usd_pair_id,
    infra.uuid_v7() AS btc_pair_id,
    infra.uuid_v7() AS usdt_pair_id,
    infra.uuid_v7() AS tiny_pair_id,
    infra.uuid_v7() AS duplicate_source_observation_id,
    infra.uuid_v7() AS deviation_observation_id,
    infra.uuid_v7() AS usd_lease_owner,
    infra.uuid_v7() AS usd_intent_id,
    infra.uuid_v7() AS usd_invoice_id,
    infra.uuid_v7() AS usd_quote_id,
    infra.uuid_v7() AS btc_lease_owner,
    infra.uuid_v7() AS btc_intent_id,
    infra.uuid_v7() AS btc_invoice_id,
    infra.uuid_v7() AS btc_quote_id,
    infra.uuid_v7() AS identity_lease_owner,
    infra.uuid_v7() AS identity_intent_id,
    infra.uuid_v7() AS identity_invoice_id,
    infra.uuid_v7() AS identity_quote_id
\gset

SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, symbol,
    display_decimals, calculation_decimals, status
) VALUES
    (
        :'usd_id', 'USD', 'FIAT', 'US Dollar', '$',
        2, 2, 'ACTIVE'
    ),
    (
        :'btc_id', 'BTC', 'CRYPTO', 'Bitcoin', 'BTC',
        8, 8, 'ACTIVE'
    ),
    (
        :'usdt_id', 'USDT', 'CRYPTO', 'Tether USD', 'USDT',
        6, 6, 'ACTIVE'
    ),
    (
        :'tiny_id', 'TINY', 'CRYPTO', 'Tiny-rate asset', 'TINY',
        2, 2, 'ACTIVE'
    );

INSERT INTO chain.chain_assets (
    id, currency_id, network, chain_id, asset_code,
    token_standard, contract_address, contract_address_canonical,
    decimals, finality_policy, status, config_version
) VALUES (
    :'chain_asset_id',
    :'usdt_id',
    'TRON',
    'mainnet',
    'USDT',
    'TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    6,
    'SOLIDIFIED',
    'ACTIVE',
    1
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps, version
) VALUES (
    :'merchant_id',
    'M-QC-0001',
    'Quote Candidate Merchant',
    'ACTIVE',
    'UTC',
    :'usd_id',
    100,
    1
);

INSERT INTO merchant.stores (
    id, merchant_id, store_no, name, domain, status,
    default_pricing_currency_id, markup_bps, version
) VALUES (
    :'store_id',
    :'merchant_id',
    'S-QC-0001',
    'Quote Candidate Store',
    'quote-candidate.example.invalid',
    'ACTIVE',
    :'usd_id',
    50,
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
    'w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    1,
    decode(repeat('61', 71), 'hex'),
    decode(repeat('62', 12), 'hex'),
    1,
    decode(repeat('63', 32), 'hex'),
    repeat('63', 8),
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
    :'chain_asset_id',
    'TRON',
    'USDT',
    'T222222222222222222222222222222222',
    decode(
        '412222222222222222222222222222222222222222',
        'hex'
    ),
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
    :'chain_asset_id',
    1,
    100,
    1000,
    100,
    8,
    10,
    'ACTIVE'
);

INSERT INTO pricing.exchange_rate_pairs (
    id, pricing_currency_id, payment_chain_asset_id,
    min_rate, max_rate, max_quote_age_seconds,
    min_source_count, max_source_deviation_bps,
    max_total_markup_bps, quote_commit_margin_seconds,
    status, config_version
) VALUES
    (
        :'usd_pair_id', :'usd_id', :'chain_asset_id',
        0.5, 2, 600, 4, 500, 500, 30, 'ACTIVE', 1
    ),
    (
        :'btc_pair_id', :'btc_id', :'chain_asset_id',
        0.000015, 0.000018, 600, 3, 1000, 500, 30,
        'ACTIVE', 1
    ),
    (
        :'usdt_pair_id', :'usdt_id', :'chain_asset_id',
        0.999, 1.001, 600, 1, 0, 500, 30, 'ACTIVE', 1
    ),
    (
        :'tiny_pair_id', :'tiny_id', :'chain_asset_id',
        0.000000000000000001, 0.000000000000000001,
        600, 1, 0, 500, 30, 'ACTIVE', 1
    );

INSERT INTO pricing.exchange_rate_observations (
    rate_pair_id, pair_config_version, source_name,
    trust_domain, source_kind, rate, observed_at, valid_until,
    evidence, evidence_sha256
) VALUES
    (
        :'usd_pair_id', 1, 'USD_ALPHA',
        'alpha.example', 'MARKET', 0.98,
        clock_timestamp() - interval '20 seconds',
        clock_timestamp() + interval '500 seconds',
        '{"sequence":1}'::jsonb, decode(repeat('11', 32), 'hex')
    ),
    (
        :'usd_pair_id', 1, 'USD_ALPHA',
        'alpha.example', 'MARKET', 1.00,
        clock_timestamp() - interval '5 seconds',
        clock_timestamp() + interval '500 seconds',
        '{"sequence":2}'::jsonb, decode(repeat('12', 32), 'hex')
    ),
    (
        :'usd_pair_id', 1, 'USD_BETA',
        'beta.example', 'MARKET', 1.02,
        clock_timestamp() - interval '4 seconds',
        clock_timestamp() + interval '500 seconds',
        '{}'::jsonb, decode(repeat('13', 32), 'hex')
    ),
    (
        :'usd_pair_id', 1, 'USD_GAMMA',
        'gamma.example', 'MARKET', 1.04,
        clock_timestamp() - interval '3 seconds',
        clock_timestamp() + interval '500 seconds',
        '{}'::jsonb, decode(repeat('14', 32), 'hex')
    ),
    (
        :'usd_pair_id', 1, 'USD_DELTA',
        'delta.example', 'MARKET', 1.06,
        clock_timestamp() - interval '2 seconds',
        clock_timestamp() + interval '500 seconds',
        '{}'::jsonb, decode(repeat('15', 32), 'hex')
    ),
    (
        :'btc_pair_id', 1, 'BTC_ALPHA',
        'btc-alpha.example', 'MARKET', 0.00001600,
        clock_timestamp() - interval '5 seconds',
        clock_timestamp() + interval '500 seconds',
        '{}'::jsonb, decode(repeat('21', 32), 'hex')
    ),
    (
        :'btc_pair_id', 1, 'BTC_BETA',
        'btc-beta.example', 'MARKET', 0.00001610,
        clock_timestamp() - interval '4 seconds',
        clock_timestamp() + interval '500 seconds',
        '{}'::jsonb, decode(repeat('22', 32), 'hex')
    ),
    (
        :'btc_pair_id', 1, 'BTC_GAMMA',
        'btc-gamma.example', 'MARKET', 0.00001620,
        clock_timestamp() - interval '3 seconds',
        clock_timestamp() + interval '500 seconds',
        '{}'::jsonb, decode(repeat('23', 32), 'hex')
    ),
    (
        :'tiny_pair_id', 1, 'TINY_FIXED',
        'tiny-fixed.example', 'MANUAL_FIXED',
        0.000000000000000001,
        clock_timestamp() - interval '2 seconds',
        clock_timestamp() + interval '500 seconds',
        '{"approved":true}'::jsonb,
        decode(repeat('31', 32), 'hex')
    );

RESET ROLE;

-- Use the actual capability role as session_user. SET ROLE from a superuser is
-- insufficient proof because pg_has_role(superuser, ..., MEMBER) is true.
SET SESSION AUTHORIZATION w2cpay_api;

SELECT
    result_status AS usd_status,
    result_rate_pair_id AS usd_result_pair_id,
    result_pair_config_version AS usd_config_version,
    result_rate AS usd_rate,
    result_source_name AS usd_source_name,
    result_source_rates AS usd_source_rates,
    result_source_observed_at AS usd_observed_at,
    result_source_valid_until AS usd_valid_until,
    result_quote_expires_at AS usd_expires_at,
    result_platform_markup_bps AS usd_platform_markup,
    result_merchant_markup_bps AS usd_merchant_markup,
    result_store_markup_bps AS usd_store_markup,
    result_rounding_mode AS usd_rounding_mode,
    result_calculated_payment_amount AS usd_payment_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT
    result_status AS btc_status,
    result_rate AS btc_rate,
    result_source_name AS btc_source_name,
    result_source_rates AS btc_source_rates,
    result_source_observed_at AS btc_observed_at,
    result_source_valid_until AS btc_valid_until,
    result_quote_expires_at AS btc_expires_at,
    result_calculated_payment_amount AS btc_payment_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'BTC', 0.01610000, 'TRON', 'USDT'
)
\gset

SELECT
    result_status AS identity_status,
    result_rate AS identity_rate,
    result_source_name AS identity_source_name,
    result_source_rates AS identity_source_rates,
    result_source_observed_at AS identity_observed_at,
    result_source_valid_until AS identity_valid_until,
    result_quote_expires_at AS identity_expires_at,
    result_calculated_payment_amount AS identity_payment_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USDT', 10, 'TRON', 'USDT'
)
\gset

SELECT result_status AS huge_amount_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'TINY', 1000, 'TRON', 'USDT'
)
\gset

SELECT result_status AS precision_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100.001, 'TRON', 'USDT'
)
\gset

SELECT result_status AS unknown_currency_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'ZZZ', 100, 'TRON', 'USDT'
)
\gset

SELECT result_status AS method_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'ETHEREUM', 'USDT'
)
\gset

SELECT result_status AS version_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 2, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT result_status AS malformed_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'usd', 100, 'TRON', 'USDT'
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'usd_status' = 'OK'
    AND :'usd_result_pair_id'::uuid = :'usd_pair_id'::uuid
    AND :'usd_config_version'::integer = 1
    AND :'usd_rate'::numeric = 1.03
    AND :'usd_source_name' = 'COMPOSITE_4'
    AND jsonb_array_length(:'usd_source_rates'::jsonb) = 4
    AND (
        SELECT count(DISTINCT value->>'source') = 4
        FROM jsonb_array_elements(
            :'usd_source_rates'::jsonb
        )
    )
    AND (
        SELECT count(DISTINCT value->>'trust_domain') = 4
        FROM jsonb_array_elements(
            :'usd_source_rates'::jsonb
        )
    )
    AND EXISTS (
        SELECT 1
        FROM jsonb_array_elements(
            :'usd_source_rates'::jsonb
        ) AS source_rate(value)
        WHERE source_rate.value->>'source' = 'USD_ALPHA'
          AND (source_rate.value->>'rate')::numeric = 1
    )
    AND (
        SELECT count(
            DISTINCT source_rate.value->>'candidate_id'
        ) = 1
        FROM jsonb_array_elements(
            :'usd_source_rates'::jsonb
        ) AS source_rate(value)
    )
    AND :'usd_platform_markup'::integer = 0
    AND :'usd_merchant_markup'::integer = 100
    AND :'usd_store_markup'::integer = 50
    AND :'usd_rounding_mode' = 'CEILING'
    AND :'usd_payment_amount'::numeric = 98.543690
    AND :'usd_expires_at'::timestamptz <=
        :'usd_valid_until'::timestamptz
    AND :'usd_expires_at'::timestamptz >
        statement_timestamp() + interval '20 seconds',
    'FIAT USD composite median, dedup, markup or precision failed'
);

SELECT pg_temp.assert_true(
    :'btc_status' = 'OK'
    AND :'btc_rate'::numeric = 0.00001610
    AND :'btc_source_name' = 'COMPOSITE_3'
    AND jsonb_array_length(:'btc_source_rates'::jsonb) = 3
    AND :'btc_payment_amount'::numeric = 1015.000000,
    'CRYPTO BTC did not use the generic multi-source path'
);

SELECT pg_temp.assert_true(
    :'identity_status' = 'OK'
    AND :'identity_rate'::numeric = 1
    AND :'identity_source_name' = 'IDENTITY'
    AND jsonb_array_length(
        :'identity_source_rates'::jsonb
    ) = 1
    AND :'identity_source_rates'::jsonb @>
        '[{
          "source":"IDENTITY",
          "trust_domain":"internal.identity",
          "rate":"1"
        }]'::jsonb
    AND :'identity_payment_amount'::numeric = 10.150000,
    'USDT identity quote did not use the generic function'
);

SELECT pg_temp.assert_true(
    :'huge_amount_status' = 'QUOTE_UNAVAILABLE'
    AND :'precision_status' = 'PRICING_CURRENCY_UNSUPPORTED'
    AND :'unknown_currency_status' =
        'PRICING_CURRENCY_UNSUPPORTED'
    AND :'method_status' = 'PAYMENT_METHOD_UNSUPPORTED'
    AND :'version_status' = 'INELIGIBLE'
    AND :'malformed_status' = 'INELIGIBLE',
    'stable quote-candidate error statuses drifted'
);

-- The unchanged public TxB signature must consume the one-time candidate for
-- FIAT, non-identity CRYPTO and identity pricing. A completed call must replay
-- even though its candidate is already consumed.
SET SESSION AUTHORIZATION w2cpay_api;

SELECT result_lease_generation AS usd_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-USD-001',
    decode(repeat('71', 32), 'hex'),
    repeat('a', 64)::char(64),
    :'usd_lease_owner',
    60
)
\gset

SELECT
    result_status AS usd_complete_status,
    result_replayed AS usd_complete_replayed
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-USD-001',
    decode(repeat('71', 32), 'hex'),
    repeat('a', 64)::char(64),
    :'usd_lease_owner', :'usd_claim_generation',
    :'usd_intent_id', 'pi_01K10000000000000000000001',
    :'usd_invoice_id', 'inv_01K10000000000000000000001',
    :'usd_quote_id', 'q_01K10000000000000000000001',
    'USD', 100,
    :'usd_pair_id', :'usd_config_version',
    :'usd_rate', :'usd_source_name', :'usd_source_rates',
    :'usd_observed_at', :'usd_valid_until', :'usd_expires_at',
    :'usd_platform_markup', :'usd_merchant_markup',
    :'usd_store_markup', :'usd_rounding_mode',
    :'usd_payment_amount',
    decode(repeat('81', 32), 'hex'),
    decode(repeat('82', 32), 'hex'),
    decode(repeat('83', 12), 'hex')
)
\gset

SELECT
    result_status AS usd_complete_replay_status,
    result_replayed AS usd_complete_replay_flag
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-USD-001',
    decode(repeat('71', 32), 'hex'),
    repeat('a', 64)::char(64),
    :'usd_lease_owner', :'usd_claim_generation',
    :'usd_intent_id', 'pi_01K10000000000000000000001',
    :'usd_invoice_id', 'inv_01K10000000000000000000001',
    :'usd_quote_id', 'q_01K10000000000000000000001',
    'USD', 100,
    :'usd_pair_id', :'usd_config_version',
    :'usd_rate', :'usd_source_name', :'usd_source_rates',
    :'usd_observed_at', :'usd_valid_until', :'usd_expires_at',
    :'usd_platform_markup', :'usd_merchant_markup',
    :'usd_store_markup', :'usd_rounding_mode',
    :'usd_payment_amount',
    decode(repeat('81', 32), 'hex'),
    decode(repeat('82', 32), 'hex'),
    decode(repeat('83', 12), 'hex')
)
\gset

SELECT result_lease_generation AS btc_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-BTC-001',
    decode(repeat('72', 32), 'hex'),
    repeat('b', 64)::char(64),
    :'btc_lease_owner',
    60
)
\gset

SELECT
    result_status AS btc_complete_status,
    result_replayed AS btc_complete_replayed
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-BTC-001',
    decode(repeat('72', 32), 'hex'),
    repeat('b', 64)::char(64),
    :'btc_lease_owner', :'btc_claim_generation',
    :'btc_intent_id', 'pi_01K10000000000000000000002',
    :'btc_invoice_id', 'inv_01K10000000000000000000002',
    :'btc_quote_id', 'q_01K10000000000000000000002',
    'BTC', 0.01610000,
    :'btc_pair_id', 1,
    :'btc_rate', :'btc_source_name', :'btc_source_rates',
    :'btc_observed_at', :'btc_valid_until', :'btc_expires_at',
    0, 100, 50, 'CEILING',
    :'btc_payment_amount',
    decode(repeat('84', 32), 'hex'),
    decode(repeat('85', 32), 'hex'),
    decode(repeat('86', 12), 'hex')
)
\gset

SELECT result_lease_generation AS identity_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-USDT-001',
    decode(repeat('73', 32), 'hex'),
    repeat('c', 64)::char(64),
    :'identity_lease_owner',
    60
)
\gset

SELECT
    result_status AS identity_complete_status,
    result_replayed AS identity_complete_replayed
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-USDT-001',
    decode(repeat('73', 32), 'hex'),
    repeat('c', 64)::char(64),
    :'identity_lease_owner', :'identity_claim_generation',
    :'identity_intent_id', 'pi_01K10000000000000000000003',
    :'identity_invoice_id', 'inv_01K10000000000000000000003',
    :'identity_quote_id', 'q_01K10000000000000000000003',
    'USDT', 10,
    :'usdt_pair_id', 1,
    :'identity_rate', :'identity_source_name',
    :'identity_source_rates',
    :'identity_observed_at', :'identity_valid_until',
    :'identity_expires_at',
    0, 100, 50, 'CEILING',
    :'identity_payment_amount',
    decode(repeat('87', 32), 'hex'),
    decode(repeat('88', 32), 'hex'),
    decode(repeat('89', 12), 'hex')
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'usd_complete_status' = 'CREATED'
    AND :'usd_complete_replayed'::boolean = false
    AND :'usd_complete_replay_status' = 'REPLAYED'
    AND :'usd_complete_replay_flag'::boolean = true
    AND :'btc_complete_status' = 'CREATED'
    AND :'btc_complete_replayed'::boolean = false
    AND :'identity_complete_status' = 'CREATED'
    AND :'identity_complete_replayed'::boolean = false,
    'normal candidate consumption or completed replay failed'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 3
        FROM payments.payment_intents
        WHERE store_id = :'store_id'
    )
    AND (
        SELECT count(*) = 3
        FROM payments.invoices
        WHERE store_id = :'store_id'
    )
    AND (
        SELECT count(*) = 3
        FROM pricing.payment_intent_quote_candidates
        WHERE status = 'CONSUMED'
          AND consumed_quote_id IN (
              :'usd_quote_id',
              :'btc_quote_id',
              :'identity_quote_id'
          )
    )
    AND (
        SELECT count(*) = 3
        FROM infra.outbox_events
        WHERE aggregate_id IN (
            :'usd_invoice_id',
            :'btc_invoice_id',
            :'identity_invoice_id'
        )
          AND event_type = 'payment.created'
    ),
    'candidate consumption was not atomic with PaymentIntent creation'
);

-- The consumed-candidate link is initially deferred because the immutable
-- quote is inserted by the same aggregate transaction. Force the constraint
-- immediate with an invalid target and prove both the real FK failure and the
-- subtransaction rollback of the attempted evidence mutation.
SET LOCAL ROLE w2cpay_state_owner;

DO $deferred_quote_fk_enforced$
DECLARE
    v_candidate_id uuid;
    v_original_quote_id uuid;
    v_current_quote_id uuid;
    v_fk_failed boolean := false;
BEGIN
    SELECT
        candidate.id,
        candidate.consumed_quote_id
    INTO v_candidate_id, v_original_quote_id
    FROM pricing.payment_intent_quote_candidates AS candidate
    JOIN pricing.exchange_rate_quotes AS quote
      ON quote.id = candidate.consumed_quote_id
    WHERE quote.quote_no = 'q_01K10000000000000000000001'
      AND candidate.status = 'CONSUMED';

    IF NOT FOUND OR v_original_quote_id IS NULL THEN
        RAISE EXCEPTION
            'consumed USD candidate is unavailable for deferred-FK test';
    END IF;

    BEGIN
        UPDATE pricing.payment_intent_quote_candidates AS candidate
        SET consumed_quote_id =
            '00000000-0000-0000-0000-000000000001'::uuid
        WHERE candidate.id = v_candidate_id;

        EXECUTE
            'SET CONSTRAINTS ' ||
            'pricing.fk_quote_candidate_consumed_quote IMMEDIATE';
    EXCEPTION
        WHEN foreign_key_violation THEN
            v_fk_failed := true;
    END;

    IF NOT v_fk_failed THEN
        RAISE EXCEPTION
            'deferred candidate-to-quote FK accepted an orphan target';
    END IF;

    SELECT candidate.consumed_quote_id
    INTO v_current_quote_id
    FROM pricing.payment_intent_quote_candidates AS candidate
    WHERE candidate.id = v_candidate_id;

    IF v_current_quote_id IS DISTINCT FROM v_original_quote_id THEN
        RAISE EXCEPTION
            'deferred-FK failure did not roll back candidate evidence';
    END IF;

    EXECUTE
        'SET CONSTRAINTS ' ||
        'pricing.fk_quote_candidate_consumed_quote IMMEDIATE';
    EXECUTE
        'SET CONSTRAINTS ' ||
        'pricing.fk_quote_candidate_consumed_quote DEFERRED';
END
$deferred_quote_fk_enforced$;

RESET ROLE;

-- Directly fabricated provider JSON (the pre-v23 bypass) has no database
-- candidate and must be rejected before any aggregate side effect.
SELECT
    infra.uuid_v7() AS forged_lease_owner,
    infra.uuid_v7() AS forged_intent_id,
    infra.uuid_v7() AS forged_invoice_id,
    infra.uuid_v7() AS forged_quote_id
\gset

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_lease_generation AS forged_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-FORGED-001',
    decode(repeat('74', 32), 'hex'),
    repeat('d', 64)::char(64),
    :'forged_lease_owner',
    60
)
\gset

SELECT result_status AS forged_complete_status
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-FORGED-001',
    decode(repeat('74', 32), 'hex'),
    repeat('d', 64)::char(64),
    :'forged_lease_owner', :'forged_claim_generation',
    :'forged_intent_id', 'pi_01K10000000000000000000004',
    :'forged_invoice_id', 'inv_01K10000000000000000000004',
    :'forged_quote_id', 'q_01K10000000000000000000004',
    'USD', 100,
    :'usd_pair_id', 1, 1.03, 'COMPOSITE_4',
    '[
      {"source":"fake-a","trust_domain":"fake-a.example","rate":"1.03"},
      {"source":"fake-b","trust_domain":"fake-b.example","rate":"1.03"},
      {"source":"fake-c","trust_domain":"fake-c.example","rate":"1.03"},
      {"source":"fake-d","trust_domain":"fake-d.example","rate":"1.03"}
    ]'::jsonb,
    statement_timestamp() - interval '1 second',
    statement_timestamp() + interval '5 minutes',
    statement_timestamp() + interval '4 minutes',
    0, 100, 50, 'CEILING', 98.543690,
    decode(repeat('91', 32), 'hex'),
    decode(repeat('92', 32), 'hex'),
    decode(repeat('93', 12), 'hex')
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'forged_complete_status' = 'QUOTE_INVALID',
    'fabricated provider JSON bypassed the candidate fence'
);

-- A real candidate cannot be reused with a caller-selected rate.
SELECT
    infra.uuid_v7() AS tamper_lease_owner,
    infra.uuid_v7() AS tamper_intent_id,
    infra.uuid_v7() AS tamper_invoice_id,
    infra.uuid_v7() AS tamper_quote_id
\gset

SET SESSION AUTHORIZATION w2cpay_api;
SELECT
    result_rate_pair_id AS tamper_pair_id,
    result_pair_config_version AS tamper_pair_version,
    result_rate AS tamper_rate,
    result_source_name AS tamper_source_name,
    result_source_rates AS tamper_source_rates,
    result_source_observed_at AS tamper_observed_at,
    result_source_valid_until AS tamper_valid_until,
    result_quote_expires_at AS tamper_expires_at,
    result_platform_markup_bps AS tamper_platform_markup,
    result_merchant_markup_bps AS tamper_merchant_markup,
    result_store_markup_bps AS tamper_store_markup,
    result_rounding_mode AS tamper_rounding,
    result_calculated_payment_amount AS tamper_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT result_lease_generation AS tamper_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-TAMPER-001',
    decode(repeat('75', 32), 'hex'),
    repeat('e', 64)::char(64),
    :'tamper_lease_owner',
    60
)
\gset

SELECT result_status AS tamper_complete_status
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-TAMPER-001',
    decode(repeat('75', 32), 'hex'),
    repeat('e', 64)::char(64),
    :'tamper_lease_owner', :'tamper_claim_generation',
    :'tamper_intent_id', 'pi_01K10000000000000000000005',
    :'tamper_invoice_id', 'inv_01K10000000000000000000005',
    :'tamper_quote_id', 'q_01K10000000000000000000005',
    'USD', 100,
    :'tamper_pair_id', :'tamper_pair_version',
    (:'tamper_rate'::numeric + 0.001),
    :'tamper_source_name', :'tamper_source_rates',
    :'tamper_observed_at', :'tamper_valid_until',
    :'tamper_expires_at',
    :'tamper_platform_markup', :'tamper_merchant_markup',
    :'tamper_store_markup', :'tamper_rounding',
    :'tamper_amount',
    decode(repeat('94', 32), 'hex'),
    decode(repeat('95', 32), 'hex'),
    decode(repeat('96', 12), 'hex')
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'tamper_complete_status' = 'QUOTE_INVALID',
    'caller-selected rate bypassed the candidate snapshot'
);

-- Candidate timestamps are exact snapshot fields, not caller-adjustable TTLs.
SELECT
    infra.uuid_v7() AS expiry_lease_owner,
    infra.uuid_v7() AS expiry_intent_id,
    infra.uuid_v7() AS expiry_invoice_id,
    infra.uuid_v7() AS expiry_quote_id
\gset

SET SESSION AUTHORIZATION w2cpay_api;
SELECT
    result_rate_pair_id AS expiry_pair_id,
    result_pair_config_version AS expiry_pair_version,
    result_rate AS expiry_rate,
    result_source_name AS expiry_source_name,
    result_source_rates AS expiry_source_rates,
    result_source_observed_at AS expiry_observed_at,
    result_source_valid_until AS expiry_valid_until,
    result_quote_expires_at AS expiry_candidate_expires_at,
    result_platform_markup_bps AS expiry_platform_markup,
    result_merchant_markup_bps AS expiry_merchant_markup,
    result_store_markup_bps AS expiry_store_markup,
    result_rounding_mode AS expiry_rounding,
    result_calculated_payment_amount AS expiry_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT result_lease_generation AS expiry_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-EXPIRY-001',
    decode(repeat('76', 32), 'hex'),
    repeat('f', 64)::char(64),
    :'expiry_lease_owner',
    60
)
\gset

SELECT result_status AS expiry_tamper_complete_status
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-EXPIRY-001',
    decode(repeat('76', 32), 'hex'),
    repeat('f', 64)::char(64),
    :'expiry_lease_owner', :'expiry_claim_generation',
    :'expiry_intent_id', 'pi_01K10000000000000000000006',
    :'expiry_invoice_id', 'inv_01K10000000000000000000006',
    :'expiry_quote_id', 'q_01K10000000000000000000006',
    'USD', 100,
    :'expiry_pair_id', :'expiry_pair_version',
    :'expiry_rate', :'expiry_source_name', :'expiry_source_rates',
    :'expiry_observed_at', :'expiry_valid_until',
    (:'expiry_candidate_expires_at'::timestamptz + interval '1 second'),
    :'expiry_platform_markup', :'expiry_merchant_markup',
    :'expiry_store_markup', :'expiry_rounding',
    :'expiry_amount',
    decode(repeat('97', 32), 'hex'),
    decode(repeat('98', 32), 'hex'),
    decode(repeat('99', 12), 'hex')
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'expiry_tamper_complete_status' = 'QUOTE_INVALID',
    'caller-adjusted quote expiry bypassed the candidate snapshot'
);

-- Pair policy drift after candidate issuance invalidates the snapshot even if
-- a privileged writer failed to preserve monotonic version semantics.
SELECT
    infra.uuid_v7() AS config_lease_owner,
    infra.uuid_v7() AS config_intent_id,
    infra.uuid_v7() AS config_invoice_id,
    infra.uuid_v7() AS config_quote_id
\gset

SET SESSION AUTHORIZATION w2cpay_api;
SELECT
    result_rate_pair_id AS config_pair_id,
    result_pair_config_version AS config_pair_version,
    result_rate AS config_rate,
    result_source_name AS config_source_name,
    result_source_rates AS config_source_rates,
    result_source_observed_at AS config_observed_at,
    result_source_valid_until AS config_valid_until,
    result_quote_expires_at AS config_expires_at,
    result_platform_markup_bps AS config_platform_markup,
    result_merchant_markup_bps AS config_merchant_markup,
    result_store_markup_bps AS config_store_markup,
    result_rounding_mode AS config_rounding,
    result_calculated_payment_amount AS config_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT result_lease_generation AS config_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-CONFIG-001',
    decode(repeat('77', 32), 'hex'),
    repeat('1', 64)::char(64),
    :'config_lease_owner',
    60
)
\gset
RESET SESSION AUTHORIZATION;

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET config_version = 2
WHERE id = :'usd_pair_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS config_drift_complete_status
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-CONFIG-001',
    decode(repeat('77', 32), 'hex'),
    repeat('1', 64)::char(64),
    :'config_lease_owner', :'config_claim_generation',
    :'config_intent_id', 'pi_01K10000000000000000000007',
    :'config_invoice_id', 'inv_01K10000000000000000000007',
    :'config_quote_id', 'q_01K10000000000000000000007',
    'USD', 100,
    :'config_pair_id', :'config_pair_version',
    :'config_rate', :'config_source_name', :'config_source_rates',
    :'config_observed_at', :'config_valid_until',
    :'config_expires_at',
    :'config_platform_markup', :'config_merchant_markup',
    :'config_store_markup', :'config_rounding',
    :'config_amount',
    decode(repeat('a1', 32), 'hex'),
    decode(repeat('a2', 32), 'hex'),
    decode(repeat('a3', 12), 'hex')
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'config_drift_complete_status' = 'QUOTE_INVALID',
    'Pair config drift bypassed the candidate snapshot'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET config_version = 1
WHERE id = :'usd_pair_id';
RESET ROLE;

-- Revoking any bound observation invalidates the full one-time candidate.
SELECT
    infra.uuid_v7() AS revoke_lease_owner,
    infra.uuid_v7() AS revoke_intent_id,
    infra.uuid_v7() AS revoke_invoice_id,
    infra.uuid_v7() AS revoke_quote_id
\gset

SET SESSION AUTHORIZATION w2cpay_api;
SELECT
    result_rate_pair_id AS revoke_pair_id,
    result_pair_config_version AS revoke_pair_version,
    result_rate AS revoke_rate,
    result_source_name AS revoke_source_name,
    result_source_rates AS revoke_source_rates,
    result_source_observed_at AS revoke_observed_at,
    result_source_valid_until AS revoke_valid_until,
    result_quote_expires_at AS revoke_expires_at,
    result_platform_markup_bps AS revoke_platform_markup,
    result_merchant_markup_bps AS revoke_merchant_markup,
    result_store_markup_bps AS revoke_store_markup,
    result_rounding_mode AS revoke_rounding,
    result_calculated_payment_amount AS revoke_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT result_lease_generation AS revoke_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-REVOKE-001',
    decode(repeat('78', 32), 'hex'),
    repeat('2', 64)::char(64),
    :'revoke_lease_owner',
    60
)
\gset
RESET SESSION AUTHORIZATION;

SELECT (
    SELECT source_rate.value->>'observation_id'
    FROM jsonb_array_elements(
        :'revoke_source_rates'::jsonb
    ) WITH ORDINALITY AS source_rate(value, ordinality)
    ORDER BY source_rate.ordinality
    LIMIT 1
) AS revoked_observation_id
\gset

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_observations
SET status = 'REVOKED',
    revoked_at = clock_timestamp()
WHERE id = :'revoked_observation_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS revoked_observation_complete_status
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-REVOKE-001',
    decode(repeat('78', 32), 'hex'),
    repeat('2', 64)::char(64),
    :'revoke_lease_owner', :'revoke_claim_generation',
    :'revoke_intent_id', 'pi_01K10000000000000000000008',
    :'revoke_invoice_id', 'inv_01K10000000000000000000008',
    :'revoke_quote_id', 'q_01K10000000000000000000008',
    'USD', 100,
    :'revoke_pair_id', :'revoke_pair_version',
    :'revoke_rate', :'revoke_source_name', :'revoke_source_rates',
    :'revoke_observed_at', :'revoke_valid_until',
    :'revoke_expires_at',
    :'revoke_platform_markup', :'revoke_merchant_markup',
    :'revoke_store_markup', :'revoke_rounding',
    :'revoke_amount',
    decode(repeat('a4', 32), 'hex'),
    decode(repeat('a5', 32), 'hex'),
    decode(repeat('a6', 12), 'hex')
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'revoked_observation_complete_status' = 'QUOTE_INVALID',
    'revoked observation bypassed the candidate fence'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_observations
SET status = 'ACTIVE',
    revoked_at = NULL
WHERE id = :'revoked_observation_id';
RESET ROLE;

-- A candidate that passes the authoritative fence but encounters a downstream
-- business failure must remain reusable until its TTL, and must never point at
-- a quote that the internal creator did not persist.
SELECT
    infra.uuid_v7() AS capacity_lease_owner,
    infra.uuid_v7() AS capacity_intent_id,
    infra.uuid_v7() AS capacity_invoice_id,
    infra.uuid_v7() AS capacity_quote_id
\gset

SET SESSION AUTHORIZATION w2cpay_api;
SELECT
    result_rate_pair_id AS capacity_pair_id,
    result_pair_config_version AS capacity_pair_version,
    result_rate AS capacity_rate,
    result_source_name AS capacity_source_name,
    result_source_rates AS capacity_source_rates,
    result_source_observed_at AS capacity_observed_at,
    result_source_valid_until AS capacity_valid_until,
    result_quote_expires_at AS capacity_expires_at,
    result_platform_markup_bps AS capacity_platform_markup,
    result_merchant_markup_bps AS capacity_merchant_markup,
    result_store_markup_bps AS capacity_store_markup,
    result_rounding_mode AS capacity_rounding,
    result_calculated_payment_amount AS capacity_amount
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

SELECT result_lease_generation AS capacity_claim_generation
FROM payments.claim_payment_intent_v1(
    :'api_key_id', :'merchant_id', :'store_id', 1, 1, 1,
    'QC-ORDER-CAPACITY-001',
    decode(repeat('79', 32), 'hex'),
    repeat('3', 64)::char(64),
    :'capacity_lease_owner',
    60
)
\gset
RESET SESSION AUTHORIZATION;

SELECT (
    SELECT source_rate.value->>'candidate_id'
    FROM jsonb_array_elements(
        :'capacity_source_rates'::jsonb
    ) WITH ORDINALITY AS source_rate(value, ordinality)
    ORDER BY source_rate.ordinality
    LIMIT 1
) AS capacity_candidate_id
\gset

SET LOCAL ROLE w2cpay_table_owner;
UPDATE wallet.wallets
SET daily_limit = NULL
WHERE id = :'wallet_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS capacity_complete_status
FROM pg_temp.complete_candidate(
    :'api_key_id', :'merchant_id', :'store_id',
    'QC-ORDER-CAPACITY-001',
    decode(repeat('79', 32), 'hex'),
    repeat('3', 64)::char(64),
    :'capacity_lease_owner', :'capacity_claim_generation',
    :'capacity_intent_id', 'pi_01K10000000000000000000009',
    :'capacity_invoice_id', 'inv_01K10000000000000000000009',
    :'capacity_quote_id', 'q_01K10000000000000000000009',
    'USD', 100,
    :'capacity_pair_id', :'capacity_pair_version',
    :'capacity_rate', :'capacity_source_name',
    :'capacity_source_rates',
    :'capacity_observed_at', :'capacity_valid_until',
    :'capacity_expires_at',
    :'capacity_platform_markup', :'capacity_merchant_markup',
    :'capacity_store_markup', :'capacity_rounding',
    :'capacity_amount',
    decode(repeat('a7', 32), 'hex'),
    decode(repeat('a8', 32), 'hex'),
    decode(repeat('a9', 12), 'hex')
)
\gset
RESET SESSION AUTHORIZATION;

SET LOCAL ROLE w2cpay_table_owner;
UPDATE wallet.wallets
SET daily_limit = 1000000
WHERE id = :'wallet_id';
RESET ROLE;

SELECT pg_temp.assert_true(
    :'capacity_complete_status' = 'CAPACITY_UNAVAILABLE'
    AND (
        SELECT status = 'ACTIVE'
           AND consumed_at IS NULL
           AND consumed_quote_id IS NULL
        FROM pricing.payment_intent_quote_candidates
        WHERE id = :'capacity_candidate_id'
    )
    AND NOT EXISTS (
        SELECT 1
        FROM pricing.exchange_rate_quotes
        WHERE id = :'capacity_quote_id'
    ),
    'downstream business failure consumed or orphaned the candidate'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 3
        FROM payments.payment_intents
        WHERE store_id = :'store_id'
    )
    AND (
        SELECT count(*) = 3
        FROM payments.invoices
        WHERE store_id = :'store_id'
    )
    AND (
        SELECT count(*) = 3
        FROM payments.invoice_status_history
        WHERE invoice_id IN (
            :'usd_invoice_id',
            :'btc_invoice_id',
            :'identity_invoice_id'
        )
    )
    AND (
        SELECT count(*) = 3
        FROM infra.outbox_events
        WHERE aggregate_id IN (
            :'usd_invoice_id',
            :'btc_invoice_id',
            :'identity_invoice_id'
        )
    )
    AND (
        SELECT count(*) = 3
        FROM payments.invoice_amount_reservations
        WHERE wallet_id = :'wallet_id'
          AND released_at IS NULL
    )
    AND (
        SELECT count(*) = 3
        FROM pricing.payment_intent_quote_candidates
        WHERE status = 'CONSUMED'
    ),
    'rejected quote bypass produced a payment side effect'
);

-- Expired unconsumed candidates are bounded coordination state. Build a
-- controlled set so two limit-one purges cannot be influenced by candidates
-- created by the rejection cases above.
SET LOCAL ROLE w2cpay_table_owner;
DELETE FROM pricing.payment_intent_quote_candidates
WHERE status = 'ACTIVE';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;

SELECT
    result_status AS purge_expired_one_status,
    result_source_rates->0->>'candidate_id'
        AS purge_expired_one_id
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 101, 'TRON', 'USDT'
)
\gset

SELECT
    result_status AS purge_expired_two_status,
    result_source_rates->0->>'candidate_id'
        AS purge_expired_two_id
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 102, 'TRON', 'USDT'
)
\gset

SELECT
    result_status AS purge_unexpired_status,
    result_source_rates->0->>'candidate_id'
        AS purge_unexpired_id
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 103, 'TRON', 'USDT'
)
\gset

RESET SESSION AUTHORIZATION;

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.payment_intent_quote_candidates AS candidate
SET consume_before = candidate.created_at + interval '1 microsecond'
WHERE candidate.id IN (
    :'purge_expired_one_id'::uuid,
    :'purge_expired_two_id'::uuid
)
  AND candidate.status = 'ACTIVE';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_worker;

SELECT
    pricing.purge_expired_payment_intent_quote_candidates_v1(1)
        AS purge_first_count
\gset

SELECT
    pricing.purge_expired_payment_intent_quote_candidates_v1(1)
        AS purge_second_count
\gset

SELECT
    pricing.purge_expired_payment_intent_quote_candidates_v1(1)
        AS purge_empty_count
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'purge_expired_one_status' = 'OK'
    AND :'purge_expired_two_status' = 'OK'
    AND :'purge_unexpired_status' = 'OK'
    AND :'purge_first_count'::integer = 1
    AND :'purge_second_count'::integer = 1
    AND :'purge_empty_count'::integer = 0
    AND NOT EXISTS (
        SELECT 1
        FROM pricing.payment_intent_quote_candidates AS candidate
        WHERE candidate.id IN (
            :'purge_expired_one_id'::uuid,
            :'purge_expired_two_id'::uuid
        )
    )
    AND EXISTS (
        SELECT 1
        FROM pricing.payment_intent_quote_candidates AS candidate
        WHERE candidate.id = :'purge_unexpired_id'::uuid
          AND candidate.status = 'ACTIVE'
          AND candidate.consume_before > statement_timestamp()
    )
    AND EXISTS (
        SELECT 1
        FROM pricing.payment_intent_quote_candidates AS candidate
        WHERE candidate.consumed_quote_id = :'usd_quote_id'::uuid
          AND candidate.status = 'CONSUMED'
    ),
    'bounded Worker purge removed retained quote-candidate evidence'
);

-- A newer observation from an already-selected source but a different trust
-- domain must not satisfy the distinct-source threshold.
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.exchange_rate_observations (
    id, rate_pair_id, pair_config_version, source_name,
    trust_domain, source_kind, rate, observed_at, valid_until,
    evidence, evidence_sha256
) VALUES (
    :'duplicate_source_observation_id',
    :'usd_pair_id',
    1,
    'USD_ALPHA',
    'beta.example',
    'MARKET',
    1.02,
    clock_timestamp() + interval '1 second',
    clock_timestamp() + interval '500 seconds',
    '{}'::jsonb,
    decode(repeat('41', 32), 'hex')
);

RESET ROLE;
SET SESSION AUTHORIZATION w2cpay_api;

SELECT result_status AS duplicate_source_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'duplicate_source_status' = 'QUOTE_UNAVAILABLE',
    'duplicate logical source bypassed source independence'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET min_source_count = 2
WHERE id = :'usd_pair_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT
    result_status AS duplicate_weight_status,
    result_rate AS duplicate_weight_rate,
    result_source_rates AS duplicate_weight_sources
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'duplicate_weight_status' = 'OK'
    AND :'duplicate_weight_rate'::numeric = 1.04
    AND jsonb_array_length(
        :'duplicate_weight_sources'::jsonb
    ) = 3
    AND (
        SELECT count(DISTINCT value->>'source') = 3
           AND count(DISTINCT value->>'trust_domain') = 3
        FROM jsonb_array_elements(
            :'duplicate_weight_sources'::jsonb
        )
    ),
    'one logical source was counted more than once in the median'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET min_source_count = 4
WHERE id = :'usd_pair_id';
UPDATE pricing.exchange_rate_observations
SET status = 'REVOKED',
    revoked_at = clock_timestamp()
WHERE id = :'duplicate_source_observation_id';
RESET ROLE;

-- One extreme but otherwise fresh independent source must fail the configured
-- deviation policy.
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.exchange_rate_observations (
    id, rate_pair_id, pair_config_version, source_name,
    trust_domain, source_kind, rate, observed_at, valid_until,
    evidence, evidence_sha256
) VALUES (
    :'deviation_observation_id',
    :'usd_pair_id',
    1,
    'USD_EXTREME',
    'extreme.example',
    'MARKET',
    1.50,
    clock_timestamp(),
    clock_timestamp() + interval '500 seconds',
    '{}'::jsonb,
    decode(repeat('42', 32), 'hex')
);

RESET ROLE;
SET SESSION AUTHORIZATION w2cpay_api;

SELECT result_status AS deviation_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'deviation_status' = 'QUOTE_UNAVAILABLE',
    'source deviation policy was bypassed'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_observations
SET status = 'REVOKED',
    revoked_at = clock_timestamp()
WHERE id = :'deviation_observation_id';
RESET ROLE;

-- Pair config versions fence observations selected under an older policy.
SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET config_version = 2
WHERE id = :'usd_pair_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS config_version_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'config_version_status' = 'QUOTE_UNAVAILABLE',
    'old-config observations crossed the pair version fence'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET config_version = 1
WHERE id = :'usd_pair_id';

-- Sources that do not remain valid through the commit margin are unusable.
UPDATE pricing.exchange_rate_observations
SET valid_until = observed_at + interval '25 seconds'
WHERE rate_pair_id = :'usd_pair_id'
  AND status = 'ACTIVE';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS expiry_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'expiry_status' = 'QUOTE_UNAVAILABLE',
    'expired/commit-unsafe observations were accepted'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_observations
SET valid_until = observed_at + interval '500 seconds'
WHERE rate_pair_id = :'usd_pair_id'
  AND status = 'ACTIVE';

-- The composite median itself must remain within pair bounds.
UPDATE pricing.exchange_rate_pairs
SET min_rate = 1.04
WHERE id = :'usd_pair_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS bounds_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'bounds_status' = 'QUOTE_UNAVAILABLE',
    'pair lower bound was bypassed'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET min_rate = 0.5,
    max_total_markup_bps = 100
WHERE id = :'usd_pair_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS markup_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USD', 100, 'TRON', 'USDT'
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'markup_status' = 'QUOTE_UNAVAILABLE',
    'pair total-markup ceiling was bypassed'
);

SET LOCAL ROLE w2cpay_table_owner;
UPDATE pricing.exchange_rate_pairs
SET max_total_markup_bps = 500
WHERE id = :'usd_pair_id';

-- Identity is still subject to the pair's source-count policy.
UPDATE pricing.exchange_rate_pairs
SET min_source_count = 2
WHERE id = :'usdt_pair_id';
RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_api;
SELECT result_status AS identity_policy_status
FROM pricing.prepare_payment_intent_quote_candidate_v1(
    :'merchant_id', :'store_id', 1, 1,
    'USDT', 10, 'TRON', 'USDT'
)
\gset
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'identity_policy_status' = 'QUOTE_UNAVAILABLE',
    'identity quote bypassed pair source-count policy'
);

-- Defense in depth: even if EXECUTE were accidentally granted to a non-API
-- role, the session_user membership guard must reject the invocation.
CREATE ROLE w2cpay_quote_non_api_test
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT;
GRANT USAGE ON SCHEMA pricing TO w2cpay_quote_non_api_test;
GRANT EXECUTE ON FUNCTION
    pricing.prepare_payment_intent_quote_candidate_v1(
        uuid, uuid, bigint, bigint, varchar, numeric, varchar, varchar
    )
TO w2cpay_quote_non_api_test;

SET SESSION AUTHORIZATION w2cpay_quote_non_api_test;

DO $non_api_rejected$
BEGIN
    PERFORM *
    FROM pricing.prepare_payment_intent_quote_candidate_v1(
        '00000000-0000-0000-0000-000000000001'::uuid,
        '00000000-0000-0000-0000-000000000002'::uuid,
        1, 1, 'USD', 1, 'TRON', 'USDT'
    );
    RAISE EXCEPTION 'non-API session bypassed membership guard';
EXCEPTION
    WHEN SQLSTATE '42501' THEN
        IF SQLERRM IS DISTINCT FROM 'API runtime role required' THEN
            RAISE EXCEPTION
                'non-API rejection message drifted: %',
                SQLERRM;
        END IF;
END
$non_api_rejected$;

RESET SESSION AUTHORIZATION;

REVOKE EXECUTE ON FUNCTION
    pricing.prepare_payment_intent_quote_candidate_v1(
        uuid, uuid, bigint, bigint, varchar, numeric, varchar, varchar
    )
FROM w2cpay_quote_non_api_test;
REVOKE USAGE ON SCHEMA pricing FROM w2cpay_quote_non_api_test;
DROP ROLE w2cpay_quote_non_api_test;

-- Runtime proof that relation and column ACL denials are effective.
SET LOCAL ROLE w2cpay_api;

DO $api_raw_pricing_denial$
DECLARE
    v_denied boolean;
    v_sql text;
BEGIN
    FOREACH v_sql IN ARRAY ARRAY[
        'SELECT count(*) FROM pricing.exchange_rate_observations',
        'SELECT rate FROM pricing.exchange_rate_observations LIMIT 1',
        'INSERT INTO pricing.exchange_rate_observations DEFAULT VALUES',
        'UPDATE pricing.exchange_rate_observations SET status = ''REVOKED''',
        'DELETE FROM pricing.exchange_rate_observations',
        'SELECT count(*) FROM pricing.exchange_rate_pairs',
        'SELECT min_rate FROM pricing.exchange_rate_pairs LIMIT 1',
        'INSERT INTO pricing.exchange_rate_pairs DEFAULT VALUES',
        'UPDATE pricing.exchange_rate_pairs SET status = ''DISABLED''',
        'DELETE FROM pricing.exchange_rate_pairs'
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
            'API raw pricing access unexpectedly succeeded: ' || v_sql
        );
    END LOOP;
END
$api_raw_pricing_denial$;

RESET ROLE;

ROLLBACK;

-- v23 down/up must be loss-safe when no observation evidence exists and must
-- leave the complete v22 PaymentIntent boundary intact.
\ir ../../migrations/000023_payment_intent_quote_candidates.down.sql

DO $down_boundary$
DECLARE
    v_claim regprocedure :=
        'payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,integer)'::regprocedure;
    v_create regprocedure :=
        'payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
BEGIN
    IF current_user <> session_user
       OR to_regclass('pricing.exchange_rate_observations') IS NOT NULL
       OR to_regclass(
           'pricing.payment_intent_quote_candidates'
       ) IS NOT NULL
       OR to_regprocedure(
           'pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,character varying,numeric,character varying,character varying)'
       ) IS NOT NULL
       OR to_regprocedure(
           'pricing.lock_payment_intent_quote_dependencies_v1(uuid)'
       ) IS NOT NULL
       OR to_regprocedure(
           'pricing.purge_expired_payment_intent_quote_candidates_v1(integer)'
       ) IS NOT NULL
       OR to_regprocedure(
           'payments.create_payment_intent_unverified_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'
       ) IS NOT NULL
       OR to_regclass(
           'payments.store_amount_suffix_policies'
       ) IS NULL
       OR to_regclass('wallet.wallet_daily_counters') IS NULL
       OR to_regprocedure(
           'pricing.round_payment_amount_v1(numeric,smallint,character varying)'
       ) IS NULL
       OR NOT has_function_privilege(
           'w2cpay_api', v_claim, 'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_api', v_create, 'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_api', 'pricing.exchange_rate_pairs', 'SELECT'
       )
       OR has_any_column_privilege(
           'w2cpay_api', 'pricing.exchange_rate_pairs', 'SELECT'
       )
       OR has_schema_privilege(
           'w2cpay_worker', 'pricing', 'USAGE'
       )
    THEN
        RAISE EXCEPTION 'v23 down damaged the v22 boundary';
    END IF;
END
$down_boundary$;

\ir ../../migrations/000023_payment_intent_quote_candidates.up.sql

DO $up_round_trip$
DECLARE
    v_function regprocedure :=
        'pricing.prepare_payment_intent_quote_candidate_v1(uuid,uuid,bigint,bigint,character varying,numeric,character varying,character varying)'::regprocedure;
    v_claim regprocedure :=
        'payments.claim_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,integer)'::regprocedure;
    v_create regprocedure :=
        'payments.create_payment_intent_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
    v_internal regprocedure :=
        'payments.create_payment_intent_unverified_v1(uuid,uuid,uuid,bigint,bigint,bigint,character varying,bytea,character,uuid,bigint,uuid,character varying,uuid,character varying,uuid,character varying,character varying,numeric,character varying,character varying,character varying,character varying,text,integer,jsonb,inet,uuid,integer,numeric,character varying,jsonb,timestamp with time zone,timestamp with time zone,timestamp with time zone,integer,integer,integer,character varying,numeric,bytea,bytea,bytea,integer)'::regprocedure;
    v_dependency_lock regprocedure :=
        'pricing.lock_payment_intent_quote_dependencies_v1(uuid)'::regprocedure;
    v_candidate_purge regprocedure :=
        'pricing.purge_expired_payment_intent_quote_candidates_v1(integer)'::regprocedure;
BEGIN
    IF current_user <> session_user
       OR to_regclass('pricing.exchange_rate_observations') IS NULL
       OR to_regclass(
           'pricing.payment_intent_quote_candidates'
       ) IS NULL
       OR NOT has_function_privilege(
           'w2cpay_api', v_function, 'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'pricing.exchange_rate_observations',
           'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_any_column_privilege(
           'w2cpay_api',
           'pricing.exchange_rate_observations',
           'SELECT'
       )
       OR NOT has_function_privilege(
           'w2cpay_api', v_claim, 'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_api', v_create, 'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api', v_internal, 'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_state_owner', v_internal, 'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_state_owner', v_dependency_lock, 'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api', v_dependency_lock, 'EXECUTE'
       )
       OR NOT has_schema_privilege(
           'w2cpay_worker', 'pricing', 'USAGE'
       )
       OR NOT has_function_privilege(
           'w2cpay_worker', v_candidate_purge, 'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_api', v_candidate_purge, 'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_state_owner', v_candidate_purge, 'EXECUTE'
       )
       OR to_regclass(
           'payments.store_amount_suffix_policies'
       ) IS NULL
       OR to_regclass('wallet.wallet_daily_counters') IS NULL
    THEN
        RAISE EXCEPTION
            'v23 down/up round trip did not restore safely';
    END IF;
END
$up_round_trip$;
