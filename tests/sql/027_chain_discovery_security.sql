\set ON_ERROR_STOP on

-- TRON shadow-discovery lease, strict ingestion, idempotency, atomicity, and
-- capability-boundary tests.  Run only on an isolated PostgreSQL 16 database
-- migrated through v26.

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

DO $catalog_boundary$
DECLARE
    v_function regprocedure;
    v_definition text;
BEGIN
    IF to_regclass('chain.chain_scan_cursors') IS NULL
       OR to_regclass('chain.chain_discovery_batches') IS NULL
    THEN
        RAISE EXCEPTION 'v26 discovery relations are missing';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[
        'chain.list_tron_discovery_targets_v1(uuid)'::regprocedure,
        'chain.claim_tron_discovery_window_v1(character varying,uuid,integer,integer)'::regprocedure,
        'chain.commit_tron_discovery_window_v1(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,bigint,jsonb,jsonb)'::regprocedure,
        'chain.fail_tron_discovery_window_v1(uuid,uuid,bigint,character varying,integer)'::regprocedure
    ]
    LOOP
        IF (
            SELECT NOT procedure_state.prosecdef
                OR pg_catalog.pg_get_userbyid(
                    procedure_state.proowner
                ) <> 'w2cpay_table_owner'
                OR procedure_state.proconfig IS NULL
                OR NOT (
                    procedure_state.proconfig @>
                    ARRAY['row_security=on']::text[]
                )
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = v_function
        ) THEN
            RAISE EXCEPTION
                'unsafe discovery SECURITY DEFINER posture on %',
                v_function;
        END IF;

        IF NOT has_function_privilege(
               'w2cpay_watcher',
               v_function,
               'EXECUTE'
           )
           OR has_function_privilege('public', v_function, 'EXECUTE')
           OR has_function_privilege(
               'w2cpay_api',
               v_function,
               'EXECUTE'
           )
           OR has_function_privilege(
               'w2cpay_worker',
               v_function,
               'EXECUTE'
           )
        THEN
            RAISE EXCEPTION
                'unsafe discovery capability split on %',
                v_function;
        END IF;
    END LOOP;

    IF has_function_privilege(
           'w2cpay_watcher',
           'chain.parse_tron_discovery_timestamp_v1(text)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_watcher',
           'chain.compute_tron_discovery_target_snapshot_v1(uuid)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
           'public',
           'chain.parse_tron_discovery_timestamp_v1(text)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
           'public',
           'chain.compute_tron_discovery_target_snapshot_v1(uuid)'::regprocedure,
           'EXECUTE'
       )
    THEN
        RAISE EXCEPTION 'private discovery parser is executable';
    END IF;

    IF has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_scan_cursors',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_scan_cursors',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_discovery_batches',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_discovery_batches',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.blockchain_transactions',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_finality_probe_states',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'wallet.wallets',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'wallet.store_wallets',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'wallet.wallet_compliance_checks',
           'SELECT'
       )
    THEN
        RAISE EXCEPTION 'Watcher retains a direct discovery/wallet capability';
    END IF;

    IF NOT has_table_privilege(
           'w2cpay_backup',
           'chain.chain_scan_cursors',
           'SELECT'
       )
       OR NOT has_table_privilege(
           'w2cpay_backup',
           'chain.chain_discovery_batches',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_backup',
           'chain.chain_scan_cursors',
           'UPDATE'
       )
    THEN
        RAISE EXCEPTION 'backup discovery ACL is unsafe';
    END IF;

    SELECT pg_catalog.pg_get_functiondef(
        'chain.commit_tron_discovery_window_v1(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,bigint,jsonb,jsonb)'::regprocedure
    )
    INTO v_definition;

    IF position('payments.' IN v_definition) <> 0
       OR position('infra.outbox_events' IN v_definition) <> 0
       OR position('audit.' IN v_definition) <> 0
       OR position('wallet.wallets' IN v_definition) = 0
       OR position(
           'chain.chain_finality_probe_states'
           IN v_definition
       ) = 0
       OR position(
           'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           IN v_definition
       ) = 0
       OR position(
           'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
           IN v_definition
       ) = 0
    THEN
        RAISE EXCEPTION
            'commit boundary scope or official-token guards drifted';
    END IF;
END
$catalog_boundary$;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id,
    code,
    kind,
    name,
    symbol,
    display_decimals,
    calculation_decimals,
    status
) VALUES
(
    '26000000-0000-7000-8000-000000000001',
    'USD',
    'FIAT',
    'US Dollar',
    '$',
    2,
    8,
    'ACTIVE'
),
(
    '26000000-0000-7000-8000-000000000002',
    'USDT',
    'CRYPTO',
    'Tether USD',
    'USDT',
    6,
    18,
    'ACTIVE'
);

INSERT INTO chain.chain_assets (
    id,
    currency_id,
    network,
    chain_id,
    asset_code,
    token_standard,
    contract_address,
    contract_address_canonical,
    decimals,
    finality_policy,
    status,
    config_version
) VALUES (
    '26000000-0000-7000-8000-000000000003',
    '26000000-0000-7000-8000-000000000002',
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
    id,
    merchant_no,
    name,
    status,
    timezone,
    default_pricing_currency_id,
    default_markup_bps,
    version
) VALUES (
    '26000000-0000-7000-8000-000000000004',
    'm_v26_discovery',
    'V26 Discovery Merchant',
    'ACTIVE',
    'UTC',
    '26000000-0000-7000-8000-000000000001',
    0,
    1
);

INSERT INTO wallet.wallets (
    id,
    merchant_id,
    chain_asset_id,
    network,
    asset,
    address,
    address_canonical,
    status,
    version
) VALUES
(
    '26000000-0000-7000-8000-000000000011',
    '26000000-0000-7000-8000-000000000004',
    '26000000-0000-7000-8000-000000000003',
    'TRON',
    'USDT',
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    'ACTIVE',
    1
),
(
    '26000000-0000-7000-8000-000000000012',
    '26000000-0000-7000-8000-000000000004',
    '26000000-0000-7000-8000-000000000003',
    'TRON',
    'USDT',
    'T333333333333333333333333333333333',
    decode('413333333333333333333333333333333333333333', 'hex'),
    'PAUSED',
    2
),
(
    '26000000-0000-7000-8000-000000000013',
    '26000000-0000-7000-8000-000000000004',
    '26000000-0000-7000-8000-000000000003',
    'TRON',
    'USDT',
    'T444444444444444444444444444444444',
    decode('414444444444444444444444444444444444444444', 'hex'),
    'QUARANTINED',
    3
),
(
    '26000000-0000-7000-8000-000000000014',
    '26000000-0000-7000-8000-000000000004',
    '26000000-0000-7000-8000-000000000003',
    'TRON',
    'USDT',
    'T555555555555555555555555555555555',
    decode('415555555555555555555555555555555555555555', 'hex'),
    'DISABLED',
    4
);

INSERT INTO chain.chain_provider_groups (
    id,
    group_code,
    network,
    chain_id,
    operator_key,
    operator_name,
    trust_domain,
    assurance_type,
    expected_network_identity,
    status,
    config_version
) VALUES
(
    '26000000-0000-7000-8000-000000000101',
    'DISCOVERY_A',
    'TRON',
    'mainnet',
    'discovery-a',
    'Discovery A',
    'discovery-a.example',
    'EXTERNAL_OPERATOR',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
),
(
    '26000000-0000-7000-8000-000000000102',
    'FINALITY_B',
    'TRON',
    'mainnet',
    'finality-b',
    'Finality B',
    'finality-b.example',
    'SELF_HOSTED',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
);

INSERT INTO chain.chain_providers (
    id,
    provider_group_id,
    provider_code,
    display_name,
    provider_type,
    purpose,
    priority,
    status,
    config_version
) VALUES
(
    '26000000-0000-7000-8000-000000000201',
    '26000000-0000-7000-8000-000000000101',
    'DISCOVERY_BOTH',
    'Discovery and finality provider',
    'TRONGRID',
    'BOTH',
    500,
    'ACTIVE',
    1
),
(
    '26000000-0000-7000-8000-000000000202',
    '26000000-0000-7000-8000-000000000102',
    'FINALITY_ONLY',
    'Independent finality provider',
    'TRON_SOLIDITY_NODE',
    'FINALITY',
    100,
    'ACTIVE',
    1
);

INSERT INTO chain.chain_provider_endpoints (
    id,
    provider_id,
    endpoint_code,
    host,
    port,
    base_path,
    auth_scheme,
    credential_secret_ref,
    credential_fingerprint_sha256,
    priority,
    connect_timeout_ms,
    request_timeout_ms,
    max_response_bytes,
    max_redirects,
    status,
    config_version
) VALUES
(
    '26000000-0000-7000-8000-000000000301',
    '26000000-0000-7000-8000-000000000201',
    'PRIMARY',
    'discovery-primary.example',
    443,
    '/',
    'NONE',
    NULL,
    NULL,
    200,
    1000,
    5000,
    1048576,
    0,
    'ACTIVE',
    1
),
(
    '26000000-0000-7000-8000-000000000302',
    '26000000-0000-7000-8000-000000000201',
    'SECONDARY',
    'discovery-secondary.example',
    443,
    '/',
    'NONE',
    NULL,
    NULL,
    100,
    1100,
    5100,
    1048576,
    0,
    'ACTIVE',
    1
),
(
    '26000000-0000-7000-8000-000000000303',
    '26000000-0000-7000-8000-000000000202',
    'PRIMARY',
    'finality-primary.example',
    443,
    '/',
    'NONE',
    NULL,
    NULL,
    100,
    1200,
    5200,
    1048576,
    0,
    'ACTIVE',
    1
),
(
    '26000000-0000-7000-8000-000000000304',
    '26000000-0000-7000-8000-000000000201',
    'UNSUPPORTED_AUTH',
    'discovery-auth.example',
    443,
    '/',
    'API_KEY_HEADER',
    'vault://discovery/unsupported',
    decode(repeat('7a', 32), 'hex'),
    1000,
    1000,
    5000,
    1048576,
    0,
    'ACTIVE',
    1
);

INSERT INTO chain.chain_finality_policies (
    chain_asset_id,
    policy_version,
    required_independent_groups,
    attestation_max_age_seconds,
    max_future_skew_seconds,
    not_found_solidified_margin_blocks,
    recheck_interval_seconds,
    status
) VALUES (
    '26000000-0000-7000-8000-000000000003',
    1,
    2,
    60,
    30,
    0,
    5,
    'ACTIVE'
);

COMMIT;

-- No owner-configured cursor means no claim.  The Watcher also cannot choose
-- an initial height by inserting one itself.
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT count(*) AS empty_claim_count
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000401',
    60,
    5
)
\gset

SELECT pg_temp.assert_true(
    :'empty_claim_count'::integer = 0,
    'claim existed before owner cursor configuration'
);

DO $watcher_cannot_choose_initial_height$
BEGIN
    BEGIN
        INSERT INTO chain.chain_scan_cursors (
            chain_asset_id,
            scanner_name,
            start_block_number,
            next_block_number
        ) VALUES (
            '26000000-0000-7000-8000-000000000003',
            'TRON_USDT_RECEIPTS_V1',
            1,
            1
        );
        RAISE EXCEPTION 'Watcher inserted its own scan cursor';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$watcher_cannot_choose_initial_height$;

DO $watcher_cannot_read_wallet_registry$
BEGIN
    BEGIN
        PERFORM 1 FROM wallet.wallets LIMIT 1;
        RAISE EXCEPTION 'Watcher read wallet registry directly';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$watcher_cannot_read_wallet_registry$;

SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM chain.list_tron_discovery_targets_v1(
            '26000000-0000-7000-8000-000000000003'
        )
    ) = 4,
    'target projection hid a paused/quarantined/disabled wallet'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(DISTINCT result_wallet_version)
        FROM chain.list_tron_discovery_targets_v1(
            '26000000-0000-7000-8000-000000000003'
        )
    ) = 4,
    'target projection lost wallet versions'
);

RESET SESSION AUTHORIZATION;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO chain.chain_scan_cursors (
    id,
    chain_asset_id,
    scanner_name,
    start_block_number,
    next_block_number,
    rewind_blocks,
    max_batch_blocks
) VALUES (
    '26000000-0000-7000-8000-000000000501',
    '26000000-0000-7000-8000-000000000003',
    'TRON_USDT_RECEIPTS_V1',
    100,
    100,
    2,
    10
);

DO $cursor_window_bound$
BEGIN
    BEGIN
        UPDATE chain.chain_scan_cursors
        SET rewind_blocks = 991,
            max_batch_blocks = 10
        WHERE id = '26000000-0000-7000-8000-000000000501';
        RAISE EXCEPTION
            'cursor accepted rewind plus new-block window over 1000';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$cursor_window_bound$;

COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000401',
    300,
    5
)
\gset claim1_

SELECT pg_temp.assert_true(
    :'claim1_result_status' = 'CLAIMED'
    AND :'claim1_result_cursor_id'::uuid =
        '26000000-0000-7000-8000-000000000501'::uuid
    AND :'claim1_result_lease_generation'::bigint = 1
    AND :'claim1_result_scan_from_block'::bigint = 100
    AND :'claim1_result_scan_through_block'::bigint = 104
    AND :'claim1_result_next_block_number'::bigint = 100
    AND :'claim1_result_provider_group_id'::uuid =
        '26000000-0000-7000-8000-000000000101'::uuid
    AND :'claim1_result_provider_id'::uuid =
        '26000000-0000-7000-8000-000000000201'::uuid
    AND :'claim1_result_endpoint_id'::uuid =
        '26000000-0000-7000-8000-000000000301'::uuid,
    'first discovery lease is incorrect'
);

SELECT count(*) AS competing_claim_count
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000402',
    60,
    5
)
\gset

SELECT pg_temp.assert_true(
    :'competing_claim_count'::integer = 0,
    'a second Watcher claimed the same live cursor'
);

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim1_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000401',
    :'claim1_result_lease_generation'::bigint,
    'RPC_TIMEOUT',
    1
)
\gset failed1_

SELECT pg_temp.assert_true(
    :'failed1_result_status' = 'FAILED'
    AND :'failed1_result_consecutive_failures'::integer = 1,
    'provider failure did not complete the first lease'
);

RESET SESSION AUTHORIZATION;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp() - interval '1 second'
WHERE id = '26000000-0000-7000-8000-000000000501';
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000405',
    300,
    5
)
\gset claim1b_

SELECT pg_temp.assert_true(
    :'claim1b_result_status' = 'CLAIMED'
    AND :'claim1b_result_lease_generation'::bigint = 2
    AND :'claim1b_result_endpoint_id'::uuid =
        '26000000-0000-7000-8000-000000000302'::uuid,
    'claim did not avoid the last failed endpoint'
);

RESET SESSION AUTHORIZATION;

SELECT
    jsonb_build_array(
        jsonb_build_object(
            'block_number', '100',
            'block_hash', lpad(to_hex(100), 16, '0') || repeat('a', 48),
            'block_timestamp', '2026-07-01T00:00:00.000Z',
            'page_count', '1',
            'receipt_count', '0',
            'complete', true,
            'raw_response_digest_sha256', repeat('ab', 32)
        ),
        jsonb_build_object(
            'block_number', '101',
            'block_hash', lpad(to_hex(101), 16, '0') || repeat('b', 48),
            'block_timestamp', '2026-07-01T00:00:03.000Z',
            'page_count', '1',
            'receipt_count', '0',
            'complete', true,
            'raw_response_digest_sha256', repeat('bc', 32)
        ),
        jsonb_build_object(
            'block_number', '102',
            'block_hash', lpad(to_hex(102), 16, '0') || repeat('c', 48),
            'block_timestamp', '2026-07-01T00:00:06.000Z',
            'page_count', '1',
            'receipt_count', '1',
            'complete', true,
            'raw_response_digest_sha256', repeat('cd', 32)
        )
    )::text AS manifest1,
    jsonb_build_array(
        jsonb_build_object(
            'txid', repeat('1', 64),
            'event_index', '0',
            'block_number', '102',
            'block_hash', lpad(to_hex(102), 16, '0') || repeat('c', 48),
            'block_timestamp', '2026-07-01T00:00:06.000Z',
            'receipt_success', true,
            'transfer_topic',
                'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
            'token_contract',
                'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
            'token_contract_canonical',
                '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
            'from_address',
                'T222222222222222222222222222222222',
            'to_address',
                'T111111111111111111111111111111111',
            'from_address_canonical',
                '412222222222222222222222222222222222222222',
            'to_address_canonical',
                '411111111111111111111111111111111111111111',
            'amount_atomic', '1234567',
            'raw_response_digest_sha256', repeat('cd', 32)
        )
    )::text AS events1
\gset

SELECT
    count(*) AS baseline_invoice_count
FROM payments.invoices
\gset
SELECT
    count(*) AS baseline_allocation_count
FROM payments.payment_allocations
\gset
SELECT
    count(*) AS baseline_history_count
FROM payments.invoice_status_history
\gset
SELECT
    count(*) AS baseline_outbox_count
FROM infra.outbox_events
\gset

SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.commit_tron_discovery_window_v1(
    :'claim1b_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000405',
    :'claim1b_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000601',
    :'claim1b_result_provider_group_id'::uuid,
    :'claim1b_result_provider_group_config_version'::integer,
    :'claim1b_result_provider_id'::uuid,
    :'claim1b_result_provider_config_version'::integer,
    :'claim1b_result_endpoint_id'::uuid,
    :'claim1b_result_endpoint_config_version'::integer,
    :'claim1b_result_expected_network_identity',
    100,
    102,
    102,
    101,
    :'manifest1'::jsonb,
    :'events1'::jsonb
)
\gset commit1_

SELECT pg_temp.assert_true(
    :'commit1_result_status' = 'COMMITTED'
    AND :'commit1_result_inserted_transaction_count'::integer = 1
    AND :'commit1_result_replayed_transaction_count'::integer = 0
    AND :'commit1_result_initialized_probe_count'::integer = 2
    AND :'commit1_result_next_block_number'::bigint = 103
    AND octet_length(
        :'commit1_result_batch_fingerprint_sha256'::bytea
    ) = 32,
    'prefix discovery commit result is incorrect'
);

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 1
           AND bool_and(transaction_status = 'SUCCESS')
           AND bool_and(confirmation_status = 'OBSERVED')
           AND bool_and(finality_status = 'PENDING')
           AND bool_and(match_status = 'UNMATCHED')
           AND bool_and(discovery_contract_version = 1)
           AND bool_and(amount_atomic = 1234567)
        FROM chain.blockchain_transactions
        WHERE txid = repeat('1', 64)
          AND event_index = 0
    ),
    'committed transfer fact is missing or over-promoted'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 2
           AND count(DISTINCT provider_group_id) = 2
        FROM chain.chain_finality_probe_states
        WHERE blockchain_transaction_id = (
            SELECT id
            FROM chain.blockchain_transactions
            WHERE network = 'TRON'
              AND txid = repeat('1', 64)
              AND event_index = 0
        )
    ),
    'one probe per independent provider group was not initialized'
);

SELECT pg_temp.assert_true(
    (
        SELECT count(*) = 1
        FROM chain.chain_finality_probe_states
        WHERE blockchain_transaction_id = (
            SELECT id
            FROM chain.blockchain_transactions
            WHERE network = 'TRON'
              AND txid = repeat('1', 64)
              AND event_index = 0
        )
          AND provider_group_id =
              '26000000-0000-7000-8000-000000000101'
    ),
    'multiple endpoints manufactured multiple finality probes'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) FROM payments.invoices) =
        :'baseline_invoice_count'::bigint
    AND (SELECT count(*) FROM payments.payment_allocations) =
        :'baseline_allocation_count'::bigint
    AND (SELECT count(*) FROM payments.invoice_status_history) =
        :'baseline_history_count'::bigint
    AND (SELECT count(*) FROM infra.outbox_events) =
        :'baseline_outbox_count'::bigint,
    'shadow discovery mutated payment or outbox state'
);

-- Exact batch retry is served from the immutable ledger even though the lease
-- was consumed.  A changed payload under the same batch id is a conflict.
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.commit_tron_discovery_window_v1(
    :'claim1b_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000405',
    :'claim1b_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000601',
    :'claim1b_result_provider_group_id'::uuid,
    :'claim1b_result_provider_group_config_version'::integer,
    :'claim1b_result_provider_id'::uuid,
    :'claim1b_result_provider_config_version'::integer,
    :'claim1b_result_endpoint_id'::uuid,
    :'claim1b_result_endpoint_config_version'::integer,
    :'claim1b_result_expected_network_identity',
    100,
    102,
    102,
    101,
    :'manifest1'::jsonb,
    :'events1'::jsonb
)
\gset replay1_

SELECT pg_temp.assert_true(
    :'replay1_result_status' = 'REPLAYED'
    AND :'replay1_result_inserted_transaction_count'::integer = 1
    AND :'replay1_result_initialized_probe_count'::integer = 2,
    'exact delayed batch retry was not idempotent'
);

SELECT
    rejected.result_status,
    (
        rejected.result_inserted_transaction_count = 0
        AND rejected.result_replayed_transaction_count = 0
        AND rejected.result_initialized_probe_count = 0
        AND rejected.result_next_block_number IS NULL
        AND octet_length(
            rejected.result_batch_fingerprint_sha256
        ) = 32
    ) AS result_rejected_contract_ok
FROM chain.commit_tron_discovery_window_v1(
    :'claim1b_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000405',
    :'claim1b_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000601',
    :'claim1b_result_provider_group_id'::uuid,
    :'claim1b_result_provider_group_config_version'::integer,
    :'claim1b_result_provider_id'::uuid,
    :'claim1b_result_provider_config_version'::integer,
    :'claim1b_result_endpoint_id'::uuid,
    :'claim1b_result_endpoint_config_version'::integer,
    :'claim1b_result_expected_network_identity',
    100,
    102,
    102,
    101,
    :'manifest1'::jsonb,
    '[]'::jsonb
) AS rejected
\gset batch_conflict_

SELECT pg_temp.assert_true(
    :'batch_conflict_result_status' = 'CONFLICT'
    AND :'batch_conflict_result_rejected_contract_ok'::boolean,
    'same batch id with different content did not conflict'
);

-- Rewind rescans block 102 and replays the exact transaction without creating
-- another event or another probe.
SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000402',
    300,
    3
)
\gset claim2_

RESET SESSION AUTHORIZATION;

SELECT
    jsonb_build_array(
        jsonb_build_object(
            'block_number', '101',
            'block_hash', lpad(to_hex(101), 16, '0') || repeat('b', 48),
            'block_timestamp', '2026-07-01T00:00:03.000Z',
            'page_count', '1',
            'receipt_count', '0',
            'complete', true,
            'raw_response_digest_sha256', repeat('bc', 32)
        ),
        jsonb_build_object(
            'block_number', '102',
            'block_hash', lpad(to_hex(102), 16, '0') || repeat('c', 48),
            'block_timestamp', '2026-07-01T00:00:06.000Z',
            'page_count', '1',
            'receipt_count', '1',
            'complete', true,
            'raw_response_digest_sha256', repeat('cd', 32)
        ),
        jsonb_build_object(
            'block_number', '103',
            'block_hash', lpad(to_hex(103), 16, '0') || repeat('d', 48),
            'block_timestamp', '2026-07-01T00:00:09.000Z',
            'page_count', '1',
            'receipt_count', '0',
            'complete', true,
            'raw_response_digest_sha256', repeat('de', 32)
        )
    )::text AS manifest2
\gset

SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.commit_tron_discovery_window_v1(
    :'claim2_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000402',
    :'claim2_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000602',
    :'claim2_result_provider_group_id'::uuid,
    :'claim2_result_provider_group_config_version'::integer,
    :'claim2_result_provider_id'::uuid,
    :'claim2_result_provider_config_version'::integer,
    :'claim2_result_endpoint_id'::uuid,
    :'claim2_result_endpoint_config_version'::integer,
    :'claim2_result_expected_network_identity',
    101,
    103,
    103,
    102,
    :'manifest2'::jsonb,
    :'events1'::jsonb
)
\gset commit2_

SELECT pg_temp.assert_true(
    :'commit2_result_status' = 'COMMITTED'
    AND :'commit2_result_inserted_transaction_count'::integer = 0
    AND :'commit2_result_replayed_transaction_count'::integer = 1
    AND :'commit2_result_initialized_probe_count'::integer = 0
    AND :'commit2_result_next_block_number'::bigint = 104,
    'exact transaction replay across rewind is incorrect'
);

SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000408',
    300,
    2
)
\gset claim_empty_

SELECT *
FROM chain.commit_tron_discovery_window_v1(
    :'claim_empty_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000408',
    :'claim_empty_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000604',
    :'claim_empty_result_provider_group_id'::uuid,
    :'claim_empty_result_provider_group_config_version'::integer,
    :'claim_empty_result_provider_id'::uuid,
    :'claim_empty_result_provider_config_version'::integer,
    :'claim_empty_result_endpoint_id'::uuid,
    :'claim_empty_result_endpoint_config_version'::integer,
    :'claim_empty_result_expected_network_identity',
    102,
    102,
    104,
    103,
    jsonb_build_array(
        jsonb_build_object(
            'block_number', '102',
            'block_hash', lpad(to_hex(102), 16, '0') || repeat('c', 48),
            'block_timestamp', '2026-07-01T00:00:06.000Z',
            'page_count', '1',
            'receipt_count', '0',
            'complete', true,
            'raw_response_digest_sha256', repeat('cd', 32)
        )
    ),
    '[]'::jsonb
)
\gset commit_empty_

SELECT pg_temp.assert_true(
    :'commit_empty_result_status' = 'COMMITTED'
    AND :'commit_empty_result_inserted_transaction_count'::integer = 0
    AND :'commit_empty_result_replayed_transaction_count'::integer = 0
    AND :'commit_empty_result_initialized_probe_count'::integer = 0
    AND :'commit_empty_result_next_block_number'::bigint = 104,
    'empty complete block window did not commit monotonically'
);

-- Force a failure at the final batch-ledger insert, after transaction/probe
-- insertion would have occurred.  PostgreSQL must roll back the entire
-- function statement and leave the lease available for explicit failure.
SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000410',
    300,
    2
)
\gset claim_atomic_

RESET SESSION AUTHORIZATION;
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
CREATE FUNCTION pg_temp.reject_v26_batch_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'forced v26 batch insert failure';
END
$function$;
CREATE FUNCTION pg_temp.assert_v26_late_rollback(
    p_cursor_id uuid,
    p_lease_generation bigint,
    p_provider_group_id uuid,
    p_provider_group_config_version integer,
    p_provider_id uuid,
    p_provider_config_version integer,
    p_endpoint_id uuid,
    p_endpoint_config_version integer,
    p_network_identity varchar,
    p_events jsonb
)
RETURNS void
LANGUAGE plpgsql
AS $function$
BEGIN
    BEGIN
        PERFORM *
        FROM chain.commit_tron_discovery_window_v1(
            p_cursor_id,
            '26000000-0000-7000-8000-000000000410',
            p_lease_generation,
            '26000000-0000-7000-8000-000000000605',
            p_provider_group_id,
            p_provider_group_config_version,
            p_provider_id,
            p_provider_config_version,
            p_endpoint_id,
            p_endpoint_config_version,
            p_network_identity,
            102,
            102,
            104,
            103,
            jsonb_build_array(
                jsonb_build_object(
                    'block_number', '102',
                    'block_hash',
                        lpad(to_hex(102), 16, '0') ||
                        repeat('c', 48),
                    'block_timestamp',
                        '2026-07-01T00:00:06.000Z',
                    'page_count', '1',
                    'receipt_count', '1',
                    'complete', true,
                    'raw_response_digest_sha256',
                        repeat('cd', 32)
                )
            ),
            jsonb_set(
                p_events,
                '{0,txid}',
                to_jsonb(repeat('4', 64))
            )
        );
        RAISE EXCEPTION
            'commit unexpectedly survived forced batch failure';
    EXCEPTION
        WHEN raise_exception THEN
            IF SQLERRM <> 'forced v26 batch insert failure' THEN
                RAISE;
            END IF;
    END;
END
$function$;
GRANT EXECUTE ON FUNCTION pg_temp.assert_v26_late_rollback(
    uuid,
    bigint,
    uuid,
    integer,
    uuid,
    integer,
    uuid,
    integer,
    varchar,
    jsonb
) TO w2cpay_watcher;
CREATE TRIGGER z_test_reject_v26_batch_insert
BEFORE INSERT ON chain.chain_discovery_batches
FOR EACH ROW
EXECUTE FUNCTION pg_temp.reject_v26_batch_insert();
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT pg_temp.assert_v26_late_rollback(
    :'claim_atomic_result_cursor_id'::uuid,
    :'claim_atomic_result_lease_generation'::bigint,
    :'claim_atomic_result_provider_group_id'::uuid,
    :'claim_atomic_result_provider_group_config_version'::integer,
    :'claim_atomic_result_provider_id'::uuid,
    :'claim_atomic_result_provider_config_version'::integer,
    :'claim_atomic_result_endpoint_id'::uuid,
    :'claim_atomic_result_endpoint_config_version'::integer,
    :'claim_atomic_result_expected_network_identity',
    :'events1'::jsonb
);
RESET SESSION AUTHORIZATION;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
DROP TRIGGER z_test_reject_v26_batch_insert
    ON chain.chain_discovery_batches;
COMMIT;

SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM chain.blockchain_transactions
        WHERE txid = repeat('4', 64)
    ) = 0
    AND (
        SELECT next_block_number = 104
           AND lease_owner =
               '26000000-0000-7000-8000-000000000410'
           AND lease_generation =
               :'claim_atomic_result_lease_generation'::bigint
        FROM chain.chain_scan_cursors
        WHERE id = '26000000-0000-7000-8000-000000000501'
    ),
    'late SQL failure leaked transaction/probe/cursor writes'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'FAILED'
           AND result_consecutive_failures = 0
        FROM chain.fail_tron_discovery_window_v1(
            :'claim_atomic_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000410',
            :'claim_atomic_result_lease_generation'::bigint,
            'HEAD_NOT_READY',
            1
        )
    ),
    'rolled-back lease could not be completed safely'
);

RESET SESSION AUTHORIZATION;
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp() - interval '1 second'
WHERE id = '26000000-0000-7000-8000-000000000501';
COMMIT;
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000403',
    300,
    2
)
\gset claim3_

RESET SESSION AUTHORIZATION;

SELECT
    jsonb_build_array(
        jsonb_build_object(
            'block_number', '102',
            'block_hash', lpad(to_hex(102), 16, '0') || repeat('c', 48),
            'block_timestamp', '2026-07-01T00:00:06.000Z',
            'page_count', '1',
            'receipt_count', '1',
            'complete', true,
            'raw_response_digest_sha256', repeat('cd', 32)
        )
    )::text AS manifest3
\gset

-- Same event key with a changed amount is a conflict, and neither the cursor
-- nor chain/probe/payment counts advance.
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT
    rejected.result_status,
    (
        rejected.result_inserted_transaction_count = 0
        AND rejected.result_replayed_transaction_count = 0
        AND rejected.result_initialized_probe_count = 0
        AND rejected.result_next_block_number IS NULL
        AND octet_length(
            rejected.result_batch_fingerprint_sha256
        ) = 32
    ) AS result_rejected_contract_ok
FROM chain.commit_tron_discovery_window_v1(
    :'claim3_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000403',
    :'claim3_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000603',
    :'claim3_result_provider_group_id'::uuid,
    :'claim3_result_provider_group_config_version'::integer,
    :'claim3_result_provider_id'::uuid,
    :'claim3_result_provider_config_version'::integer,
    :'claim3_result_endpoint_id'::uuid,
    :'claim3_result_endpoint_config_version'::integer,
    :'claim3_result_expected_network_identity',
    102,
    102,
    104,
    103,
    :'manifest3'::jsonb,
    jsonb_set(
        :'events1'::jsonb,
        '{0,amount_atomic}',
        '"1234568"'::jsonb
    )
) AS rejected
\gset event_conflict_

SELECT pg_temp.assert_true(
    :'event_conflict_result_status' = 'CONFLICT'
    AND :'event_conflict_result_rejected_contract_ok'::boolean,
    'same event key with changed immutable fact did not conflict'
);

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim3_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000403',
    :'claim3_result_lease_generation'::bigint,
    'HEAD_NOT_READY',
    1
)
\gset failed3_

SELECT pg_temp.assert_true(
    :'failed3_result_status' = 'FAILED'
    AND :'failed3_result_consecutive_failures'::integer = 0,
    'HEAD_NOT_READY accumulated a provider failure'
);

RESET SESSION AUTHORIZATION;

-- Make the one-second retry due without sleeping.
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp() - interval '1 second'
WHERE id = '26000000-0000-7000-8000-000000000501';
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000404',
    300,
    2
)
\gset claim4_

-- Strict JSON boundary: every rejection must leave the same lease usable.
SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'STALE_LEASE'
           AND result_inserted_transaction_count = 0
           AND result_replayed_transaction_count = 0
           AND result_initialized_probe_count = 0
           AND result_next_block_number IS NULL
           AND result_batch_fingerprint_sha256 IS NULL
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint - 1,
            '26000000-0000-7000-8000-000000000610',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            :'events1'::jsonb
        )
    ),
    'stale lease generation was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'STALE_CONFIG'
           AND result_inserted_transaction_count = 0
           AND result_replayed_transaction_count = 0
           AND result_initialized_probe_count = 0
           AND result_next_block_number IS NULL
           AND result_batch_fingerprint_sha256 IS NULL
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000611',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer + 1,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            :'events1'::jsonb
        )
    ),
    'provider snapshot drift was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
           AND result_inserted_transaction_count = 0
           AND result_replayed_transaction_count = 0
           AND result_initialized_probe_count = 0
           AND result_next_block_number IS NULL
           AND result_batch_fingerprint_sha256 IS NULL
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000612',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,unknown}',
                '"x"'::jsonb
            ),
            :'events1'::jsonb
        )
    ),
    'unknown manifest key was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000613',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,block_number}',
                '102'::jsonb
            ),
            :'events1'::jsonb
        )
    ),
    'JSON numeric block number was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000624',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,block_number}',
                '"1e2"'::jsonb
            ),
            :'events1'::jsonb
        )
    ),
    'exponent-form numeric string was accepted or escaped as a cast error'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000614',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,complete}',
                'false'::jsonb
            ),
            :'events1'::jsonb
        )
    ),
    'incomplete block manifest was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000615',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,block_timestamp}',
                '"2026-07-01T00:00:06Z"'::jsonb
            ),
            :'events1'::jsonb
        )
    ),
    'non-millisecond timestamp was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000625',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,block_timestamp}',
                to_jsonb(
                    to_char(
                        (
                            clock_timestamp()
                            AT TIME ZONE 'UTC'
                        ) + interval '10 minutes',
                        'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
                    )
                )
            ),
            :'events1'::jsonb
        )
    ),
    'manifest timestamp beyond the five-minute skew was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000626',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 103, 104, 103,
            jsonb_build_array(
                :'manifest3'::jsonb -> 0,
                jsonb_build_object(
                    'block_number', '103',
                    'block_hash',
                        lpad(to_hex(103), 16, '0') ||
                        repeat('d', 48),
                    'block_timestamp',
                        '2026-07-01T00:00:05.000Z',
                    'page_count', '1',
                    'receipt_count', '0',
                    'complete', true,
                    'raw_response_digest_sha256',
                        repeat('de', 32)
                )
            ),
            :'events1'::jsonb
        )
    ),
    'decreasing manifest timestamps were accepted'
);

-- The global event identity is (network,txid,event_index), not
-- (block,txid,event_index).  Repeating one key in a later block used to pass
-- tuple ordering and become a replay during the insertion loop.
SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
           AND result_inserted_transaction_count = 0
           AND result_replayed_transaction_count = 0
           AND result_initialized_probe_count = 0
           AND result_next_block_number IS NULL
           AND result_batch_fingerprint_sha256 IS NULL
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000628',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 103, 104, 103,
            jsonb_build_array(
                :'manifest3'::jsonb -> 0,
                jsonb_build_object(
                    'block_number', '103',
                    'block_hash',
                        lpad(to_hex(103), 16, '0') ||
                        repeat('d', 48),
                    'block_timestamp',
                        '2026-07-01T00:00:09.000Z',
                    'page_count', '1',
                    'receipt_count', '1',
                    'complete', true,
                    'raw_response_digest_sha256',
                        repeat('de', 32)
                )
            ),
            jsonb_build_array(
                jsonb_set(
                    :'events1'::jsonb -> 0,
                    '{txid}',
                    to_jsonb(repeat('5', 64))
                ),
                jsonb_set(
                    jsonb_set(
                        jsonb_set(
                            jsonb_set(
                                jsonb_set(
                                    :'events1'::jsonb -> 0,
                                    '{txid}',
                                    to_jsonb(repeat('5', 64))
                                ),
                                '{block_number}',
                                '"103"'::jsonb
                            ),
                            '{block_hash}',
                            to_jsonb(
                                lpad(to_hex(103), 16, '0') ||
                                repeat('d', 48)
                            )
                        ),
                        '{block_timestamp}',
                        '"2026-07-01T00:00:09.000Z"'::jsonb
                    ),
                    '{raw_response_digest_sha256}',
                    to_jsonb(repeat('de', 32))
                )
            )
        )
    ),
    'cross-block duplicate (txid,event_index) key was accepted'
);

RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM chain.blockchain_transactions
        WHERE txid = repeat('5', 64)
    ) = 0
    AND (
        SELECT next_block_number = 104
           AND lease_owner =
               '26000000-0000-7000-8000-000000000404'
           AND lease_generation =
               :'claim4_result_lease_generation'::bigint
        FROM chain.chain_scan_cursors
        WHERE id = '26000000-0000-7000-8000-000000000501'
    )
    AND (SELECT count(*) FROM chain.blockchain_transactions) = 1
    AND (SELECT count(*) FROM chain.chain_finality_probe_states) = 2
    AND (SELECT count(*) FROM chain.chain_discovery_batches) = 3,
    'duplicate-key rejection leaked writes or advanced the cursor'
);
SET SESSION AUTHORIZATION w2cpay_watcher;

-- A block cannot contain a submitted transaction when the provider's receipt
-- count says that the block had no transaction receipts.  The count need only
-- cover distinct txids because one successful transaction may emit many logs.
SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
           AND result_inserted_transaction_count = 0
           AND result_replayed_transaction_count = 0
           AND result_initialized_probe_count = 0
           AND result_next_block_number IS NULL
           AND result_batch_fingerprint_sha256 IS NULL
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000629',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            jsonb_set(
                :'manifest3'::jsonb,
                '{0,receipt_count}',
                '"0"'::jsonb
            ),
            :'events1'::jsonb
        )
    ),
    'zero receipt count accepted a transfer event'
);

-- A pre-v26 row has no discovery provenance.  The nullable fields must never
-- compare UNKNOWN and fall through to the replay branch.
RESET SESSION AUTHORIZATION;
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
INSERT INTO chain.blockchain_transactions (
    id,
    network,
    chain_asset_id,
    txid,
    event_index,
    block_number,
    block_hash,
    token_contract,
    from_address,
    to_address,
    from_address_canonical,
    to_address_canonical,
    amount,
    amount_atomic,
    transaction_status,
    confirmation_status,
    finality_status,
    match_status,
    block_timestamp,
    raw_payload,
    first_seen_at,
    created_at
)
SELECT
    '26000000-0000-7000-8000-000000000701',
    transaction_state.network,
    transaction_state.chain_asset_id,
    repeat('6', 64),
    transaction_state.event_index,
    transaction_state.block_number,
    transaction_state.block_hash,
    transaction_state.token_contract,
    transaction_state.from_address,
    transaction_state.to_address,
    transaction_state.from_address_canonical,
    transaction_state.to_address_canonical,
    transaction_state.amount,
    transaction_state.amount_atomic,
    transaction_state.transaction_status,
    transaction_state.confirmation_status,
    transaction_state.finality_status,
    transaction_state.match_status,
    transaction_state.block_timestamp,
    '{"fixture":"legacy-null-provenance"}'::jsonb,
    transaction_state.first_seen_at,
    transaction_state.created_at
FROM chain.blockchain_transactions AS transaction_state
WHERE transaction_state.network = 'TRON'
  AND transaction_state.txid = repeat('1', 64)
  AND transaction_state.event_index = 0;
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'CONFLICT'
           AND result_inserted_transaction_count = 0
           AND result_replayed_transaction_count = 0
           AND result_initialized_probe_count = 0
           AND result_next_block_number IS NULL
           AND octet_length(
               result_batch_fingerprint_sha256
           ) = 32
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000630',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_set(
                :'events1'::jsonb,
                '{0,txid}',
                to_jsonb(repeat('6', 64))
            )
        )
    ),
    'legacy NULL discovery provenance was accepted as a replay'
);

RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
    (
        SELECT discovery_contract_version IS NULL
           AND discovery_provider_group_id IS NULL
           AND discovery_provider_group_config_version IS NULL
           AND discovery_provider_id IS NULL
           AND discovery_provider_config_version IS NULL
           AND discovery_endpoint_id IS NULL
           AND discovery_endpoint_config_version IS NULL
           AND discovery_event_fingerprint_sha256 IS NULL
           AND raw_response_digest_sha256 IS NULL
           AND last_seen_at IS NULL
           AND raw_payload =
               '{"fixture":"legacy-null-provenance"}'::jsonb
        FROM chain.blockchain_transactions
        WHERE id = '26000000-0000-7000-8000-000000000701'
    )
    AND (
        SELECT next_block_number = 104
           AND lease_owner =
               '26000000-0000-7000-8000-000000000404'
           AND lease_generation =
               :'claim4_result_lease_generation'::bigint
        FROM chain.chain_scan_cursors
        WHERE id = '26000000-0000-7000-8000-000000000501'
    )
    AND NOT EXISTS (
        SELECT 1
        FROM chain.chain_discovery_batches
        WHERE batch_id =
            '26000000-0000-7000-8000-000000000630'
    ),
    'legacy provenance conflict modified the row or discovery state'
);

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
DELETE FROM chain.blockchain_transactions
WHERE id = '26000000-0000-7000-8000-000000000701';
COMMIT;
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000616',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_build_array(
                (:'events1'::jsonb -> 0) - 'amount_atomic'
            )
        )
    ),
    'missing event key was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000617',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_set(
                :'events1'::jsonb,
                '{0,receipt_success}',
                'false'::jsonb
            )
        )
    ),
    'failed receipt was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000618',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_set(
                :'events1'::jsonb,
                '{0,transfer_topic}',
                to_jsonb(repeat('0', 64))
            )
        )
    ),
    'wrong transfer topic was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000619',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_set(
                :'events1'::jsonb,
                '{0,token_contract}',
                '"T111111111111111111111111111111111"'::jsonb
            )
        )
    ),
    'wrong token contract was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000620',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_set(
                jsonb_set(
                    :'events1'::jsonb,
                    '{0,to_address}',
                    '"T999999999999999999999999999999999"'::jsonb
                ),
                '{0,to_address_canonical}',
                '"419999999999999999999999999999999999999999"'::jsonb
            )
        )
    ),
    'unregistered destination was accepted'
);

SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000621',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_set(
                :'events1'::jsonb,
                '{0,raw_response_digest_sha256}',
                to_jsonb(repeat('ee', 32))
            )
        )
    ),
    'event/block evidence aggregate mismatch was accepted'
);

-- Full-request staging: event 0 is new and valid, event 1 is invalid.  No
-- prefix row or probe may survive the rejected request.
SELECT pg_temp.assert_true(
    (
        SELECT result_status = 'INVALID_ARGUMENT'
        FROM chain.commit_tron_discovery_window_v1(
            :'claim4_result_cursor_id'::uuid,
            '26000000-0000-7000-8000-000000000404',
            :'claim4_result_lease_generation'::bigint,
            '26000000-0000-7000-8000-000000000622',
            :'claim4_result_provider_group_id'::uuid,
            :'claim4_result_provider_group_config_version'::integer,
            :'claim4_result_provider_id'::uuid,
            :'claim4_result_provider_config_version'::integer,
            :'claim4_result_endpoint_id'::uuid,
            :'claim4_result_endpoint_config_version'::integer,
            :'claim4_result_expected_network_identity',
            102, 102, 104, 103,
            :'manifest3'::jsonb,
            jsonb_build_array(
                jsonb_set(
                    :'events1'::jsonb -> 0,
                    '{txid}',
                    to_jsonb(repeat('2', 64))
                ),
                jsonb_set(
                    jsonb_set(
                        jsonb_set(
                            :'events1'::jsonb -> 0,
                            '{txid}',
                            to_jsonb(repeat('3', 64))
                        ),
                        '{to_address}',
                        '"T999999999999999999999999999999999"'::jsonb
                    ),
                    '{to_address_canonical}',
                    '"419999999999999999999999999999999999999999"'::jsonb
                )
            )
        )
    ),
    'invalid later event did not reject the entire request'
);

RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
    (
        SELECT count(*)
        FROM chain.blockchain_transactions
        WHERE txid = repeat('2', 64)
    ) = 0,
    'a staged prefix transaction survived later validation failure'
);
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim4_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000499',
    :'claim4_result_lease_generation'::bigint,
    'HEAD_NOT_READY',
    1
)
\gset stale_fail_

SELECT pg_temp.assert_true(
    :'stale_fail_result_status' = 'STALE_LEASE',
    'wrong lease owner completed a failure'
);

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim4_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000404',
    :'claim4_result_lease_generation'::bigint,
    'VALIDATION_REJECTED',
    1
)
\gset failed4_

SELECT pg_temp.assert_true(
    :'failed4_result_status' = 'FAILED',
    'correct lease could not be failed after rejected commits'
);

RESET SESSION AUTHORIZATION;

-- With the alternate endpoint disabled, a failed primary remains claimable:
-- failover avoidance must not turn one remaining source into a dead end.
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_provider_endpoints
SET status = 'DISABLED',
    status_reason_code = 'TEST_SINGLE_SOURCE',
    config_version = config_version + 1
WHERE id = '26000000-0000-7000-8000-000000000302';
UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp() - interval '1 second'
WHERE id = '26000000-0000-7000-8000-000000000501';
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000406',
    300,
    2
)
\gset claim5_

SELECT pg_temp.assert_true(
    :'claim5_result_endpoint_id'::uuid =
        '26000000-0000-7000-8000-000000000301'::uuid,
    'the sole active discovery endpoint was not claimable'
);

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim5_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000406',
    :'claim5_result_lease_generation'::bigint,
    'RPC_TIMEOUT',
    1
)
\gset failed5_

SELECT pg_temp.assert_true(
    :'failed5_result_status' = 'FAILED'
    AND :'failed5_result_consecutive_failures'::integer = 2,
    'single-source failure accounting is incorrect'
);
RESET SESSION AUTHORIZATION;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp() - interval '1 second'
WHERE id = '26000000-0000-7000-8000-000000000501';
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000407',
    300,
    2
)
\gset claim6_

SELECT pg_temp.assert_true(
    :'claim6_result_endpoint_id'::uuid =
        '26000000-0000-7000-8000-000000000301'::uuid,
    'last-failed exclusion suppressed the only active endpoint'
);
RESET SESSION AUTHORIZATION;

-- Simulate a wallet being registered after claim and after Go fetched the old
-- target list.  Commit must detect the changed count/hash before any chain
-- write or cursor advancement.
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
INSERT INTO wallet.wallets (
    id,
    merchant_id,
    chain_asset_id,
    network,
    asset,
    address,
    address_canonical,
    status,
    version
) VALUES (
    '26000000-0000-7000-8000-000000000015',
    '26000000-0000-7000-8000-000000000004',
    '26000000-0000-7000-8000-000000000003',
    'TRON',
    'USDT',
    'T666666666666666666666666666666666',
    decode('416666666666666666666666666666666666666666', 'hex'),
    'ACTIVE',
    1
);
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT
    rejected.result_status,
    (
        rejected.result_inserted_transaction_count = 0
        AND rejected.result_replayed_transaction_count = 0
        AND rejected.result_initialized_probe_count = 0
        AND rejected.result_next_block_number IS NULL
        AND rejected.result_batch_fingerprint_sha256 IS NULL
    ) AS result_rejected_contract_ok
FROM chain.commit_tron_discovery_window_v1(
    :'claim6_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000407',
    :'claim6_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000623',
    :'claim6_result_provider_group_id'::uuid,
    :'claim6_result_provider_group_config_version'::integer,
    :'claim6_result_provider_id'::uuid,
    :'claim6_result_provider_config_version'::integer,
    :'claim6_result_endpoint_id'::uuid,
    :'claim6_result_endpoint_config_version'::integer,
    :'claim6_result_expected_network_identity',
    102,
    102,
    104,
    103,
    :'manifest3'::jsonb,
    '[]'::jsonb
) AS rejected
\gset target_stale_

SELECT pg_temp.assert_true(
    :'target_stale_result_status' = 'STALE_CONFIG'
    AND :'target_stale_result_rejected_contract_ok'::boolean,
    'post-claim wallet registration did not stale the whole window'
);

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim6_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000407',
    :'claim6_result_lease_generation'::bigint,
    'HEAD_NOT_READY',
    1
)
\gset head_idle_

SELECT pg_temp.assert_true(
    :'head_idle_result_status' = 'FAILED'
    AND :'head_idle_result_consecutive_failures'::integer = 2,
    'HEAD_NOT_READY changed the accumulated failure count'
);
RESET SESSION AUTHORIZATION;

-- A cursor must not advance when the currently active independent finality
-- groups can no longer satisfy the policy quorum.
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp() - interval '1 second'
WHERE id = '26000000-0000-7000-8000-000000000501';
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v1(
    'TRON_USDT_RECEIPTS_V1',
    '26000000-0000-7000-8000-000000000409',
    300,
    2
)
\gset claim7_
RESET SESSION AUTHORIZATION;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;
UPDATE chain.chain_provider_endpoints
SET status = 'DISABLED',
    status_reason_code = 'TEST_FINALITY_QUORUM',
    config_version = config_version + 1
WHERE id = '26000000-0000-7000-8000-000000000303';
COMMIT;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT
    rejected.result_status,
    (
        rejected.result_inserted_transaction_count = 0
        AND rejected.result_replayed_transaction_count = 0
        AND rejected.result_initialized_probe_count = 0
        AND rejected.result_next_block_number IS NULL
        AND rejected.result_batch_fingerprint_sha256 IS NULL
    ) AS result_rejected_contract_ok
FROM chain.commit_tron_discovery_window_v1(
    :'claim7_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000409',
    :'claim7_result_lease_generation'::bigint,
    '26000000-0000-7000-8000-000000000627',
    :'claim7_result_provider_group_id'::uuid,
    :'claim7_result_provider_group_config_version'::integer,
    :'claim7_result_provider_id'::uuid,
    :'claim7_result_provider_config_version'::integer,
    :'claim7_result_endpoint_id'::uuid,
    :'claim7_result_endpoint_config_version'::integer,
    :'claim7_result_expected_network_identity',
    102,
    102,
    104,
    103,
    :'manifest3'::jsonb,
    '[]'::jsonb
) AS rejected
\gset quorum_stale_

SELECT pg_temp.assert_true(
    :'quorum_stale_result_status' = 'STALE_CONFIG'
    AND :'quorum_stale_result_rejected_contract_ok'::boolean,
    'insufficient active finality groups did not fence commit'
);

SELECT *
FROM chain.fail_tron_discovery_window_v1(
    :'claim7_result_cursor_id'::uuid,
    '26000000-0000-7000-8000-000000000409',
    :'claim7_result_lease_generation'::bigint,
    'HEAD_NOT_READY',
    1
)
\gset quorum_clear_
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    (
        SELECT next_block_number = 104
           AND lease_owner IS NULL
            AND consecutive_failures = 2
           AND leased_target_count IS NULL
           AND leased_target_fingerprint_sha256 IS NULL
        FROM chain.chain_scan_cursors
        WHERE id = '26000000-0000-7000-8000-000000000501'
    ),
    'rejected discovery calls advanced or stranded the cursor'
);

SELECT pg_temp.assert_true(
    (SELECT count(*) FROM chain.blockchain_transactions) = 1
    AND (SELECT count(*) FROM chain.chain_finality_probe_states) = 2
    AND (SELECT count(*) FROM chain.chain_discovery_batches) = 3
    AND (SELECT count(*) FROM payments.invoices) =
        :'baseline_invoice_count'::bigint
    AND (SELECT count(*) FROM payments.payment_allocations) =
        :'baseline_allocation_count'::bigint
    AND (SELECT count(*) FROM payments.invoice_status_history) =
        :'baseline_history_count'::bigint
    AND (SELECT count(*) FROM infra.outbox_events) =
        :'baseline_outbox_count'::bigint,
    'conflict/invalid paths leaked partial or payment writes'
);

-- An unrelated runtime cannot invoke the narrow capabilities.
SET SESSION AUTHORIZATION w2cpay_api;
DO $api_cannot_invoke_discovery$
BEGIN
    BEGIN
        PERFORM *
        FROM chain.list_tron_discovery_targets_v1(
            '26000000-0000-7000-8000-000000000003'
        );
        RAISE EXCEPTION 'API invoked a discovery target capability';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$api_cannot_invoke_discovery$;
RESET SESSION AUTHORIZATION;

SELECT 'v26 TRON shadow-discovery security tests passed' AS result;
