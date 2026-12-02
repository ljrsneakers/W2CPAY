\set ON_ERROR_STOP on

-- Destructive V27 dual-source discovery regression.  Run only on an isolated
-- PostgreSQL 16 database migrated through v27.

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
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'chain.list_tron_discovery_targets_v2(uuid,uuid,bigint)'::regprocedure,
        'chain.claim_tron_discovery_window_v2(character varying,uuid,integer,integer)'::regprocedure,
        'chain.commit_tron_discovery_window_v2(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,character varying,bigint,character varying,jsonb,jsonb,bigint,character varying,bigint,character varying,jsonb,jsonb)'::regprocedure,
        'chain.fail_tron_discovery_window_v2(uuid,uuid,bigint,character varying,character varying,integer)'::regprocedure
    ]
    LOOP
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
        THEN
            RAISE EXCEPTION 'unsafe V2 function ACL on %', v_function;
        END IF;
    END LOOP;

    IF has_function_privilege(
           'w2cpay_watcher',
           'chain.list_tron_discovery_targets_v1(uuid)'::regprocedure,
           'EXECUTE'
       )
       OR to_regprocedure(
              'chain.list_tron_discovery_targets_v2(uuid)'
          ) IS NOT NULL
       OR has_function_privilege(
           'w2cpay_watcher',
           'chain.claim_tron_discovery_window_v1(character varying,uuid,integer,integer)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_watcher',
           'chain.fail_tron_discovery_window_v1(uuid,uuid,bigint,character varying,integer)'::regprocedure,
           'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_discovery_cohorts',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.chain_dual_discovery_batches',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.blockchain_transactions',
           'INSERT'
       )
    THEN
        RAISE EXCEPTION 'Watcher retained a broad or V1 mutation capability';
    END IF;
END
$catalog_boundary$;

BEGIN;
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id, code, kind, name, symbol,
    display_decimals, calculation_decimals, status
) VALUES
(
    '27000000-0000-7000-8000-000000000001',
    'USD', 'FIAT', 'US Dollar', '$', 2, 8, 'ACTIVE'
),
(
    '27000000-0000-7000-8000-000000000002',
    'USDT', 'CRYPTO', 'Tether USD', 'USDT', 6, 18, 'ACTIVE'
);

INSERT INTO chain.chain_assets (
    id, currency_id, network, chain_id, asset_code, token_standard,
    contract_address, contract_address_canonical, decimals,
    finality_policy, status, config_version
) VALUES (
    '27000000-0000-7000-8000-000000000003',
    '27000000-0000-7000-8000-000000000002',
    'TRON', 'mainnet', 'USDT', 'TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex'),
    6, 'SOLIDIFIED', 'ACTIVE', 1
);

INSERT INTO merchant.merchants (
    id, merchant_no, name, status, timezone,
    default_pricing_currency_id, default_markup_bps, version
) VALUES (
    '27000000-0000-7000-8000-000000000004',
    'm_v27_dual', 'V27 Dual Discovery Merchant', 'ACTIVE', 'UTC',
    '27000000-0000-7000-8000-000000000001', 0, 1
);

INSERT INTO wallet.wallets (
    id, merchant_id, chain_asset_id, network, asset,
    address, address_canonical, status, version
) VALUES (
    '27000000-0000-7000-8000-000000000011',
    '27000000-0000-7000-8000-000000000004',
    '27000000-0000-7000-8000-000000000003',
    'TRON', 'USDT',
    'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    'ACTIVE', 1
);

INSERT INTO chain.chain_provider_groups (
    id, group_code, network, chain_id, operator_key, operator_name,
    trust_domain, assurance_type, expected_network_identity,
    status, config_version
) VALUES
(
    '27000000-0000-7000-8000-000000000101',
    'DUAL_A', 'TRON', 'mainnet', 'dual-a', 'Dual A',
    'dual-a.example', 'EXTERNAL_OPERATOR',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE', 1
),
(
    '27000000-0000-7000-8000-000000000102',
    'DUAL_B', 'TRON', 'mainnet', 'dual-b', 'Dual B',
    'dual-b.example', 'SELF_HOSTED',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE', 1
);

INSERT INTO chain.chain_providers (
    id, provider_group_id, provider_code, display_name,
    provider_type, purpose, priority, status, config_version
) VALUES
(
    '27000000-0000-7000-8000-000000000201',
    '27000000-0000-7000-8000-000000000101',
    'A_BOTH', 'Dual A provider', 'TRONGRID', 'BOTH',
    500, 'ACTIVE', 1
),
(
    '27000000-0000-7000-8000-000000000202',
    '27000000-0000-7000-8000-000000000102',
    'B_BOTH', 'Dual B provider', 'TRON_SOLIDITY_NODE', 'BOTH',
    500, 'ACTIVE', 1
);

INSERT INTO chain.chain_provider_endpoints (
    id, provider_id, endpoint_code, host, port, base_path,
    auth_scheme, priority, connect_timeout_ms, request_timeout_ms,
    max_response_bytes, max_redirects, status, config_version
) VALUES
(
    '27000000-0000-7000-8000-000000000301',
    '27000000-0000-7000-8000-000000000201',
    'PRIMARY', 'dual-a-rpc.example', 443, '/', 'NONE',
    100, 1000, 5000, 1048576, 0, 'ACTIVE', 1
),
(
    '27000000-0000-7000-8000-000000000302',
    '27000000-0000-7000-8000-000000000202',
    'PRIMARY', 'dual-b-rpc.example', 443, '/', 'NONE',
    100, 1000, 5000, 1048576, 0, 'ACTIVE', 1
);

INSERT INTO chain.chain_finality_policies (
    chain_asset_id, policy_version, required_independent_groups,
    attestation_max_age_seconds, max_future_skew_seconds,
    not_found_solidified_margin_blocks, recheck_interval_seconds, status
) VALUES (
    '27000000-0000-7000-8000-000000000003',
    1, 2, 60, 30, 0, 5, 'ACTIVE'
);

DO $reversed_cohort_rejected$
BEGIN
    BEGIN
        INSERT INTO chain.chain_discovery_cohorts (
            id, chain_asset_id, scanner_name,
            source_a_provider_group_id,
            source_a_provider_group_config_version,
            source_b_provider_group_id,
            source_b_provider_group_config_version,
            independence_evidence_sha256,
            independence_checked_at, independence_valid_until,
            status, config_version
        ) VALUES (
            '27000000-0000-7000-8000-000000000400',
            '27000000-0000-7000-8000-000000000003',
            'TRON_USDT_DUAL_RECEIPTS_V2',
            '27000000-0000-7000-8000-000000000102', 1,
            '27000000-0000-7000-8000-000000000101', 1,
            decode(repeat('ab', 32), 'hex'),
            clock_timestamp(), clock_timestamp() + interval '30 days',
            'ACTIVE', 1
        );
        RAISE EXCEPTION 'reversed cohort was accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END
$reversed_cohort_rejected$;

INSERT INTO chain.chain_discovery_cohorts (
    id, chain_asset_id, scanner_name,
    source_a_provider_group_id,
    source_a_provider_group_config_version,
    source_b_provider_group_id,
    source_b_provider_group_config_version,
    independence_evidence_sha256,
    independence_checked_at, independence_valid_until,
    status, config_version
) VALUES (
    '27000000-0000-7000-8000-000000000401',
    '27000000-0000-7000-8000-000000000003',
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000101', 1,
    '27000000-0000-7000-8000-000000000102', 1,
    decode(repeat('ab', 32), 'hex'),
    clock_timestamp(), clock_timestamp() + interval '30 days',
    'ACTIVE', 1
);

INSERT INTO chain.chain_scan_cursors (
    id, chain_asset_id, scanner_name, start_block_number,
    next_block_number, rewind_blocks, max_batch_blocks,
    discovery_cohort_id, discovery_cohort_config_version
) VALUES (
    '27000000-0000-7000-8000-000000000501',
    '27000000-0000-7000-8000-000000000003',
    'TRON_USDT_DUAL_RECEIPTS_V2',
    100, 100, 5, 10,
    '27000000-0000-7000-8000-000000000401', 1
);

COMMIT;

DO $partial_history_rejected$
BEGIN
    BEGIN
        UPDATE chain.chain_scan_cursors
        SET last_batch_id =
            '27000000-0000-7000-8000-000000000799'
        WHERE id = '27000000-0000-7000-8000-000000000501';
        RAISE EXCEPTION 'partial committed history passed the cursor check';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END
$partial_history_rejected$;

-- A V1-migrated cursor can have a committed tip without any V2 observation.
-- Exercise that exact rewind-zero boundary inside a transaction and roll it
-- back so the rest of this regression still starts from a pristine cursor.
BEGIN;

UPDATE chain.chain_scan_cursors
SET next_block_number = 101,
    rewind_blocks = 0,
    last_batch_id = '27000000-0000-7000-8000-000000000750',
    last_batch_fingerprint_sha256 = decode(repeat('cc', 32), 'hex'),
    last_committed_from_block = 100,
    last_committed_through_block = 100,
    last_committed_block_hash =
        '0000000000000064' || repeat('a', 48),
    last_provider_latest_block = 110,
    last_provider_solidified_block = 105,
    last_event_count = 0,
    last_success_at = clock_timestamp(),
    next_claim_at = clock_timestamp()
WHERE id = '27000000-0000-7000-8000-000000000501';

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches
        WHERE cursor_id = '27000000-0000-7000-8000-000000000501'
    ),
    'legacy baseline fixture unexpectedly had a V2 observation'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000608',
    300,
    1
)
\gset legacy_pre_claim_

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'legacy_pre_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000608',
    :'legacy_pre_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000708',
    :'legacy_pre_claim_result_source_a_provider_group_id'::uuid,
    :'legacy_pre_claim_result_source_a_provider_group_config_version'::integer,
    :'legacy_pre_claim_result_source_a_provider_id'::uuid,
    :'legacy_pre_claim_result_source_a_provider_config_version'::integer,
    :'legacy_pre_claim_result_source_a_endpoint_id'::uuid,
    :'legacy_pre_claim_result_source_a_endpoint_config_version'::integer,
    :'legacy_pre_claim_result_source_b_provider_group_id'::uuid,
    :'legacy_pre_claim_result_source_b_provider_group_config_version'::integer,
    :'legacy_pre_claim_result_source_b_provider_id'::uuid,
    :'legacy_pre_claim_result_source_b_provider_config_version'::integer,
    :'legacy_pre_claim_result_source_b_endpoint_id'::uuid,
    :'legacy_pre_claim_result_source_b_endpoint_config_version'::integer,
    :'legacy_pre_claim_result_expected_network_identity',
    101,
    101,
    110,
    '000000000000006e' || repeat('1', 48),
    105,
    '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('a', 48),
        'parent_block_hash', '0000000000000064' || repeat('b', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0',
        'receipt_count', '0',
        'page_count', '1',
        'complete', true,
        'raw_response_digest_sha256', repeat('d', 64)
    )),
    '[]'::jsonb,
    110,
    '000000000000006e' || repeat('5', 48),
    105,
    '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('a', 48),
        'parent_block_hash', '0000000000000064' || repeat('b', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0',
        'receipt_count', '0',
        'page_count', '1',
        'complete', true,
        'raw_response_digest_sha256', repeat('e', 64)
    )),
    '[]'::jsonb
)
\gset legacy_pre_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'legacy_pre_claim_result_has_committed_history'::boolean
    AND :'legacy_pre_claim_result_last_committed_through_block'::bigint = 100
    AND :'legacy_pre_claim_result_last_committed_block_hash' =
        '0000000000000064' || repeat('a', 48)
    AND :'legacy_pre_conflict_result_status' = 'RECORDED_CONFLICT'
    AND :'legacy_pre_conflict_result_comparison_status' =
        'REORG_SUSPECTED'
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        JOIN chain.chain_dual_discovery_batches AS batch_state
          ON batch_state.batch_id = witness.batch_id
        WHERE batch_state.cursor_id =
              '27000000-0000-7000-8000-000000000501'
          AND witness.conflict_type = 'REORG_SUSPECTED'
          AND witness.block_number = 101
          AND witness.source_a_value ->> 'reason' =
              'SOURCE_A_PARENT_BASELINE_MISMATCH'
          AND witness.source_b_value ->> 'reason' =
              'SOURCE_B_PARENT_BASELINE_MISMATCH'
    )
    AND (
        SELECT next_block_number
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = 101
    AND (SELECT count(*) FROM chain.blockchain_transactions) = 0
    AND (SELECT count(*) FROM chain.chain_finality_probe_states) = 0,
    'legacy rewind-zero parent fork advanced without V2 history evidence'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'legacy_pre_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000608',
    :'legacy_pre_claim_result_lease_generation'::bigint,
    'SOURCE_A',
    'BASELINE_HASH_MISMATCH',
    1
)
\gset invalid_legacy_baseline_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'invalid_legacy_baseline_result_status' = 'INVALID_ARGUMENT'
    AND (
        SELECT lease_owner
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = '27000000-0000-7000-8000-000000000608'::uuid,
    'source-attributed legacy baseline failure consumed the lease'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'legacy_pre_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000608',
    :'legacy_pre_claim_result_lease_generation'::bigint,
    'NONE',
    'BASELINE_HASH_MISMATCH',
    1
)
\gset legacy_baseline_failure_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'legacy_baseline_failure_result_status' = 'FAILED'
    AND :'legacy_baseline_failure_result_consecutive_failures'::integer = 1
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.last_error_code = 'BASELINE_HASH_MISMATCH'
          AND cursor_state.last_error_at IS NOT NULL
          AND cursor_state.last_failed_endpoint_id IS NULL
          AND cursor_state.last_failed_secondary_endpoint_id IS NULL
    ),
    'legacy BASELINE_HASH_MISMATCH was not a non-routing real failure'
);

ROLLBACK;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches
        WHERE cursor_id = '27000000-0000-7000-8000-000000000501'
    )
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.next_block_number = 100
          AND cursor_state.rewind_blocks = 5
          AND cursor_state.last_committed_through_block IS NULL
          AND cursor_state.last_committed_block_hash IS NULL
    ),
    'legacy baseline regression transaction did not roll back cleanly'
);

SET SESSION AUTHORIZATION w2cpay_watcher;

DO $unleased_target_enumeration_rejected$
BEGIN
    BEGIN
        PERFORM *
        FROM chain.list_tron_discovery_targets_v2(
            '27000000-0000-7000-8000-000000000501',
            '27000000-0000-7000-8000-000000000601',
            1
        );
        RAISE EXCEPTION 'targets were enumerable without an active lease';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$unleased_target_enumeration_rejected$;

SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000601',
    300, 1
)
\gset claim1_

SELECT pg_temp.assert_true(
    :'claim1_result_status' = 'CLAIMED'
    AND :'claim1_result_has_committed_history'::boolean = false
    AND :'claim1_result_source_a_provider_group_id'::uuid <
        :'claim1_result_source_b_provider_group_id'::uuid
    AND :'claim1_result_discovery_cohort_id'::uuid =
        '27000000-0000-7000-8000-000000000401'::uuid,
    'claim did not pin the owner cohort'
);

SELECT count(*) AS target_count
FROM chain.list_tron_discovery_targets_v2(
    :'claim1_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000601',
    :'claim1_result_lease_generation'::bigint
)
\gset target1_

SELECT pg_temp.assert_true(
    :'target1_target_count'::bigint = 1,
    'active lease did not expose its exact target snapshot'
);

DO $wrong_lease_target_enumeration_rejected$
BEGIN
    BEGIN
        PERFORM *
        FROM chain.list_tron_discovery_targets_v2(
            '27000000-0000-7000-8000-000000000501',
            '27000000-0000-7000-8000-000000000699',
            1
        );
        RAISE EXCEPTION 'targets were enumerable by another lease owner';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$wrong_lease_target_enumeration_rejected$;

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'claim1_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000601',
    :'claim1_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000701',
    :'claim1_result_source_a_provider_group_id'::uuid,
    :'claim1_result_source_a_provider_group_config_version'::integer,
    :'claim1_result_source_a_provider_id'::uuid,
    :'claim1_result_source_a_provider_config_version'::integer,
    :'claim1_result_source_a_endpoint_id'::uuid,
    :'claim1_result_source_a_endpoint_config_version'::integer,
    :'claim1_result_source_b_provider_group_id'::uuid,
    :'claim1_result_source_b_provider_group_config_version'::integer,
    :'claim1_result_source_b_provider_id'::uuid,
    :'claim1_result_source_b_provider_config_version'::integer,
    :'claim1_result_source_b_endpoint_id'::uuid,
    :'claim1_result_source_b_endpoint_config_version'::integer,
    :'claim1_result_expected_network_identity',
    100, 100,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '1', 'receipt_count', '1',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    jsonb_build_array(jsonb_build_object(
        'txid', repeat('4', 64), 'event_index', '0',
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'receipt_success', true,
        'transfer_topic',
            'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'token_contract_canonical',
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'from_address', 'T222222222222222222222222222222222',
        'to_address', 'T111111111111111111111111111111111',
        'from_address_canonical',
            '412222222222222222222222222222222222222222',
        'to_address_canonical',
            '411111111111111111111111111111111111111111',
        'amount_atomic', '1000000',
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    110, '000000000000006e' || repeat('5', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('6', 64)
    )),
    '[]'::jsonb
)
\gset commit1_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'commit1_result_status' = 'COMMITTED'
    AND :'commit1_result_comparison_status' = 'DISPUTED'
    AND :'commit1_result_union_event_count'::integer = 1
    AND :'commit1_result_source_a_only_event_count'::integer = 1
    AND (
        SELECT count(*)
        FROM chain.blockchain_transactions
        WHERE discovery_contract_version = 2
    ) = 1
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_event_decisions
        WHERE observation_status = 'SOURCE_A_ONLY'
    ) = 1,
    'same-header transaction-count divergence was not a disputed union'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
DO $released_lease_target_enumeration_rejected$
BEGIN
    BEGIN
        PERFORM *
        FROM chain.list_tron_discovery_targets_v2(
            '27000000-0000-7000-8000-000000000501',
            '27000000-0000-7000-8000-000000000601',
            1
        );
        RAISE EXCEPTION 'targets remained enumerable after lease release';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$released_lease_target_enumeration_rejected$;
RESET SESSION AUTHORIZATION;

CREATE TEMPORARY TABLE replay_baseline AS
SELECT
    (SELECT count(*) FROM chain.chain_dual_discovery_batches)
        AS batch_count,
    (
        SELECT count(*)
        FROM chain.chain_dual_discovery_block_observations
    ) AS block_observation_count,
    (
        SELECT count(*)
        FROM chain.chain_dual_discovery_event_observations
    ) AS event_observation_count,
    (
        SELECT count(*)
        FROM chain.chain_dual_discovery_event_decisions
    ) AS decision_count,
    (SELECT count(*) FROM chain.blockchain_transactions)
        AS transaction_count,
    (SELECT count(*) FROM chain.chain_finality_probe_states)
        AS probe_count,
    cursor_state.next_block_number,
    cursor_state.last_batch_id,
    cursor_state.last_batch_fingerprint_sha256,
    cursor_state.last_committed_from_block,
    cursor_state.last_committed_through_block,
    cursor_state.last_committed_block_hash,
    cursor_state.last_provider_latest_block,
    cursor_state.last_provider_solidified_block,
    cursor_state.last_event_count,
    cursor_state.last_success_at
FROM chain.chain_scan_cursors AS cursor_state
WHERE cursor_state.id =
      '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000602',
    300, 1
)
\gset replay_claim_

SELECT pg_temp.assert_true(
    :'replay_claim_result_status' = 'CLAIMED'
    AND :'replay_claim_result_has_committed_history'::boolean
    AND :'replay_claim_result_last_committed_through_block'::bigint = 100
    AND :'replay_claim_result_last_committed_block_hash' =
        '0000000000000064' || repeat('a', 48)
    AND :'replay_claim_result_scan_from_block'::bigint = 100
    AND :'replay_claim_result_scan_through_block'::bigint = 101,
    'rewind tip claim did not expose its committed-history baseline'
);

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'replay_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000602',
    :'replay_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000702',
    :'replay_claim_result_source_a_provider_group_id'::uuid,
    :'replay_claim_result_source_a_provider_group_config_version'::integer,
    :'replay_claim_result_source_a_provider_id'::uuid,
    :'replay_claim_result_source_a_provider_config_version'::integer,
    :'replay_claim_result_source_a_endpoint_id'::uuid,
    :'replay_claim_result_source_a_endpoint_config_version'::integer,
    :'replay_claim_result_source_b_provider_group_id'::uuid,
    :'replay_claim_result_source_b_provider_group_config_version'::integer,
    :'replay_claim_result_source_b_provider_id'::uuid,
    :'replay_claim_result_source_b_provider_config_version'::integer,
    :'replay_claim_result_source_b_endpoint_id'::uuid,
    :'replay_claim_result_source_b_endpoint_config_version'::integer,
    :'replay_claim_result_expected_network_identity',
    100, 100,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '1', 'receipt_count', '1',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    jsonb_build_array(jsonb_build_object(
        'txid', repeat('4', 64), 'event_index', '0',
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'receipt_success', true,
        'transfer_topic',
            'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'token_contract_canonical',
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'from_address', 'T222222222222222222222222222222222',
        'to_address', 'T111111111111111111111111111111111',
        'from_address_canonical',
            '412222222222222222222222222222222222222222',
        'to_address_canonical',
            '411111111111111111111111111111111111111111',
        'amount_atomic', '1000000',
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    110, '000000000000006e' || repeat('5', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('6', 64)
    )),
    '[]'::jsonb
)
\gset replay_tip_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_tip_result_status' = 'REPLAYED'
    AND :'replay_tip_result_inserted_transaction_count'::integer = 0
    AND :'replay_tip_result_replayed_transaction_count'::integer = 0
    AND :'replay_tip_result_initialized_probe_count'::integer = 0
    AND :'replay_tip_result_next_block_number'::bigint = 101
    AND NOT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches
        WHERE batch_id = '27000000-0000-7000-8000-000000000702'
    )
    AND (
        SELECT count(*) FROM chain.chain_dual_discovery_batches
    ) = (SELECT batch_count FROM replay_baseline)
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_block_observations
    ) = (SELECT block_observation_count FROM replay_baseline)
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_event_observations
    ) = (SELECT event_observation_count FROM replay_baseline)
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_event_decisions
    ) = (SELECT decision_count FROM replay_baseline)
    AND (
        SELECT count(*) FROM chain.blockchain_transactions
    ) = (SELECT transaction_count FROM replay_baseline)
    AND (
        SELECT count(*) FROM chain.chain_finality_probe_states
    ) = (SELECT probe_count FROM replay_baseline)
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        CROSS JOIN replay_baseline AS baseline
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.lease_owner IS NULL
          AND cursor_state.lease_expires_at IS NULL
          AND cursor_state.leased_at IS NULL
          AND cursor_state.next_block_number =
              baseline.next_block_number
          AND cursor_state.last_batch_id = baseline.last_batch_id
          AND cursor_state.last_batch_fingerprint_sha256 =
              baseline.last_batch_fingerprint_sha256
          AND cursor_state.last_committed_from_block =
              baseline.last_committed_from_block
          AND cursor_state.last_committed_through_block =
              baseline.last_committed_through_block
          AND cursor_state.last_committed_block_hash =
              baseline.last_committed_block_hash
          AND cursor_state.last_provider_latest_block =
              baseline.last_provider_latest_block
          AND cursor_state.last_provider_solidified_block =
              baseline.last_provider_solidified_block
          AND cursor_state.last_event_count =
              baseline.last_event_count
          AND cursor_state.last_success_at =
              baseline.last_success_at
    ),
    'normal rewind tip replay appended evidence or moved the cursor'
);

CREATE FUNCTION pg_temp.submit_replay_latch_v27(
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_batch_id uuid,
    p_extended_scope boolean,
    p_conflicting_head boolean
)
RETURNS TABLE (
    result_status text,
    result_cursor_id uuid,
    result_lease_generation bigint,
    result_inserted_transaction_count integer,
    result_replayed_transaction_count integer,
    result_initialized_probe_count integer,
    result_union_event_count integer,
    result_shared_event_count integer,
    result_source_a_only_event_count integer,
    result_source_b_only_event_count integer,
    result_comparison_status text,
    result_next_block_number bigint,
    result_comparison_fingerprint_sha256 bytea
)
LANGUAGE plpgsql
AS $function$
DECLARE
    v_source_a_manifest jsonb;
    v_source_a_events jsonb;
    v_source_b_manifest jsonb;
BEGIN
    IF p_extended_scope THEN
        v_source_a_manifest := jsonb_build_array(
            jsonb_build_object(
                'block_number', '100',
                'block_hash',
                    '0000000000000064' || repeat('a', 48),
                'parent_block_hash',
                    '0000000000000063' || repeat('9', 48),
                'block_timestamp', '2026-07-30T19:00:00.000Z',
                'transaction_count', '1',
                'receipt_count', '1',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('7', 64)
            ),
            jsonb_build_object(
                'block_number', '101',
                'block_hash',
                    '0000000000000065' || repeat('b', 48),
                'parent_block_hash',
                    '0000000000000064' || repeat('a', 48),
                'block_timestamp', '2026-07-30T19:00:03.000Z',
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('7', 64)
            )
        );
        v_source_a_events := jsonb_build_array(jsonb_build_object(
            'txid', repeat('4', 64),
            'event_index', '0',
            'block_number', '100',
            'block_hash',
                '0000000000000064' || repeat('a', 48),
            'block_timestamp', '2026-07-30T19:00:00.000Z',
            'receipt_success', true,
            'transfer_topic',
                'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
            'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
            'token_contract_canonical',
                '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
            'from_address', 'T222222222222222222222222222222222',
            'to_address', 'T111111111111111111111111111111111',
            'from_address_canonical',
                '412222222222222222222222222222222222222222',
            'to_address_canonical',
                '411111111111111111111111111111111111111111',
            'amount_atomic', '1000000',
            'raw_response_digest_sha256', repeat('7', 64)
        ));
        v_source_b_manifest := jsonb_build_array(
            jsonb_build_object(
                'block_number', '100',
                'block_hash',
                    '0000000000000064' || repeat('a', 48),
                'parent_block_hash',
                    '0000000000000063' || repeat('9', 48),
                'block_timestamp', '2026-07-30T19:00:00.000Z',
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('8', 64)
            ),
            jsonb_build_object(
                'block_number', '101',
                'block_hash',
                    '0000000000000065' || repeat('b', 48),
                'parent_block_hash',
                    '0000000000000064' || repeat('a', 48),
                'block_timestamp', '2026-07-30T19:00:03.000Z',
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('8', 64)
            )
        );
    ELSE
        v_source_a_manifest := jsonb_build_array(jsonb_build_object(
            'block_number', '100',
            'block_hash',
                '0000000000000064' || repeat('a', 48),
            'parent_block_hash',
                '0000000000000063' || repeat('9', 48),
            'block_timestamp', '2026-07-30T19:00:00.000Z',
            'transaction_count', '1',
            'receipt_count', '1',
            'page_count', '1',
            'complete', true,
            'raw_response_digest_sha256', repeat('3', 64)
        ));
        v_source_a_events := jsonb_build_array(jsonb_build_object(
            'txid', repeat('4', 64),
            'event_index', '0',
            'block_number', '100',
            'block_hash',
                '0000000000000064' || repeat('a', 48),
            'block_timestamp', '2026-07-30T19:00:00.000Z',
            'receipt_success', true,
            'transfer_topic',
                'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
            'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
            'token_contract_canonical',
                '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
            'from_address', 'T222222222222222222222222222222222',
            'to_address', 'T111111111111111111111111111111111',
            'from_address_canonical',
                '412222222222222222222222222222222222222222',
            'to_address_canonical',
                '411111111111111111111111111111111111111111',
            'amount_atomic', '1000000',
            'raw_response_digest_sha256', repeat('3', 64)
        ));
        v_source_b_manifest := jsonb_build_array(jsonb_build_object(
            'block_number', '100',
            'block_hash',
                '0000000000000064' || repeat('a', 48),
            'parent_block_hash',
                '0000000000000063' || repeat('9', 48),
            'block_timestamp', '2026-07-30T19:00:00.000Z',
            'transaction_count', '0',
            'receipt_count', '0',
            'page_count', '1',
            'complete', true,
            'raw_response_digest_sha256', repeat('6', 64)
        ));
    END IF;

    RETURN QUERY
    SELECT *
    FROM chain.commit_tron_discovery_window_v2(
        '27000000-0000-7000-8000-000000000501',
        p_lease_owner,
        p_lease_generation,
        p_batch_id,
        '27000000-0000-7000-8000-000000000101', 1,
        '27000000-0000-7000-8000-000000000201', 1,
        '27000000-0000-7000-8000-000000000301', 1,
        '27000000-0000-7000-8000-000000000102', 1,
        '27000000-0000-7000-8000-000000000202', 1,
        '27000000-0000-7000-8000-000000000302', 1,
        'TRON/mainnet#7000000/' ||
            '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
        100,
        CASE WHEN p_extended_scope THEN 101 ELSE 100 END,
        110, '000000000000006e' || repeat('1', 48),
        105,
        '0000000000000069' ||
            repeat(CASE WHEN p_conflicting_head THEN '8' ELSE '2' END, 48),
        v_source_a_manifest,
        v_source_a_events,
        110, '000000000000006e' || repeat('5', 48),
        105,
        '0000000000000069' ||
            repeat(CASE WHEN p_conflicting_head THEN '8' ELSE '2' END, 48),
        v_source_b_manifest,
        '[]'::jsonb
    );
END
$function$;

-- Adversarial replay latch:
--   1. the committed semantic F already exists at S=100;
--   2. overlapping S2=100..101 reports the same block/event facts but a
--      different solidified-head hash and is retained as a reorg conflict;
--   3. after a worker restart/new lease, old S/F must become conflict
--      replay, never a normal replay that releases the lease as healthy;
--   4. a new otherwise-valid scope is also stopped until cohort rotation.
BEGIN;

UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp()
WHERE id = '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000622',
    300, 1
)
\gset replay_latch_drift_claim_

SELECT *
FROM pg_temp.submit_replay_latch_v27(
    '27000000-0000-7000-8000-000000000622',
    :'replay_latch_drift_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000722',
    true,
    true
)
\gset replay_latch_drift_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_latch_drift_result_status' = 'RECORDED_CONFLICT'
    AND :'replay_latch_drift_result_comparison_status' =
        'REORG_SUSPECTED'
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        WHERE witness.batch_id =
              '27000000-0000-7000-8000-000000000722'
          AND witness.source_a_value ->> 'reason' =
              'SOURCE_A_HISTORICAL_SOLIDIFIED_HASH_DRIFT'
    ),
    'overlapping solidified-head conflict was not retained'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'replay_latch_drift_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000622',
    :'replay_latch_drift_claim_result_lease_generation'::bigint,
    'NONE',
    'HEAD_NOT_READY',
    1
)
\gset replay_latch_restart_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_latch_restart_result_status' = 'FAILED'
    AND :'replay_latch_restart_result_consecutive_failures'::integer = 0,
    'replay-latch restart cleanup changed cursor health'
);

UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp()
WHERE id = '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000623',
    300, 1
)
\gset replay_latch_old_claim_

RESET SESSION AUTHORIZATION;

CREATE TEMPORARY TABLE replay_latch_before_old AS
SELECT
    (SELECT count(*) FROM chain.chain_dual_discovery_batches)
        AS batch_count,
    (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
    ) AS witness_count,
    (
        SELECT count(*)
        FROM chain.blockchain_transactions
    ) AS transaction_count,
    (
        SELECT count(*)
        FROM chain.chain_finality_probe_states
    ) AS probe_count,
    cursor_state.next_block_number,
    cursor_state.last_batch_id,
    cursor_state.last_batch_fingerprint_sha256,
    cursor_state.last_success_at,
    cursor_state.consecutive_failures
FROM chain.chain_scan_cursors AS cursor_state
WHERE cursor_state.id =
      '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM pg_temp.submit_replay_latch_v27(
    '27000000-0000-7000-8000-000000000623',
    :'replay_latch_old_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000723',
    false,
    false
)
\gset replay_latch_old_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_latch_old_result_status' = 'REPLAYED_CONFLICT'
    AND :'replay_latch_old_result_comparison_status' =
        'REORG_SUSPECTED'
    AND :'replay_latch_old_result_inserted_transaction_count'::integer = 0
    AND :'replay_latch_old_result_replayed_transaction_count'::integer = 0
    AND :'replay_latch_old_result_initialized_probe_count'::integer = 0
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS conflict_batch
        WHERE conflict_batch.batch_id =
              '27000000-0000-7000-8000-000000000722'
          AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
          AND conflict_batch.comparison_status = 'REORG_SUSPECTED'
          AND conflict_batch.comparison_fingerprint_sha256 =
              :'replay_latch_old_result_comparison_fingerprint_sha256'
    )
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        JOIN chain.chain_dual_discovery_batches AS conflict_batch
          ON conflict_batch.batch_id = witness.batch_id
        WHERE witness.batch_id =
              '27000000-0000-7000-8000-000000000722'
          AND witness.conflict_type = 'REORG_SUSPECTED'
          AND witness.source_slot = 'A'
          AND witness.witness_fingerprint_sha256 = public.digest(
              convert_to(
                  jsonb_build_object(
                      'contract',
                      'w2cpay-tron-conflict-witness-v2',
                      'comparison_fingerprint_sha256',
                      encode(
                          conflict_batch.comparison_fingerprint_sha256,
                          'hex'
                      ),
                      'conflict_type', witness.conflict_type,
                      'source_slot', witness.source_slot,
                      'block_number', witness.block_number::text,
                      'txid', witness.txid,
                      'event_index',
                          CASE
                              WHEN witness.event_index IS NULL THEN NULL
                              ELSE witness.event_index::text
                          END,
                      'source_a_value', witness.source_a_value,
                      'source_b_value', witness.source_b_value
                  )::text,
                  'UTF8'
              ),
              'sha256'
          )
    )
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        CROSS JOIN replay_latch_before_old AS baseline
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.lease_owner =
              '27000000-0000-7000-8000-000000000623'
          AND cursor_state.next_block_number =
              baseline.next_block_number
          AND cursor_state.last_batch_id = baseline.last_batch_id
          AND cursor_state.last_batch_fingerprint_sha256 =
              baseline.last_batch_fingerprint_sha256
          AND cursor_state.last_success_at = baseline.last_success_at
          AND cursor_state.consecutive_failures =
              baseline.consecutive_failures
    )
    AND (
        SELECT count(*) FROM chain.chain_dual_discovery_batches
    ) = (SELECT batch_count FROM replay_latch_before_old)
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
    ) = (SELECT witness_count FROM replay_latch_before_old)
    AND (
        SELECT count(*) FROM chain.blockchain_transactions
    ) = (SELECT transaction_count FROM replay_latch_before_old)
    AND (
        SELECT count(*) FROM chain.chain_finality_probe_states
    ) = (SELECT probe_count FROM replay_latch_before_old),
    'old committed facts bypassed the audited-generation conflict latch'
);

CREATE TEMPORARY TABLE replay_latch_after_old AS
SELECT
    (SELECT count(*) FROM chain.chain_dual_discovery_batches)
        AS batch_count,
    (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
    ) AS witness_count;

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM pg_temp.submit_replay_latch_v27(
    '27000000-0000-7000-8000-000000000623',
    :'replay_latch_old_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000724',
    false,
    false
)
\gset replay_latch_old_again_

SELECT *
FROM pg_temp.submit_replay_latch_v27(
    '27000000-0000-7000-8000-000000000623',
    :'replay_latch_old_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000725',
    true,
    false
)
\gset replay_latch_new_scope_

SELECT *
FROM pg_temp.submit_replay_latch_v27(
    '27000000-0000-7000-8000-000000000623',
    :'replay_latch_old_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000701',
    false,
    false
)
\gset replay_latch_original_batch_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_latch_old_again_result_status' = 'REPLAYED_CONFLICT'
    AND :'replay_latch_old_again_result_comparison_fingerprint_sha256' =
        :'replay_latch_old_result_comparison_fingerprint_sha256'
    AND :'replay_latch_new_scope_result_status' = 'REPLAYED_CONFLICT'
    AND :'replay_latch_new_scope_result_comparison_fingerprint_sha256' =
        :'replay_latch_old_result_comparison_fingerprint_sha256'
    AND :'replay_latch_original_batch_result_status' = 'CONFLICT'
    AND (
        SELECT count(*) FROM chain.chain_dual_discovery_batches
    ) = (SELECT batch_count FROM replay_latch_after_old)
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
    ) = (SELECT witness_count FROM replay_latch_after_old),
    'latched conflict replay was amplified or original batch id was reused'
);

ROLLBACK;

SELECT pg_temp.assert_true(
    NOT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches
        WHERE batch_id IN (
            '27000000-0000-7000-8000-000000000722',
            '27000000-0000-7000-8000-000000000723',
            '27000000-0000-7000-8000-000000000724',
            '27000000-0000-7000-8000-000000000725'
        )
    )
    AND (
        SELECT next_block_number
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = 101,
    'replay-latch adversarial fixture escaped its transaction'
);

-- Historical block identity is global across rewind scopes.  First commit two
-- new blocks, then rewind over them with a different hash at block 101 while
-- retaining the authoritative block-102 cursor baseline.  The second scope
-- must be retained as a reorg witness before the replay fast path.
BEGIN;

UPDATE chain.chain_scan_cursors
SET rewind_blocks = 0,
    next_claim_at = clock_timestamp()
WHERE id = '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000620',
    300, 2
)
\gset manifest_history_seed_claim_

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'manifest_history_seed_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000620',
    :'manifest_history_seed_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000720',
    :'manifest_history_seed_claim_result_source_a_provider_group_id'::uuid,
    :'manifest_history_seed_claim_result_source_a_provider_group_config_version'::integer,
    :'manifest_history_seed_claim_result_source_a_provider_id'::uuid,
    :'manifest_history_seed_claim_result_source_a_provider_config_version'::integer,
    :'manifest_history_seed_claim_result_source_a_endpoint_id'::uuid,
    :'manifest_history_seed_claim_result_source_a_endpoint_config_version'::integer,
    :'manifest_history_seed_claim_result_source_b_provider_group_id'::uuid,
    :'manifest_history_seed_claim_result_source_b_provider_group_config_version'::integer,
    :'manifest_history_seed_claim_result_source_b_provider_id'::uuid,
    :'manifest_history_seed_claim_result_source_b_provider_config_version'::integer,
    :'manifest_history_seed_claim_result_source_b_endpoint_id'::uuid,
    :'manifest_history_seed_claim_result_source_b_endpoint_config_version'::integer,
    :'manifest_history_seed_claim_result_expected_network_identity',
    101, 102,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('2', 48),
    (
        SELECT jsonb_agg(
            jsonb_build_object(
                'block_number', block_number::text,
                'block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000065' || repeat('b', 48)
                        ELSE
                            '0000000000000066' || repeat('c', 48)
                    END,
                'parent_block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000064' || repeat('a', 48)
                        ELSE
                            '0000000000000065' || repeat('b', 48)
                    END,
                'block_timestamp',
                    to_char(
                        timestamptz '2026-07-30 19:00:00+00' +
                            (block_number - 100) * interval '3 seconds',
                        'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
                    ),
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('a', 64)
            )
            ORDER BY block_number
        )
        FROM generate_series(101, 102) AS block_number
    ),
    '[]'::jsonb,
    110, '000000000000006e' || repeat('5', 48),
    105, '0000000000000069' || repeat('2', 48),
    (
        SELECT jsonb_agg(
            jsonb_build_object(
                'block_number', block_number::text,
                'block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000065' || repeat('b', 48)
                        ELSE
                            '0000000000000066' || repeat('c', 48)
                    END,
                'parent_block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000064' || repeat('a', 48)
                        ELSE
                            '0000000000000065' || repeat('b', 48)
                    END,
                'block_timestamp',
                    to_char(
                        timestamptz '2026-07-30 19:00:00+00' +
                            (block_number - 100) * interval '3 seconds',
                        'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
                    ),
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('b', 64)
            )
            ORDER BY block_number
        )
        FROM generate_series(101, 102) AS block_number
    ),
    '[]'::jsonb
)
\gset manifest_history_seed_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'manifest_history_seed_result_status' = 'COMMITTED'
    AND :'manifest_history_seed_result_next_block_number'::bigint = 103,
    'historical-manifest drift seed was not committed'
);

UPDATE chain.chain_scan_cursors
SET rewind_blocks = 2,
    next_claim_at = clock_timestamp()
WHERE id = '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000621',
    300, 1
)
\gset manifest_history_drift_claim_

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'manifest_history_drift_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000621',
    :'manifest_history_drift_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000721',
    :'manifest_history_drift_claim_result_source_a_provider_group_id'::uuid,
    :'manifest_history_drift_claim_result_source_a_provider_group_config_version'::integer,
    :'manifest_history_drift_claim_result_source_a_provider_id'::uuid,
    :'manifest_history_drift_claim_result_source_a_provider_config_version'::integer,
    :'manifest_history_drift_claim_result_source_a_endpoint_id'::uuid,
    :'manifest_history_drift_claim_result_source_a_endpoint_config_version'::integer,
    :'manifest_history_drift_claim_result_source_b_provider_group_id'::uuid,
    :'manifest_history_drift_claim_result_source_b_provider_group_config_version'::integer,
    :'manifest_history_drift_claim_result_source_b_provider_id'::uuid,
    :'manifest_history_drift_claim_result_source_b_provider_config_version'::integer,
    :'manifest_history_drift_claim_result_source_b_endpoint_id'::uuid,
    :'manifest_history_drift_claim_result_source_b_endpoint_config_version'::integer,
    :'manifest_history_drift_claim_result_expected_network_identity',
    101, 103,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('2', 48),
    (
        SELECT jsonb_agg(
            jsonb_build_object(
                'block_number', block_number::text,
                'block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000065' || repeat('d', 48)
                        WHEN 102 THEN
                            '0000000000000066' || repeat('c', 48)
                        ELSE
                            '0000000000000067' || repeat('e', 48)
                    END,
                'parent_block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000064' || repeat('a', 48)
                        WHEN 102 THEN
                            '0000000000000065' || repeat('d', 48)
                        ELSE
                            '0000000000000066' || repeat('c', 48)
                    END,
                'block_timestamp',
                    to_char(
                        timestamptz '2026-07-30 19:00:00+00' +
                            (block_number - 100) * interval '3 seconds',
                        'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
                    ),
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('c', 64)
            )
            ORDER BY block_number
        )
        FROM generate_series(101, 103) AS block_number
    ),
    '[]'::jsonb,
    110, '000000000000006e' || repeat('5', 48),
    105, '0000000000000069' || repeat('2', 48),
    (
        SELECT jsonb_agg(
            jsonb_build_object(
                'block_number', block_number::text,
                'block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000065' || repeat('d', 48)
                        WHEN 102 THEN
                            '0000000000000066' || repeat('c', 48)
                        ELSE
                            '0000000000000067' || repeat('e', 48)
                    END,
                'parent_block_hash',
                    CASE block_number
                        WHEN 101 THEN
                            '0000000000000064' || repeat('a', 48)
                        WHEN 102 THEN
                            '0000000000000065' || repeat('d', 48)
                        ELSE
                            '0000000000000066' || repeat('c', 48)
                    END,
                'block_timestamp',
                    to_char(
                        timestamptz '2026-07-30 19:00:00+00' +
                            (block_number - 100) * interval '3 seconds',
                        'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
                    ),
                'transaction_count', '0',
                'receipt_count', '0',
                'page_count', '1',
                'complete', true,
                'raw_response_digest_sha256', repeat('d', 64)
            )
            ORDER BY block_number
        )
        FROM generate_series(101, 103) AS block_number
    ),
    '[]'::jsonb
)
\gset manifest_history_drift_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'manifest_history_drift_result_status' = 'RECORDED_CONFLICT'
    AND :'manifest_history_drift_result_comparison_status' =
        'REORG_SUSPECTED'
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        WHERE witness.batch_id =
              '27000000-0000-7000-8000-000000000721'
          AND witness.conflict_type = 'REORG_SUSPECTED'
          AND witness.source_slot = 'A'
          AND witness.block_number = 101
          AND witness.source_a_value ->> 'reason' =
              'SOURCE_A_HISTORICAL_BLOCK_HASH_DRIFT'
    )
    AND (
        SELECT next_block_number
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = 103,
    'cross-scope historical block hash drift bypassed the reorg fence'
);

ROLLBACK;

SELECT pg_temp.assert_true(
    (
        SELECT next_block_number
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = 101
    AND NOT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches
        WHERE batch_id IN (
            '27000000-0000-7000-8000-000000000720',
            '27000000-0000-7000-8000-000000000721'
        )
    ),
    'historical-manifest drift fixture escaped its transaction'
);

-- A source-local solidified hash is immutable at a fixed height.  Its drift
-- must bypass normal replay even when A/B currently report different head
-- heights and the scanned manifests/events equal a committed comparison.
SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000604',
    300, 1
)
\gset head_claim_

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'head_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000604',
    :'head_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000705',
    :'head_claim_result_source_a_provider_group_id'::uuid,
    :'head_claim_result_source_a_provider_group_config_version'::integer,
    :'head_claim_result_source_a_provider_id'::uuid,
    :'head_claim_result_source_a_provider_config_version'::integer,
    :'head_claim_result_source_a_endpoint_id'::uuid,
    :'head_claim_result_source_a_endpoint_config_version'::integer,
    :'head_claim_result_source_b_provider_group_id'::uuid,
    :'head_claim_result_source_b_provider_group_config_version'::integer,
    :'head_claim_result_source_b_provider_id'::uuid,
    :'head_claim_result_source_b_provider_config_version'::integer,
    :'head_claim_result_source_b_endpoint_id'::uuid,
    :'head_claim_result_source_b_endpoint_config_version'::integer,
    :'head_claim_result_expected_network_identity',
    100, 101,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('f', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '1', 'receipt_count', '1',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('3', 64)
    ), jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('b', 48),
        'parent_block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('9', 64)
    )),
    jsonb_build_array(jsonb_build_object(
        'txid', repeat('4', 64), 'event_index', '0',
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'receipt_success', true,
        'transfer_topic',
            'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'token_contract_canonical',
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'from_address', 'T222222222222222222222222222222222',
        'to_address', 'T111111111111111111111111111111111',
        'from_address_canonical',
            '412222222222222222222222222222222222222222',
        'to_address_canonical',
            '411111111111111111111111111111111111111111',
        'amount_atomic', '1000000',
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    110, '000000000000006e' || repeat('5', 48),
    106, '000000000000006a' || repeat('6', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('6', 64)
    ), jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('b', 48),
        'parent_block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('8', 64)
    )),
    '[]'::jsonb
)
\gset head_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'head_conflict_result_status' = 'RECORDED_CONFLICT'
    AND :'head_conflict_result_comparison_status' = 'REORG_SUSPECTED'
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
        WHERE conflict_type = 'REORG_SUSPECTED'
          AND source_slot = 'A'
          AND source_a_value ->> 'reason' =
              'SOURCE_A_HISTORICAL_SOLIDIFIED_HASH_DRIFT'
    ) = 1
    AND (
        SELECT next_block_number
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = 101,
    'source-local solidified hash drift was swallowed as normal replay'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'head_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000604',
    :'head_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000706',
    :'head_claim_result_source_a_provider_group_id'::uuid,
    :'head_claim_result_source_a_provider_group_config_version'::integer,
    :'head_claim_result_source_a_provider_id'::uuid,
    :'head_claim_result_source_a_provider_config_version'::integer,
    :'head_claim_result_source_a_endpoint_id'::uuid,
    :'head_claim_result_source_a_endpoint_config_version'::integer,
    :'head_claim_result_source_b_provider_group_id'::uuid,
    :'head_claim_result_source_b_provider_group_config_version'::integer,
    :'head_claim_result_source_b_provider_id'::uuid,
    :'head_claim_result_source_b_provider_config_version'::integer,
    :'head_claim_result_source_b_endpoint_id'::uuid,
    :'head_claim_result_source_b_endpoint_config_version'::integer,
    :'head_claim_result_expected_network_identity',
    100, 101,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('f', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '1', 'receipt_count', '1',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('3', 64)
    ), jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('b', 48),
        'parent_block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('9', 64)
    )),
    jsonb_build_array(jsonb_build_object(
        'txid', repeat('4', 64), 'event_index', '0',
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'receipt_success', true,
        'transfer_topic',
            'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'token_contract_canonical',
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'from_address', 'T222222222222222222222222222222222',
        'to_address', 'T111111111111111111111111111111111',
        'from_address_canonical',
            '412222222222222222222222222222222222222222',
        'to_address_canonical',
            '411111111111111111111111111111111111111111',
        'amount_atomic', '1000000',
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    110, '000000000000006e' || repeat('5', 48),
    106, '000000000000006a' || repeat('6', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('6', 64)
    ), jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('b', 48),
        'parent_block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('8', 64)
    )),
    '[]'::jsonb
)
\gset replay_head_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_head_conflict_result_status' = 'REPLAYED_CONFLICT'
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
        WHERE conflict_type = 'REORG_SUSPECTED'
    ) = 1,
    'same source-local solidified conflict was amplified'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'head_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000604',
    :'head_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000709',
    :'head_claim_result_source_a_provider_group_id'::uuid,
    :'head_claim_result_source_a_provider_group_config_version'::integer,
    :'head_claim_result_source_a_provider_id'::uuid,
    :'head_claim_result_source_a_provider_config_version'::integer,
    :'head_claim_result_source_a_endpoint_id'::uuid,
    :'head_claim_result_source_a_endpoint_config_version'::integer,
    :'head_claim_result_source_b_provider_group_id'::uuid,
    :'head_claim_result_source_b_provider_group_config_version'::integer,
    :'head_claim_result_source_b_provider_id'::uuid,
    :'head_claim_result_source_b_provider_config_version'::integer,
    :'head_claim_result_source_b_endpoint_id'::uuid,
    :'head_claim_result_source_b_endpoint_config_version'::integer,
    :'head_claim_result_expected_network_identity',
    100, 100,
    110, '000000000000006e' || repeat('1', 48),
    100, '0000000000000064' || repeat('f', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '1', 'receipt_count', '1',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    jsonb_build_array(jsonb_build_object(
        'txid', repeat('4', 64), 'event_index', '0',
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'receipt_success', true,
        'transfer_topic',
            'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        'token_contract', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'token_contract_canonical',
            '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'from_address', 'T222222222222222222222222222222222',
        'to_address', 'T111111111111111111111111111111111',
        'from_address_canonical',
            '412222222222222222222222222222222222222222',
        'to_address_canonical',
            '411111111111111111111111111111111111111111',
        'amount_atomic', '1000000',
        'raw_response_digest_sha256', repeat('3', 64)
    )),
    110, '000000000000006e' || repeat('5', 48),
    100, '0000000000000064' || repeat('a', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('6', 64)
    )),
    '[]'::jsonb
)
\gset terminal_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'terminal_conflict_result_status' = 'RECORDED_CONFLICT'
    AND :'terminal_conflict_result_comparison_status' = 'REORG_SUSPECTED'
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        WHERE witness.batch_id =
              '27000000-0000-7000-8000-000000000709'
          AND witness.conflict_type = 'REORG_SUSPECTED'
          AND witness.source_slot = 'A'
          AND witness.source_a_value ->> 'reason' =
              'SOURCE_A_SOLIDIFIED_TERMINAL_MISMATCH'
    )
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
        WHERE conflict_type = 'REORG_SUSPECTED'
    ) = 2,
    'terminal manifest/solidified identity mismatch was not fenced'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'head_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000604',
    :'head_claim_result_lease_generation'::bigint,
    'NONE',
    'HEAD_NOT_READY',
    1
)
\gset head_cleanup_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'head_cleanup_result_status' = 'FAILED'
    AND :'head_cleanup_result_consecutive_failures'::integer = 0,
    'head-conflict test lease cleanup changed failure health'
);

UPDATE chain.chain_scan_cursors
SET next_claim_at = clock_timestamp()
WHERE id = '27000000-0000-7000-8000-000000000501';

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000603',
    300, 1
)
\gset claim3_

SELECT pg_temp.assert_true(
    :'claim3_result_status' = 'CLAIMED'
    AND :'claim3_result_has_committed_history'::boolean
    AND :'claim3_result_last_committed_through_block'::bigint = 100
    AND :'claim3_result_last_committed_block_hash' =
        '0000000000000064' || repeat('a', 48),
    'post-replay claim lost its authoritative committed-history baseline'
);

-- Both sources now claim the old block is empty with the same block hash.
-- Source A's immutable event set and transaction count disappeared.
SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'claim3_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000603',
    :'claim3_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000703',
    :'claim3_result_source_a_provider_group_id'::uuid,
    :'claim3_result_source_a_provider_group_config_version'::integer,
    :'claim3_result_source_a_provider_id'::uuid,
    :'claim3_result_source_a_provider_config_version'::integer,
    :'claim3_result_source_a_endpoint_id'::uuid,
    :'claim3_result_source_a_endpoint_config_version'::integer,
    :'claim3_result_source_b_provider_group_id'::uuid,
    :'claim3_result_source_b_provider_group_config_version'::integer,
    :'claim3_result_source_b_provider_id'::uuid,
    :'claim3_result_source_b_provider_config_version'::integer,
    :'claim3_result_source_b_endpoint_id'::uuid,
    :'claim3_result_source_b_endpoint_config_version'::integer,
    :'claim3_result_expected_network_identity',
    100, 100,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('7', 64)
    )),
    '[]'::jsonb,
    110, '000000000000006e' || repeat('5', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('8', 64)
    )),
    '[]'::jsonb
)
\gset conflict1_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'conflict1_result_status' = 'RECORDED_CONFLICT'
    AND :'conflict1_result_comparison_status' = 'SOURCE_DRIFT'
    AND (
        SELECT next_block_number
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = 101
    AND (SELECT count(*) FROM chain.blockchain_transactions) = 1
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
        WHERE conflict_type = 'HISTORICAL_SOURCE_DRIFT'
    ) = 1,
    'historical empty-block drift was promoted or not retained'
);

-- A new batch id carrying byte-identical comparison evidence must not create
-- another witness.
SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'claim3_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000603',
    :'claim3_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000704',
    :'claim3_result_source_a_provider_group_id'::uuid,
    :'claim3_result_source_a_provider_group_config_version'::integer,
    :'claim3_result_source_a_provider_id'::uuid,
    :'claim3_result_source_a_provider_config_version'::integer,
    :'claim3_result_source_a_endpoint_id'::uuid,
    :'claim3_result_source_a_endpoint_config_version'::integer,
    :'claim3_result_source_b_provider_group_id'::uuid,
    :'claim3_result_source_b_provider_group_config_version'::integer,
    :'claim3_result_source_b_provider_id'::uuid,
    :'claim3_result_source_b_provider_config_version'::integer,
    :'claim3_result_source_b_endpoint_id'::uuid,
    :'claim3_result_source_b_endpoint_config_version'::integer,
    :'claim3_result_expected_network_identity',
    100, 100,
    110, '000000000000006e' || repeat('1', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('7', 64)
    )), '[]'::jsonb,
    110, '000000000000006e' || repeat('5', 48),
    105, '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '100',
        'block_hash', '0000000000000064' || repeat('a', 48),
        'parent_block_hash', '0000000000000063' || repeat('9', 48),
        'block_timestamp', '2026-07-30T19:00:00.000Z',
        'transaction_count', '0', 'receipt_count', '0',
        'page_count', '1', 'complete', true,
        'raw_response_digest_sha256', repeat('8', 64)
    )), '[]'::jsonb
)
\gset replay_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'replay_conflict_result_status' = 'REPLAYED_CONFLICT'
    AND (
        SELECT count(*)
        FROM chain.chain_dual_discovery_conflict_witnesses
    ) = 3,
    'same conflict evidence under a new batch id was amplified'
);

-- A head rollback is a cursor-wide truth failure, never an endpoint-routing
-- hint.  Reject source attribution without consuming the lease, then record
-- the correctly unattributed failure as a real failure.
SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'claim3_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000603',
    :'claim3_result_lease_generation'::bigint,
    'SOURCE_A',
    'HEAD_REGRESSION',
    1
)
\gset invalid_regression_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'invalid_regression_result_status' = 'INVALID_ARGUMENT'
    AND (
        SELECT lease_owner
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = '27000000-0000-7000-8000-000000000603'::uuid,
    'source-attributed HEAD_REGRESSION was accepted or consumed the lease'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'claim3_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000603',
    :'claim3_result_lease_generation'::bigint,
    'NONE',
    'HEAD_REGRESSION',
    1
)
\gset regression_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'regression_result_status' = 'FAILED'
    AND :'regression_result_consecutive_failures'::integer = 1
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.next_block_number = 101
          AND cursor_state.lease_owner IS NULL
          AND cursor_state.lease_expires_at IS NULL
          AND cursor_state.leased_at IS NULL
          AND cursor_state.consecutive_failures = 1
          AND cursor_state.last_error_code = 'HEAD_REGRESSION'
          AND cursor_state.last_error_at IS NOT NULL
          AND cursor_state.last_failed_endpoint_id IS NULL
          AND cursor_state.last_failed_secondary_endpoint_id IS NULL
    ),
    'HEAD_REGRESSION was not retained as a non-routing real failure'
);

-- Repeat the continuity fence on an already-observed cursor with rewind=0.
-- A dual-source fork that does not extend the persisted parent hash must be
-- retained as reorg evidence and must not advance or replace the baseline.
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;

UPDATE chain.chain_scan_cursors
SET next_block_number = 101,
    rewind_blocks = 0,
    next_claim_at = clock_timestamp(),
    lease_owner = NULL,
    lease_expires_at = NULL,
    leased_at = NULL,
    consecutive_failures = 0,
    last_error_at = NULL,
    last_error_code = NULL,
    last_failed_endpoint_id = NULL,
    last_failed_secondary_endpoint_id = NULL
WHERE id = '27000000-0000-7000-8000-000000000501';

COMMIT;

CREATE TEMPORARY TABLE legacy_baseline_counts AS
SELECT
    (SELECT count(*) FROM chain.blockchain_transactions)
        AS transaction_count,
    (SELECT count(*) FROM chain.chain_finality_probe_states)
        AS probe_count;

SELECT pg_temp.assert_true(
    EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches
        WHERE cursor_id = '27000000-0000-7000-8000-000000000501'
    ),
    'post-V2 continuity fixture lost its prior observations'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.claim_tron_discovery_window_v2(
    'TRON_USDT_DUAL_RECEIPTS_V2',
    '27000000-0000-7000-8000-000000000607',
    300,
    1
)
\gset legacy_claim_

SELECT pg_temp.assert_true(
    :'legacy_claim_result_status' = 'CLAIMED'
    AND :'legacy_claim_result_cursor_id'::uuid =
        '27000000-0000-7000-8000-000000000501'::uuid
    AND :'legacy_claim_result_scan_from_block'::bigint = 101
    AND :'legacy_claim_result_scan_through_block'::bigint = 101
    AND :'legacy_claim_result_has_committed_history'::boolean
    AND :'legacy_claim_result_last_committed_through_block'::bigint = 100
    AND :'legacy_claim_result_last_committed_block_hash' =
        '0000000000000064' || repeat('a', 48),
    'rewind-zero claim did not expose its authoritative baseline'
);

SELECT *
FROM chain.commit_tron_discovery_window_v2(
    :'legacy_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000607',
    :'legacy_claim_result_lease_generation'::bigint,
    '27000000-0000-7000-8000-000000000707',
    :'legacy_claim_result_source_a_provider_group_id'::uuid,
    :'legacy_claim_result_source_a_provider_group_config_version'::integer,
    :'legacy_claim_result_source_a_provider_id'::uuid,
    :'legacy_claim_result_source_a_provider_config_version'::integer,
    :'legacy_claim_result_source_a_endpoint_id'::uuid,
    :'legacy_claim_result_source_a_endpoint_config_version'::integer,
    :'legacy_claim_result_source_b_provider_group_id'::uuid,
    :'legacy_claim_result_source_b_provider_group_config_version'::integer,
    :'legacy_claim_result_source_b_provider_id'::uuid,
    :'legacy_claim_result_source_b_provider_config_version'::integer,
    :'legacy_claim_result_source_b_endpoint_id'::uuid,
    :'legacy_claim_result_source_b_endpoint_config_version'::integer,
    :'legacy_claim_result_expected_network_identity',
    101,
    101,
    110,
    '000000000000006e' || repeat('1', 48),
    105,
    '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('a', 48),
        'parent_block_hash', '0000000000000064' || repeat('b', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0',
        'receipt_count', '0',
        'page_count', '1',
        'complete', true,
        'raw_response_digest_sha256', repeat('d', 64)
    )),
    '[]'::jsonb,
    110,
    '000000000000006e' || repeat('5', 48),
    105,
    '0000000000000069' || repeat('2', 48),
    jsonb_build_array(jsonb_build_object(
        'block_number', '101',
        'block_hash', '0000000000000065' || repeat('a', 48),
        'parent_block_hash', '0000000000000064' || repeat('b', 48),
        'block_timestamp', '2026-07-30T19:00:03.000Z',
        'transaction_count', '0',
        'receipt_count', '0',
        'page_count', '1',
        'complete', true,
        'raw_response_digest_sha256', repeat('e', 64)
    )),
    '[]'::jsonb
)
\gset legacy_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'legacy_conflict_result_status' = 'RECORDED_CONFLICT'
    AND :'legacy_conflict_result_comparison_status' = 'REORG_SUSPECTED'
    AND EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        JOIN chain.chain_dual_discovery_batches AS batch_state
          ON batch_state.batch_id = witness.batch_id
        WHERE batch_state.cursor_id =
              '27000000-0000-7000-8000-000000000501'
          AND witness.conflict_type = 'REORG_SUSPECTED'
          AND witness.block_number = 101
          AND witness.source_a_value ->> 'reason' =
              'SOURCE_A_PARENT_BASELINE_MISMATCH'
          AND witness.source_b_value ->> 'reason' =
              'SOURCE_B_PARENT_BASELINE_MISMATCH'
    )
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.next_block_number = 101
          AND cursor_state.last_batch_id =
              '27000000-0000-7000-8000-000000000701'
          AND cursor_state.last_committed_through_block = 100
          AND cursor_state.last_committed_block_hash =
              '0000000000000064' || repeat('a', 48)
    )
    AND (
        SELECT count(*) FROM chain.blockchain_transactions
    ) = (SELECT transaction_count FROM legacy_baseline_counts)
    AND (
        SELECT count(*) FROM chain.chain_finality_probe_states
    ) = (SELECT probe_count FROM legacy_baseline_counts),
    'rewind-zero parent fork advanced or replaced the DB baseline'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'legacy_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000607',
    :'legacy_claim_result_lease_generation'::bigint,
    'SOURCE_B',
    'BASELINE_HASH_MISMATCH',
    1
)
\gset invalid_baseline_failure_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'invalid_baseline_failure_result_status' = 'INVALID_ARGUMENT'
    AND (
        SELECT lease_owner
        FROM chain.chain_scan_cursors
        WHERE id = '27000000-0000-7000-8000-000000000501'
    ) = '27000000-0000-7000-8000-000000000607'::uuid,
    'source-attributed BASELINE_HASH_MISMATCH consumed the lease'
);

SET SESSION AUTHORIZATION w2cpay_watcher;
SELECT *
FROM chain.fail_tron_discovery_window_v2(
    :'legacy_claim_result_cursor_id'::uuid,
    '27000000-0000-7000-8000-000000000607',
    :'legacy_claim_result_lease_generation'::bigint,
    'NONE',
    'BASELINE_HASH_MISMATCH',
    1
)
\gset baseline_failure_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'baseline_failure_result_status' = 'FAILED'
    AND :'baseline_failure_result_consecutive_failures'::integer = 1
    AND EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.id =
              '27000000-0000-7000-8000-000000000501'
          AND cursor_state.lease_owner IS NULL
          AND cursor_state.consecutive_failures = 1
          AND cursor_state.last_error_code = 'BASELINE_HASH_MISMATCH'
          AND cursor_state.last_error_at IS NOT NULL
          AND cursor_state.last_failed_endpoint_id IS NULL
          AND cursor_state.last_failed_secondary_endpoint_id IS NULL
    ),
    'BASELINE_HASH_MISMATCH was not retained as a non-routing real failure'
);

DO $immutable_evidence$
BEGIN
    BEGIN
        UPDATE chain.chain_dual_discovery_batches
        SET comparison_status = comparison_status
        WHERE batch_id = '27000000-0000-7000-8000-000000000703';
        RAISE EXCEPTION 'dual discovery evidence was mutable';
    EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$immutable_evidence$;

SELECT 'v27 dual-source TRON discovery security tests passed' AS result;
