-- Loss-safe downgrade for independent dual-source TRON discovery.
--
-- A configured cohort, V2 transaction, accepted comparison, source
-- observation, decision, or conflict witness is security evidence.  V27 may
-- be removed only before any such configuration/evidence exists and while no
-- discovery lease is active.

BEGIN;

SET ROLE w2cpay_table_owner;

LOCK TABLE
    chain.chain_scan_cursors,
    chain.chain_discovery_cohorts,
    chain.chain_dual_discovery_batches,
    chain.chain_dual_discovery_block_observations,
    chain.chain_dual_discovery_event_observations,
    chain.chain_dual_discovery_event_decisions,
    chain.chain_dual_discovery_conflict_witnesses,
    chain.blockchain_transactions
IN ACCESS EXCLUSIVE MODE;

DO $preserve_v27_dual_discovery_evidence$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.lease_owner IS NOT NULL
           OR cursor_state.lease_expires_at IS NOT NULL
           OR cursor_state.leased_at IS NOT NULL
        LIMIT 1
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_discovery_cohorts LIMIT 1
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_dual_discovery_batches LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_block_observations
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_event_observations
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_event_decisions
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.discovery_contract_version = 2
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'refusing to remove configured or persisted V27 dual discovery evidence';
    END IF;
END
$preserve_v27_dual_discovery_evidence$;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.list_tron_discovery_targets_v2(uuid, uuid, bigint),
    chain.claim_tron_discovery_window_v2(
        varchar, uuid, integer, integer
    ),
    chain.commit_tron_discovery_window_v2(
        uuid, uuid, bigint, uuid,
        uuid, integer, uuid, integer, uuid, integer,
        uuid, integer, uuid, integer, uuid, integer,
        varchar, bigint, bigint,
        bigint, varchar, bigint, varchar, jsonb, jsonb,
        bigint, varchar, bigint, varchar, jsonb, jsonb
    ),
    chain.fail_tron_discovery_window_v2(
        uuid, uuid, bigint, varchar, varchar, integer
    ),
    chain.insert_tron_dual_source_observations_v2(
        uuid, character, uuid, integer, varchar, varchar,
        uuid, integer, uuid, integer, varchar,
        bigint, varchar, bigint, varchar,
        jsonb, jsonb, jsonb, jsonb, varchar, varchar
    ),
    chain.validate_tron_discovery_manifest_v2(
        jsonb, bigint, bigint, timestamptz
    ),
    chain.validate_tron_discovery_events_v2(
        jsonb, jsonb, bigint, bigint
    ),
    chain.compute_tron_event_set_fingerprint_v2(jsonb, bigint),
    chain.enforce_chain_discovery_cohort_update_v2(),
    chain.enforce_dual_discovery_observation_snapshot_v2(),
    chain.enforce_dual_discovery_decision_v2()
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION chain.fail_tron_discovery_window_v2(
    uuid, uuid, bigint, varchar, varchar, integer
);
DROP FUNCTION chain.claim_tron_discovery_window_v2(
    varchar, uuid, integer, integer
);
DROP FUNCTION chain.commit_tron_discovery_window_v2(
    uuid, uuid, bigint, uuid,
    uuid, integer, uuid, integer, uuid, integer,
    uuid, integer, uuid, integer, uuid, integer,
    varchar, bigint, bigint,
    bigint, varchar, bigint, varchar, jsonb, jsonb,
    bigint, varchar, bigint, varchar, jsonb, jsonb
);
DROP FUNCTION chain.insert_tron_dual_source_observations_v2(
    uuid, character, uuid, integer, varchar, varchar,
    uuid, integer, uuid, integer, varchar,
    bigint, varchar, bigint, varchar,
    jsonb, jsonb, jsonb, jsonb, varchar, varchar
);
DROP FUNCTION chain.list_tron_discovery_targets_v2(uuid, uuid, bigint);
DROP FUNCTION chain.validate_tron_discovery_events_v2(
    jsonb, jsonb, bigint, bigint
);
DROP FUNCTION chain.validate_tron_discovery_manifest_v2(
    jsonb, bigint, bigint, timestamptz
);
DROP FUNCTION chain.compute_tron_event_set_fingerprint_v2(jsonb, bigint);

DROP TABLE chain.chain_dual_discovery_conflict_witnesses;
DROP TABLE chain.chain_dual_discovery_event_decisions;
DROP TABLE chain.chain_dual_discovery_event_observations;
DROP TABLE chain.chain_dual_discovery_block_observations;
DROP TABLE chain.chain_dual_discovery_batches;

DROP FUNCTION chain.enforce_dual_discovery_decision_v2();
DROP FUNCTION chain.enforce_dual_discovery_observation_snapshot_v2();

ALTER TABLE chain.chain_scan_cursors
    DROP CONSTRAINT ck_chain_scan_cursor_cohort_config,
    DROP CONSTRAINT ck_chain_scan_cursor_lease,
    DROP CONSTRAINT ck_chain_scan_cursor_last_commit,
    DROP CONSTRAINT ck_chain_scan_cursor_scanner,
    DROP CONSTRAINT fk_chain_scan_cursor_secondary_endpoint,
    DROP CONSTRAINT fk_chain_scan_cursor_secondary_provider;

UPDATE chain.chain_scan_cursors
SET scanner_name = 'TRON_USDT_RECEIPTS_V1',
    version = version + 1,
    updated_at = clock_timestamp()
WHERE scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2';

ALTER TABLE chain.chain_scan_cursors
    DROP COLUMN last_failed_secondary_endpoint_id,
    DROP COLUMN leased_independence_valid_until,
    DROP COLUMN leased_independence_checked_at,
    DROP COLUMN leased_independence_evidence_sha256,
    DROP COLUMN leased_discovery_cohort_config_version,
    DROP COLUMN leased_discovery_cohort_id,
    DROP COLUMN discovery_cohort_config_version,
    DROP COLUMN discovery_cohort_id,
    DROP COLUMN leased_secondary_endpoint_config_version,
    DROP COLUMN leased_secondary_endpoint_id,
    DROP COLUMN leased_secondary_provider_config_version,
    DROP COLUMN leased_secondary_provider_id,
    DROP COLUMN leased_secondary_provider_group_config_version,
    DROP COLUMN leased_secondary_provider_group_id;

DROP TABLE chain.chain_discovery_cohorts;
DROP FUNCTION chain.enforce_chain_discovery_cohort_update_v2();

ALTER TABLE chain.chain_scan_cursors
    ADD CONSTRAINT ck_chain_scan_cursor_scanner CHECK (
        scanner_name = 'TRON_USDT_RECEIPTS_V1'
    ),
    ADD CONSTRAINT ck_chain_scan_cursor_lease CHECK (
        (
            lease_owner IS NULL
            AND lease_expires_at IS NULL
            AND leased_at IS NULL
            AND leased_scan_from_block IS NULL
            AND leased_scan_through_block IS NULL
            AND leased_provider_group_id IS NULL
            AND leased_provider_group_config_version IS NULL
            AND leased_provider_id IS NULL
            AND leased_provider_config_version IS NULL
            AND leased_endpoint_id IS NULL
            AND leased_endpoint_config_version IS NULL
            AND leased_target_count IS NULL
            AND leased_target_fingerprint_sha256 IS NULL
        )
        OR (
            lease_owner IS NOT NULL
            AND lease_owner <>
                '00000000-0000-0000-0000-000000000000'::uuid
            AND lease_expires_at IS NOT NULL
            AND leased_at IS NOT NULL
            AND lease_expires_at > leased_at
            AND leased_scan_from_block IS NOT NULL
            AND leased_scan_through_block IS NOT NULL
            AND leased_scan_from_block >= start_block_number
            AND leased_scan_through_block >= leased_scan_from_block
            AND leased_provider_group_id IS NOT NULL
            AND leased_provider_group_config_version >= 1
            AND leased_provider_id IS NOT NULL
            AND leased_provider_config_version >= 1
            AND leased_endpoint_id IS NOT NULL
            AND leased_endpoint_config_version >= 1
            AND leased_target_count >= 0
            AND octet_length(
                leased_target_fingerprint_sha256
            ) = 32
        )
    ),
    ADD CONSTRAINT ck_chain_scan_cursor_last_commit CHECK (
        (
            last_batch_id IS NULL
            AND last_batch_fingerprint_sha256 IS NULL
            AND last_committed_from_block IS NULL
            AND last_committed_through_block IS NULL
            AND last_committed_block_hash IS NULL
            AND last_provider_latest_block IS NULL
            AND last_provider_solidified_block IS NULL
            AND last_event_count IS NULL
            AND last_success_at IS NULL
        )
        OR (
            last_batch_id IS NOT NULL
            AND octet_length(last_batch_fingerprint_sha256) = 32
            AND last_committed_from_block >= start_block_number
            AND last_committed_through_block >=
                last_committed_from_block
            AND last_committed_block_hash ~ '^[0-9a-f]{64}$'
            AND last_provider_latest_block >=
                last_committed_through_block
            AND last_provider_solidified_block BETWEEN
                0 AND last_provider_latest_block
            AND last_event_count BETWEEN 0 AND 10000
            AND last_success_at IS NOT NULL
        )
    );

ALTER TABLE chain.blockchain_transactions
    DROP CONSTRAINT ck_blockchain_transaction_discovery_v2,
    ADD CONSTRAINT ck_blockchain_transaction_discovery_v1 CHECK (
        (
            discovery_contract_version IS NULL
            AND discovery_provider_group_id IS NULL
            AND discovery_provider_group_config_version IS NULL
            AND discovery_provider_id IS NULL
            AND discovery_provider_config_version IS NULL
            AND discovery_endpoint_id IS NULL
            AND discovery_endpoint_config_version IS NULL
            AND discovery_event_fingerprint_sha256 IS NULL
            AND raw_response_digest_sha256 IS NULL
            AND last_seen_at IS NULL
        )
        OR (
            discovery_contract_version = 1
            AND discovery_provider_group_id IS NOT NULL
            AND discovery_provider_group_config_version >= 1
            AND discovery_provider_id IS NOT NULL
            AND discovery_provider_config_version >= 1
            AND discovery_endpoint_id IS NOT NULL
            AND discovery_endpoint_config_version >= 1
            AND octet_length(
                discovery_event_fingerprint_sha256
            ) = 32
            AND octet_length(raw_response_digest_sha256) = 32
            AND last_seen_at IS NOT NULL
            AND last_seen_at >= first_seen_at
        )
    );

GRANT EXECUTE ON FUNCTION
    chain.list_tron_discovery_targets_v1(uuid),
    chain.claim_tron_discovery_window_v1(
        varchar, uuid, integer, integer
    ),
    chain.commit_tron_discovery_window_v1(
        uuid, uuid, bigint, uuid,
        uuid, integer, uuid, integer, uuid, integer,
        varchar, bigint, bigint, bigint, bigint, jsonb, jsonb
    ),
    chain.fail_tron_discovery_window_v1(
        uuid, uuid, bigint, varchar, integer
    )
TO w2cpay_watcher;

RESET ROLE;

COMMIT;
