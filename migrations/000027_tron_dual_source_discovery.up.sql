-- Independent dual-source TRON USDT discovery boundary.
--
-- V2 requires two independently operated discovery sources to observe the
-- same complete solidified block window.  Equal headers with unequal event
-- sets are accepted as a disputed union; contradictory headers or immutable
-- facts are retained as bounded conflict evidence and never promoted to a
-- transaction.  This migration deliberately does not match invoices, create
-- allocations, change payment state, or write an outbox event.

BEGIN;

SET ROLE w2cpay_table_owner;

LOCK TABLE chain.chain_scan_cursors IN ACCESS EXCLUSIVE MODE;

DO $assert_v1_cursor_upgrade_safe$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        WHERE cursor_state.scanner_name <> 'TRON_USDT_RECEIPTS_V1'
           OR cursor_state.lease_owner IS NOT NULL
           OR cursor_state.lease_expires_at IS NOT NULL
           OR cursor_state.leased_at IS NOT NULL
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'v27 requires only idle TRON_USDT_RECEIPTS_V1 cursors';
    END IF;
END
$assert_v1_cursor_upgrade_safe$;

CREATE TABLE chain.chain_discovery_cohorts (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id)
        ON DELETE RESTRICT,
    scanner_name varchar(64) NOT NULL,
    source_a_provider_group_id uuid NOT NULL
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    source_a_provider_group_config_version integer NOT NULL,
    source_b_provider_group_id uuid NOT NULL
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    source_b_provider_group_config_version integer NOT NULL,
    independence_evidence_sha256 bytea NOT NULL,
    independence_checked_at timestamptz NOT NULL,
    independence_valid_until timestamptz NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_chain_discovery_cohort_asset_scanner UNIQUE (
        chain_asset_id,
        scanner_name
    ),
    CONSTRAINT ck_chain_discovery_cohort_scanner CHECK (
        scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2'
    ),
    CONSTRAINT ck_chain_discovery_cohort_groups CHECK (
        source_a_provider_group_id < source_b_provider_group_id
        AND source_a_provider_group_config_version >= 1
        AND source_b_provider_group_config_version >= 1
    ),
    CONSTRAINT ck_chain_discovery_cohort_independence CHECK (
        octet_length(independence_evidence_sha256) = 32
        AND independence_evidence_sha256 <>
            decode(repeat('00', 32), 'hex')
        AND independence_checked_at >
            '1970-01-01 00:00:00+00'::timestamptz
        AND independence_valid_until > independence_checked_at
        AND independence_valid_until <=
            independence_checked_at + interval '180 days'
    ),
    CONSTRAINT ck_chain_discovery_cohort_status CHECK (
        (
            status = 'ACTIVE'
            AND status_reason_code IS NULL
        )
        OR (
            status IN ('DISABLED', 'QUARANTINED')
            AND status_reason_code IS NOT NULL
            AND status_reason_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_chain_discovery_cohort_version CHECK (
        config_version >= 1
    )
);

ALTER TABLE chain.chain_scan_cursors
    DROP CONSTRAINT ck_chain_scan_cursor_scanner,
    DROP CONSTRAINT ck_chain_scan_cursor_lease,
    ADD COLUMN leased_secondary_provider_group_id uuid
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    ADD COLUMN leased_secondary_provider_group_config_version integer,
    ADD COLUMN leased_secondary_provider_id uuid,
    ADD COLUMN leased_secondary_provider_config_version integer,
    ADD COLUMN leased_secondary_endpoint_id uuid,
    ADD COLUMN leased_secondary_endpoint_config_version integer,
    ADD COLUMN discovery_cohort_id uuid
        REFERENCES chain.chain_discovery_cohorts(id)
        ON DELETE RESTRICT,
    ADD COLUMN discovery_cohort_config_version integer,
    ADD COLUMN leased_discovery_cohort_id uuid
        REFERENCES chain.chain_discovery_cohorts(id)
        ON DELETE RESTRICT,
    ADD COLUMN leased_discovery_cohort_config_version integer,
    ADD COLUMN leased_independence_evidence_sha256 bytea,
    ADD COLUMN leased_independence_checked_at timestamptz,
    ADD COLUMN leased_independence_valid_until timestamptz,
    ADD COLUMN last_failed_secondary_endpoint_id uuid
        REFERENCES chain.chain_provider_endpoints(id)
        ON DELETE RESTRICT;

ALTER TABLE chain.chain_scan_cursors
    ADD CONSTRAINT fk_chain_scan_cursor_secondary_provider
        FOREIGN KEY (
            leased_secondary_provider_id,
            leased_secondary_provider_group_id
        )
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    ADD CONSTRAINT fk_chain_scan_cursor_secondary_endpoint
        FOREIGN KEY (
            leased_secondary_endpoint_id,
            leased_secondary_provider_id
        )
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT;

UPDATE chain.chain_scan_cursors
SET scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2',
    version = version + 1,
    updated_at = clock_timestamp()
WHERE scanner_name = 'TRON_USDT_RECEIPTS_V1';

ALTER TABLE chain.chain_scan_cursors
    ADD CONSTRAINT ck_chain_scan_cursor_scanner CHECK (
        scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2'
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
            AND leased_secondary_provider_group_id IS NULL
            AND leased_secondary_provider_group_config_version IS NULL
            AND leased_secondary_provider_id IS NULL
            AND leased_secondary_provider_config_version IS NULL
            AND leased_secondary_endpoint_id IS NULL
            AND leased_secondary_endpoint_config_version IS NULL
            AND leased_discovery_cohort_id IS NULL
            AND leased_discovery_cohort_config_version IS NULL
            AND leased_independence_evidence_sha256 IS NULL
            AND leased_independence_checked_at IS NULL
            AND leased_independence_valid_until IS NULL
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
            AND leased_secondary_provider_group_id IS NOT NULL
            AND leased_secondary_provider_group_config_version >= 1
            AND leased_secondary_provider_id IS NOT NULL
            AND leased_secondary_provider_config_version >= 1
            AND leased_secondary_endpoint_id IS NOT NULL
            AND leased_secondary_endpoint_config_version >= 1
            AND discovery_cohort_id IS NOT NULL
            AND discovery_cohort_config_version >= 1
            AND leased_discovery_cohort_id =
                discovery_cohort_id
            AND leased_discovery_cohort_config_version =
                discovery_cohort_config_version
            AND octet_length(
                leased_independence_evidence_sha256
            ) = 32
            AND leased_independence_checked_at IS NOT NULL
            AND leased_independence_valid_until >=
                lease_expires_at
            AND leased_provider_group_id <>
                leased_secondary_provider_group_id
            AND leased_provider_id <> leased_secondary_provider_id
            AND leased_endpoint_id <> leased_secondary_endpoint_id
            AND leased_target_count >= 0
            AND octet_length(
                leased_target_fingerprint_sha256
            ) = 32
        )
    );

-- Make the persisted committed-history baseline self-authenticating for TRON:
-- the first eight bytes of a block hash encode its block height.  The claim
-- contract can therefore distinguish an initial cursor from an established
-- history and hand the Watcher a height-bound rollback fence.
ALTER TABLE chain.chain_scan_cursors
    DROP CONSTRAINT ck_chain_scan_cursor_last_commit,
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
            AND last_batch_fingerprint_sha256 IS NOT NULL
            AND octet_length(last_batch_fingerprint_sha256) = 32
            AND last_committed_from_block IS NOT NULL
            AND last_committed_through_block IS NOT NULL
            AND last_committed_block_hash IS NOT NULL
            AND last_provider_latest_block IS NOT NULL
            AND last_provider_solidified_block IS NOT NULL
            AND last_event_count IS NOT NULL
            AND last_success_at IS NOT NULL
            AND last_committed_from_block >= start_block_number
            AND last_committed_through_block >=
                last_committed_from_block
            AND last_committed_through_block < next_block_number
            AND last_committed_block_hash ~ '^[0-9a-f]{64}$'
            AND substring(
                    decode(last_committed_block_hash, 'hex')
                    FROM 1 FOR 8
                ) = int8send(last_committed_through_block)
            AND last_provider_latest_block >=
                last_committed_through_block
            AND last_provider_solidified_block BETWEEN
                0 AND last_provider_latest_block
            AND last_provider_solidified_block >=
                last_committed_through_block
            AND last_event_count BETWEEN 0 AND 10000
        )
    );

-- A V2-created transaction keeps a representative first-source provenance in
-- the legacy columns.  The complete immutable per-source evidence is stored
-- in the V2 observation tables below.  Existing V1 provenance is never
-- rewritten when V2 observes the same fact.
ALTER TABLE chain.blockchain_transactions
    DROP CONSTRAINT ck_blockchain_transaction_discovery_v1,
    ADD CONSTRAINT ck_blockchain_transaction_discovery_v2 CHECK (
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
            discovery_contract_version IN (1, 2)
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

CREATE TABLE chain.chain_dual_discovery_batches (
    batch_id uuid PRIMARY KEY,
    cursor_id uuid NOT NULL
        REFERENCES chain.chain_scan_cursors(id)
        ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id)
        ON DELETE RESTRICT,
    lease_generation bigint NOT NULL,
    discovery_cohort_id uuid NOT NULL
        REFERENCES chain.chain_discovery_cohorts(id)
        ON DELETE RESTRICT,
    discovery_cohort_config_version integer NOT NULL,
    independence_evidence_sha256 bytea NOT NULL,
    independence_checked_at timestamptz NOT NULL,
    independence_valid_until timestamptz NOT NULL,
    network_identity varchar(128) NOT NULL,
    scan_from_block bigint NOT NULL,
    scan_through_block bigint NOT NULL,
    manifest_block_count integer NOT NULL,
    source_a_provider_group_id uuid NOT NULL,
    source_a_provider_group_config_version integer NOT NULL,
    source_a_operator_key_snapshot varchar(80) NOT NULL,
    source_a_trust_domain_snapshot varchar(120) NOT NULL,
    source_a_provider_id uuid NOT NULL,
    source_a_provider_config_version integer NOT NULL,
    source_a_endpoint_id uuid NOT NULL,
    source_a_endpoint_config_version integer NOT NULL,
    source_a_endpoint_authority_snapshot varchar(260) NOT NULL,
    source_a_latest_block bigint NOT NULL,
    source_a_latest_block_hash char(64) NOT NULL,
    source_a_solidified_block bigint NOT NULL,
    source_a_solidified_block_hash char(64) NOT NULL,
    source_a_event_count integer NOT NULL,
    source_a_observation_fingerprint_sha256 bytea NOT NULL,
    source_b_provider_group_id uuid NOT NULL,
    source_b_provider_group_config_version integer NOT NULL,
    source_b_operator_key_snapshot varchar(80) NOT NULL,
    source_b_trust_domain_snapshot varchar(120) NOT NULL,
    source_b_provider_id uuid NOT NULL,
    source_b_provider_config_version integer NOT NULL,
    source_b_endpoint_id uuid NOT NULL,
    source_b_endpoint_config_version integer NOT NULL,
    source_b_endpoint_authority_snapshot varchar(260) NOT NULL,
    source_b_latest_block bigint NOT NULL,
    source_b_latest_block_hash char(64) NOT NULL,
    source_b_solidified_block bigint NOT NULL,
    source_b_solidified_block_hash char(64) NOT NULL,
    source_b_event_count integer NOT NULL,
    source_b_observation_fingerprint_sha256 bytea NOT NULL,
    union_event_count integer NOT NULL,
    shared_event_count integer NOT NULL,
    source_a_only_event_count integer NOT NULL,
    source_b_only_event_count integer NOT NULL,
    diverged_block_count integer NOT NULL,
    inserted_transaction_count integer NOT NULL,
    replayed_transaction_count integer NOT NULL,
    initialized_probe_count integer NOT NULL,
    outcome_status varchar(24) NOT NULL,
    comparison_status varchar(24) NOT NULL,
    committed_next_block_number bigint,
    replay_scope_fingerprint_sha256 bytea NOT NULL,
    comparison_fingerprint_sha256 bytea NOT NULL,
    batch_fingerprint_sha256 bytea NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_dual_batch_source_a_provider
        FOREIGN KEY (
            source_a_provider_id,
            source_a_provider_group_id
        )
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_dual_batch_source_a_endpoint
        FOREIGN KEY (
            source_a_endpoint_id,
            source_a_provider_id
        )
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_dual_batch_source_b_provider
        FOREIGN KEY (
            source_b_provider_id,
            source_b_provider_group_id
        )
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_dual_batch_source_b_endpoint
        FOREIGN KEY (
            source_b_endpoint_id,
            source_b_provider_id
        )
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_dual_batch_independence CHECK (
        source_a_provider_group_id < source_b_provider_group_id
        AND source_a_provider_id <> source_b_provider_id
        AND source_a_endpoint_id <> source_b_endpoint_id
        AND source_a_operator_key_snapshot <>
            source_b_operator_key_snapshot
        AND source_a_trust_domain_snapshot <>
            source_b_trust_domain_snapshot
        AND source_a_endpoint_authority_snapshot <>
            source_b_endpoint_authority_snapshot
    ),
    CONSTRAINT ck_dual_batch_versions CHECK (
        lease_generation >= 1
        AND discovery_cohort_config_version >= 1
        AND source_a_provider_group_config_version >= 1
        AND source_a_provider_config_version >= 1
        AND source_a_endpoint_config_version >= 1
        AND source_b_provider_group_config_version >= 1
        AND source_b_provider_config_version >= 1
        AND source_b_endpoint_config_version >= 1
    ),
    CONSTRAINT ck_dual_batch_identity CHECK (
        network_identity =
            'TRON/mainnet#7000000/' ||
            '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
        AND source_a_operator_key_snapshot =
            lower(btrim(source_a_operator_key_snapshot))
        AND source_b_operator_key_snapshot =
            lower(btrim(source_b_operator_key_snapshot))
        AND source_a_trust_domain_snapshot =
            lower(btrim(source_a_trust_domain_snapshot))
        AND source_b_trust_domain_snapshot =
            lower(btrim(source_b_trust_domain_snapshot))
        AND source_a_endpoint_authority_snapshot =
            lower(btrim(source_a_endpoint_authority_snapshot))
        AND source_b_endpoint_authority_snapshot =
            lower(btrim(source_b_endpoint_authority_snapshot))
        AND octet_length(independence_evidence_sha256) = 32
        AND independence_evidence_sha256 <>
            decode(repeat('00', 32), 'hex')
        AND independence_valid_until > independence_checked_at
        AND recorded_at <= independence_valid_until
    ),
    CONSTRAINT ck_dual_batch_range CHECK (
        scan_from_block >= 1
        AND scan_through_block >= scan_from_block
        AND manifest_block_count =
            scan_through_block - scan_from_block + 1
        AND manifest_block_count BETWEEN 1 AND 1000
        AND source_a_latest_block >= scan_through_block
        AND source_a_solidified_block BETWEEN
            scan_through_block AND source_a_latest_block
        AND source_a_latest_block_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(source_a_latest_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(source_a_latest_block)
        AND source_a_solidified_block_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(source_a_solidified_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(source_a_solidified_block)
        AND source_b_latest_block >= scan_through_block
        AND source_b_solidified_block BETWEEN
            scan_through_block AND source_b_latest_block
        AND source_b_latest_block_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(source_b_latest_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(source_b_latest_block)
        AND source_b_solidified_block_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(source_b_solidified_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(source_b_solidified_block)
    ),
    CONSTRAINT ck_dual_batch_counts CHECK (
        source_a_event_count BETWEEN 0 AND 10000
        AND source_b_event_count BETWEEN 0 AND 10000
        AND union_event_count BETWEEN 0 AND 20000
        AND shared_event_count BETWEEN
            0 AND least(source_a_event_count, source_b_event_count)
        AND source_a_only_event_count =
            source_a_event_count - shared_event_count
        AND source_b_only_event_count =
            source_b_event_count - shared_event_count
        AND union_event_count =
            shared_event_count +
            source_a_only_event_count +
            source_b_only_event_count
        AND diverged_block_count BETWEEN 0 AND manifest_block_count
        AND inserted_transaction_count BETWEEN
            0 AND union_event_count
        AND replayed_transaction_count BETWEEN
            0 AND union_event_count
        AND initialized_probe_count BETWEEN 0 AND 1000000
    ),
    CONSTRAINT ck_dual_batch_outcome CHECK (
        (
            outcome_status = 'COMMITTED'
            AND comparison_status IN ('AGREED', 'DISPUTED')
            AND (
                (comparison_status = 'AGREED'
                 AND source_a_only_event_count = 0
                 AND source_b_only_event_count = 0
                 AND diverged_block_count = 0)
                OR
                (comparison_status = 'DISPUTED'
                 AND source_a_only_event_count +
                     source_b_only_event_count +
                     diverged_block_count > 0)
            )
            AND inserted_transaction_count +
                replayed_transaction_count = union_event_count
            AND committed_next_block_number IS NOT NULL
            AND committed_next_block_number >=
                scan_through_block + 1
        )
        OR (
            outcome_status = 'RECORDED_CONFLICT'
            AND comparison_status IN (
                'HEADER_CONFLICT',
                'EVENT_CONFLICT',
                'SOURCE_DRIFT',
                'REORG_SUSPECTED',
                'TRANSACTION_CONFLICT'
            )
            AND inserted_transaction_count = 0
            AND replayed_transaction_count = 0
            AND initialized_probe_count = 0
            AND committed_next_block_number IS NULL
        )
    ),
    CONSTRAINT ck_dual_batch_fingerprints CHECK (
        octet_length(
            source_a_observation_fingerprint_sha256
        ) = 32
        AND octet_length(
            source_b_observation_fingerprint_sha256
        ) = 32
        AND octet_length(replay_scope_fingerprint_sha256) = 32
        AND octet_length(comparison_fingerprint_sha256) = 32
        AND octet_length(batch_fingerprint_sha256) = 32
    )
);

CREATE UNIQUE INDEX uq_dual_discovery_conflict_comparison
    ON chain.chain_dual_discovery_batches (
        comparison_fingerprint_sha256
    )
    WHERE outcome_status = 'RECORDED_CONFLICT';

CREATE UNIQUE INDEX uq_dual_discovery_committed_scope
    ON chain.chain_dual_discovery_batches (
        replay_scope_fingerprint_sha256
    )
    WHERE outcome_status = 'COMMITTED';

CREATE UNIQUE INDEX uq_dual_discovery_committed_comparison
    ON chain.chain_dual_discovery_batches (
        comparison_fingerprint_sha256
    )
    WHERE outcome_status = 'COMMITTED';

CREATE INDEX ix_dual_discovery_committed_source_a_solidified
    ON chain.chain_dual_discovery_batches (
        source_a_solidified_block,
        source_a_solidified_block_hash
    )
    WHERE outcome_status = 'COMMITTED';

CREATE INDEX ix_dual_discovery_committed_source_b_solidified
    ON chain.chain_dual_discovery_batches (
        source_b_solidified_block,
        source_b_solidified_block_hash
    )
    WHERE outcome_status = 'COMMITTED';

CREATE INDEX ix_dual_discovery_conflict_scope
    ON chain.chain_dual_discovery_batches (
        cursor_id,
        scan_from_block,
        scan_through_block,
        source_a_provider_group_id,
        source_b_provider_group_id,
        recorded_at DESC
    )
    WHERE outcome_status = 'RECORDED_CONFLICT';

CREATE TABLE chain.chain_dual_discovery_block_observations (
    batch_id uuid NOT NULL
        REFERENCES chain.chain_dual_discovery_batches(batch_id)
        ON DELETE RESTRICT,
    source_slot char(1) NOT NULL,
    provider_group_id uuid NOT NULL,
    provider_group_config_version integer NOT NULL,
    operator_key_snapshot varchar(80) NOT NULL,
    trust_domain_snapshot varchar(120) NOT NULL,
    provider_id uuid NOT NULL,
    provider_config_version integer NOT NULL,
    endpoint_id uuid NOT NULL,
    endpoint_config_version integer NOT NULL,
    endpoint_authority_snapshot varchar(260) NOT NULL,
    provider_latest_block bigint NOT NULL,
    provider_latest_block_hash char(64) NOT NULL,
    provider_solidified_block bigint NOT NULL,
    provider_solidified_block_hash char(64) NOT NULL,
    block_number bigint NOT NULL,
    block_hash char(64) NOT NULL,
    parent_block_hash char(64) NOT NULL,
    block_timestamp timestamptz NOT NULL,
    transaction_count integer NOT NULL,
    receipt_count integer NOT NULL,
    page_count integer NOT NULL,
    complete boolean NOT NULL,
    event_set_fingerprint_sha256 bytea NOT NULL,
    comparison_status varchar(24) NOT NULL,
    raw_response_digest_sha256 bytea NOT NULL,
    observation_fingerprint_sha256 bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (batch_id, source_slot, block_number),
    CONSTRAINT fk_dual_block_observation_provider
        FOREIGN KEY (provider_id, provider_group_id)
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_dual_block_observation_endpoint
        FOREIGN KEY (endpoint_id, provider_id)
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_dual_block_observation_source CHECK (
        source_slot IN ('A', 'B')
        AND provider_group_config_version >= 1
        AND provider_config_version >= 1
        AND endpoint_config_version >= 1
    ),
    CONSTRAINT ck_dual_block_observation_values CHECK (
        block_number >= 1
        AND block_hash ~ '^[0-9a-f]{64}$'
        AND parent_block_hash ~ '^[0-9a-f]{64}$'
        AND transaction_count BETWEEN 0 AND 1000000
        AND receipt_count = transaction_count
        AND page_count BETWEEN 1 AND 1000000
        AND complete
        AND provider_latest_block >= provider_solidified_block
        AND provider_solidified_block >= block_number
        AND provider_latest_block_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(provider_latest_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(provider_latest_block)
        AND provider_solidified_block_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(provider_solidified_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(provider_solidified_block)
        AND substring(
                decode(block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(block_number)
        AND substring(
                decode(parent_block_hash, 'hex')
                FROM 1 FOR 8
            ) = int8send(block_number - 1)
        AND comparison_status IN (
            'AGREED',
            'DIVERGED',
            'HEADER_CONFLICT',
            'EVENT_CONFLICT',
            'SOURCE_DRIFT',
            'REORG_SUSPECTED',
            'TRANSACTION_CONFLICT'
        )
        AND octet_length(event_set_fingerprint_sha256) = 32
        AND octet_length(raw_response_digest_sha256) = 32
        AND octet_length(observation_fingerprint_sha256) = 32
    )
);

CREATE INDEX ix_dual_block_observation_height
    ON chain.chain_dual_discovery_block_observations (
        block_number,
        block_hash,
        source_slot
    );

ALTER TABLE chain.chain_dual_discovery_block_observations
    ADD CONSTRAINT uq_dual_block_observation_event_parent
        UNIQUE (
            batch_id,
            source_slot,
            block_number,
            block_hash,
            block_timestamp
        );

CREATE TABLE chain.chain_dual_discovery_event_observations (
    batch_id uuid NOT NULL
        REFERENCES chain.chain_dual_discovery_batches(batch_id)
        ON DELETE RESTRICT,
    source_slot char(1) NOT NULL,
    blockchain_transaction_id uuid
        REFERENCES chain.blockchain_transactions(id)
        ON DELETE RESTRICT,
    provider_group_id uuid NOT NULL,
    provider_group_config_version integer NOT NULL,
    operator_key_snapshot varchar(80) NOT NULL,
    trust_domain_snapshot varchar(120) NOT NULL,
    provider_id uuid NOT NULL,
    provider_config_version integer NOT NULL,
    endpoint_id uuid NOT NULL,
    endpoint_config_version integer NOT NULL,
    endpoint_authority_snapshot varchar(260) NOT NULL,
    txid char(64) NOT NULL,
    event_index integer NOT NULL,
    block_number bigint NOT NULL,
    block_hash char(64) NOT NULL,
    block_timestamp timestamptz NOT NULL,
    token_contract varchar(96) NOT NULL,
    token_contract_canonical bytea NOT NULL,
    from_address varchar(96) NOT NULL,
    to_address varchar(96) NOT NULL,
    from_address_canonical bytea NOT NULL,
    to_address_canonical bytea NOT NULL,
    amount_atomic numeric(78,0) NOT NULL,
    raw_response_digest_sha256 bytea NOT NULL,
    fact_fingerprint_sha256 bytea NOT NULL,
    observation_fingerprint_sha256 bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (batch_id, source_slot, txid, event_index),
    CONSTRAINT fk_dual_event_observation_provider
        FOREIGN KEY (provider_id, provider_group_id)
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_dual_event_observation_endpoint
        FOREIGN KEY (endpoint_id, provider_id)
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_dual_event_observation_block
        FOREIGN KEY (
            batch_id,
            source_slot,
            block_number,
            block_hash,
            block_timestamp
        )
        REFERENCES chain.chain_dual_discovery_block_observations (
            batch_id,
            source_slot,
            block_number,
            block_hash,
            block_timestamp
        )
        ON DELETE RESTRICT,
    CONSTRAINT ck_dual_event_observation_source CHECK (
        source_slot IN ('A', 'B')
        AND provider_group_config_version >= 1
        AND provider_config_version >= 1
        AND endpoint_config_version >= 1
    ),
    CONSTRAINT ck_dual_event_observation_fact CHECK (
        txid ~ '^[0-9a-f]{64}$'
        AND event_index >= 0
        AND block_number >= 1
        AND block_hash ~ '^[0-9a-f]{64}$'
        AND token_contract =
            'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
        AND token_contract_canonical =
            decode(
                '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                'hex'
            )
        AND octet_length(from_address_canonical) = 21
        AND octet_length(to_address_canonical) = 21
        AND amount_atomic > 0
        AND octet_length(raw_response_digest_sha256) = 32
        AND octet_length(fact_fingerprint_sha256) = 32
        AND octet_length(observation_fingerprint_sha256) = 32
    )
);

CREATE INDEX ix_dual_event_observation_event
    ON chain.chain_dual_discovery_event_observations (
        txid,
        event_index,
        source_slot,
        created_at DESC
);

CREATE INDEX ix_dual_block_observation_height_hash
    ON chain.chain_dual_discovery_block_observations (
        block_number,
        block_hash,
        batch_id
    );

CREATE TABLE chain.chain_dual_discovery_event_decisions (
    batch_id uuid NOT NULL
        REFERENCES chain.chain_dual_discovery_batches(batch_id)
        ON DELETE RESTRICT,
    blockchain_transaction_id uuid NOT NULL
        REFERENCES chain.blockchain_transactions(id)
        ON DELETE RESTRICT,
    txid char(64) NOT NULL,
    event_index integer NOT NULL,
    observation_status varchar(24) NOT NULL,
    source_a_observation_fingerprint_sha256 bytea,
    source_b_observation_fingerprint_sha256 bytea,
    fact_fingerprint_sha256 bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (batch_id, txid, event_index),
    CONSTRAINT ck_dual_event_decision_status CHECK (
        (
            observation_status = 'SHARED'
            AND source_a_observation_fingerprint_sha256 IS NOT NULL
            AND source_b_observation_fingerprint_sha256 IS NOT NULL
        )
        OR (
            observation_status = 'SOURCE_A_ONLY'
            AND source_a_observation_fingerprint_sha256 IS NOT NULL
            AND source_b_observation_fingerprint_sha256 IS NULL
        )
        OR (
            observation_status = 'SOURCE_B_ONLY'
            AND source_a_observation_fingerprint_sha256 IS NULL
            AND source_b_observation_fingerprint_sha256 IS NOT NULL
        )
    ),
    CONSTRAINT ck_dual_event_decision_fingerprints CHECK (
        (
            source_a_observation_fingerprint_sha256 IS NULL
            OR octet_length(
                source_a_observation_fingerprint_sha256
            ) = 32
        )
        AND (
            source_b_observation_fingerprint_sha256 IS NULL
            OR octet_length(
                source_b_observation_fingerprint_sha256
            ) = 32
        )
        AND octet_length(fact_fingerprint_sha256) = 32
    )
);

CREATE TABLE chain.chain_dual_discovery_conflict_witnesses (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    batch_id uuid NOT NULL UNIQUE
        REFERENCES chain.chain_dual_discovery_batches(batch_id)
        ON DELETE RESTRICT,
    conflict_type varchar(24) NOT NULL,
    source_slot char(1),
    block_number bigint,
    txid char(64),
    event_index integer,
    source_a_value jsonb NOT NULL,
    source_b_value jsonb NOT NULL,
    witness_fingerprint_sha256 bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_dual_conflict_witness_type CHECK (
        (
            conflict_type = 'HEADER_MISMATCH'
            AND source_slot IS NULL
            AND block_number IS NOT NULL
            AND txid IS NULL
            AND event_index IS NULL
        )
        OR (
            conflict_type = 'EVENT_FACT_MISMATCH'
            AND source_slot IS NULL
            AND txid IS NOT NULL
            AND event_index IS NOT NULL
        )
        OR (
            conflict_type = 'HISTORICAL_SOURCE_DRIFT'
            AND source_slot IN ('A', 'B')
            AND block_number IS NOT NULL
            AND txid IS NULL
            AND event_index IS NULL
        )
        OR (
            conflict_type = 'REORG_SUSPECTED'
            AND (
                source_slot IS NULL
                OR source_slot IN ('A', 'B')
            )
            AND block_number IS NOT NULL
            AND txid IS NULL
            AND event_index IS NULL
        )
        OR (
            conflict_type = 'TX_FACT_MISMATCH'
            AND source_slot IS NULL
            AND txid IS NOT NULL
            AND event_index IS NOT NULL
        )
    ),
    CONSTRAINT ck_dual_conflict_witness_values CHECK (
        (block_number IS NULL OR block_number >= 1)
        AND (txid IS NULL OR txid ~ '^[0-9a-f]{64}$')
        AND (event_index IS NULL OR event_index >= 0)
        AND jsonb_typeof(source_a_value) = 'object'
        AND jsonb_typeof(source_b_value) = 'object'
        AND pg_column_size(source_a_value) <= 16384
        AND pg_column_size(source_b_value) <= 16384
        AND octet_length(witness_fingerprint_sha256) = 32
    )
);

CREATE INDEX ix_dual_conflict_witness_event
    ON chain.chain_dual_discovery_conflict_witnesses (
        txid,
        event_index,
        created_at DESC
    )
    WHERE txid IS NOT NULL;

CREATE FUNCTION chain.enforce_dual_discovery_observation_snapshot_v2()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, chain, pg_temp
AS $function$
DECLARE
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_transaction chain.blockchain_transactions%ROWTYPE;
BEGIN
    SELECT *
    INTO v_batch
    FROM chain.chain_dual_discovery_batches AS batch_state
    WHERE batch_state.batch_id = NEW.batch_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '23503',
            MESSAGE = 'dual discovery batch snapshot is missing';
    END IF;

    IF NEW.source_slot = 'A' THEN
        IF NEW.provider_group_id IS DISTINCT FROM
               v_batch.source_a_provider_group_id
           OR NEW.provider_group_config_version IS DISTINCT FROM
               v_batch.source_a_provider_group_config_version
           OR NEW.operator_key_snapshot IS DISTINCT FROM
               v_batch.source_a_operator_key_snapshot
           OR NEW.trust_domain_snapshot IS DISTINCT FROM
               v_batch.source_a_trust_domain_snapshot
           OR NEW.provider_id IS DISTINCT FROM
               v_batch.source_a_provider_id
           OR NEW.provider_config_version IS DISTINCT FROM
               v_batch.source_a_provider_config_version
           OR NEW.endpoint_id IS DISTINCT FROM
               v_batch.source_a_endpoint_id
           OR NEW.endpoint_config_version IS DISTINCT FROM
               v_batch.source_a_endpoint_config_version
           OR NEW.endpoint_authority_snapshot IS DISTINCT FROM
               v_batch.source_a_endpoint_authority_snapshot
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'source A observation snapshot drift';
        END IF;
    ELSIF NEW.source_slot = 'B' THEN
        IF NEW.provider_group_id IS DISTINCT FROM
               v_batch.source_b_provider_group_id
           OR NEW.provider_group_config_version IS DISTINCT FROM
               v_batch.source_b_provider_group_config_version
           OR NEW.operator_key_snapshot IS DISTINCT FROM
               v_batch.source_b_operator_key_snapshot
           OR NEW.trust_domain_snapshot IS DISTINCT FROM
               v_batch.source_b_trust_domain_snapshot
           OR NEW.provider_id IS DISTINCT FROM
               v_batch.source_b_provider_id
           OR NEW.provider_config_version IS DISTINCT FROM
               v_batch.source_b_provider_config_version
           OR NEW.endpoint_id IS DISTINCT FROM
               v_batch.source_b_endpoint_id
           OR NEW.endpoint_config_version IS DISTINCT FROM
               v_batch.source_b_endpoint_config_version
           OR NEW.endpoint_authority_snapshot IS DISTINCT FROM
               v_batch.source_b_endpoint_authority_snapshot
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'source B observation snapshot drift';
        END IF;
    ELSE
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid dual discovery source slot';
    END IF;

    IF TG_TABLE_NAME =
       'chain_dual_discovery_block_observations'
    THEN
        IF (
               NEW.source_slot = 'A'
               AND (
                   NEW.provider_latest_block IS DISTINCT FROM
                       v_batch.source_a_latest_block
                   OR NEW.provider_latest_block_hash IS DISTINCT FROM
                       v_batch.source_a_latest_block_hash
                   OR NEW.provider_solidified_block IS DISTINCT FROM
                       v_batch.source_a_solidified_block
                   OR NEW.provider_solidified_block_hash IS DISTINCT FROM
                       v_batch.source_a_solidified_block_hash
               )
           )
           OR (
               NEW.source_slot = 'B'
               AND (
                   NEW.provider_latest_block IS DISTINCT FROM
                       v_batch.source_b_latest_block
                   OR NEW.provider_latest_block_hash IS DISTINCT FROM
                       v_batch.source_b_latest_block_hash
                   OR NEW.provider_solidified_block IS DISTINCT FROM
                       v_batch.source_b_solidified_block
                   OR NEW.provider_solidified_block_hash IS DISTINCT FROM
                       v_batch.source_b_solidified_block_hash
               )
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'block observation head snapshot drift';
        END IF;
    ELSE
        IF (
               v_batch.outcome_status = 'COMMITTED'
               AND NEW.blockchain_transaction_id IS NULL
           )
           OR (
               v_batch.outcome_status = 'RECORDED_CONFLICT'
               AND NEW.blockchain_transaction_id IS NOT NULL
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'event transaction link conflicts with batch outcome';
        END IF;

        IF NEW.blockchain_transaction_id IS NOT NULL THEN
            SELECT *
            INTO v_transaction
            FROM chain.blockchain_transactions AS transaction_state
            WHERE transaction_state.id =
                  NEW.blockchain_transaction_id;

            IF NOT FOUND
               OR v_transaction.network IS DISTINCT FROM 'TRON'
               OR v_transaction.txid IS DISTINCT FROM NEW.txid
               OR v_transaction.event_index IS DISTINCT FROM
                  NEW.event_index
               OR v_transaction.block_number IS DISTINCT FROM
                  NEW.block_number
               OR v_transaction.block_hash IS DISTINCT FROM
                  NEW.block_hash
               OR v_transaction.block_timestamp IS DISTINCT FROM
                  NEW.block_timestamp
               OR v_transaction.token_contract IS DISTINCT FROM
                  NEW.token_contract
               OR v_transaction.from_address IS DISTINCT FROM
                  NEW.from_address
               OR v_transaction.to_address IS DISTINCT FROM
                  NEW.to_address
               OR v_transaction.from_address_canonical IS DISTINCT FROM
                  NEW.from_address_canonical
               OR v_transaction.to_address_canonical IS DISTINCT FROM
                  NEW.to_address_canonical
               OR v_transaction.amount_atomic IS DISTINCT FROM
                  NEW.amount_atomic
               OR v_transaction.discovery_event_fingerprint_sha256
                  IS DISTINCT FROM NEW.fact_fingerprint_sha256
            THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514',
                    MESSAGE = 'event observation transaction fact drift';
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END
$function$;

CREATE FUNCTION chain.enforce_chain_discovery_cohort_update_v2()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, chain, pg_temp
AS $function$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.chain_asset_id IS DISTINCT FROM OLD.chain_asset_id
       OR NEW.scanner_name IS DISTINCT FROM OLD.scanner_name
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.config_version IS DISTINCT FROM OLD.config_version + 1
       OR OLD.config_version >= 2147483647
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'cohort updates require immutable identity and one version increment';
    END IF;

    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$function$;

CREATE TRIGGER enforce_chain_discovery_cohort_update
BEFORE UPDATE ON chain.chain_discovery_cohorts
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_chain_discovery_cohort_update_v2();

CREATE FUNCTION chain.commit_tron_discovery_window_v2(
    p_cursor_id uuid,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_batch_id uuid,
    p_source_a_provider_group_id uuid,
    p_source_a_provider_group_config_version integer,
    p_source_a_provider_id uuid,
    p_source_a_provider_config_version integer,
    p_source_a_endpoint_id uuid,
    p_source_a_endpoint_config_version integer,
    p_source_b_provider_group_id uuid,
    p_source_b_provider_group_config_version integer,
    p_source_b_provider_id uuid,
    p_source_b_provider_config_version integer,
    p_source_b_endpoint_id uuid,
    p_source_b_endpoint_config_version integer,
    p_network_identity varchar,
    p_scan_from_block bigint,
    p_scan_through_block bigint,
    p_source_a_latest_block bigint,
    p_source_a_latest_block_hash varchar,
    p_source_a_solidified_block bigint,
    p_source_a_solidified_block_hash varchar,
    p_source_a_manifest jsonb,
    p_source_a_events jsonb,
    p_source_b_latest_block bigint,
    p_source_b_latest_block_hash varchar,
    p_source_b_solidified_block bigint,
    p_source_b_solidified_block_hash varchar,
    p_source_b_manifest jsonb,
    p_source_b_events jsonb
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
SECURITY DEFINER
SET search_path = pg_catalog, chain, wallet, public, pg_temp
SET row_security = on
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_cursor chain.chain_scan_cursors%ROWTYPE;
    v_cohort chain.chain_discovery_cohorts%ROWTYPE;
    v_policy chain.chain_finality_policies%ROWTYPE;
    v_source_a record;
    v_source_b record;
    v_existing_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_existing_committed_batch
        chain.chain_dual_discovery_batches%ROWTYPE;
    v_existing_transaction chain.blockchain_transactions%ROWTYPE;
    v_source_a_observation_fingerprint bytea;
    v_source_b_observation_fingerprint bytea;
    v_replay_scope_fingerprint bytea;
    v_comparison_fingerprint bytea;
    v_batch_fingerprint bytea;
    v_source_a_semantic_manifest jsonb;
    v_source_a_semantic_events jsonb;
    v_source_b_semantic_manifest jsonb;
    v_source_b_semantic_events jsonb;
    v_baseline_conflict jsonb;
    v_finality_conflict jsonb;
    v_manifest_count integer;
    v_source_a_event_count integer;
    v_source_b_event_count integer;
    v_shared_count integer;
    v_source_a_only_count integer;
    v_source_b_only_count integer;
    v_union_count integer;
    v_diverged_block_count integer;
    v_union_events jsonb;
    v_comparison_status varchar(24);
    v_conflict_type varchar(24);
    v_conflict_source_slot char(1);
    v_conflict_block_number bigint;
    v_conflict_txid varchar(64);
    v_conflict_event_index integer;
    v_conflict_a_value jsonb;
    v_conflict_b_value jsonb;
    v_conflict_witness_fingerprint bytea;
    v_index integer;
    v_item jsonb;
    v_a_item jsonb;
    v_b_item jsonb;
    v_manifest_a_item jsonb;
    v_manifest_b_item jsonb;
    v_historical record;
    v_historical_finality record;
    v_block_number bigint;
    v_event_set_a bytea;
    v_event_set_b bytea;
    v_event_fingerprint bytea;
    v_observation_a bytea;
    v_observation_b bytea;
    v_transaction_id uuid;
    v_inserted integer := 0;
    v_replayed integer := 0;
    v_initialized integer := 0;
    v_row_count integer;
    v_target_count bigint;
    v_target_fingerprint bytea;
    v_next_block bigint;
    v_last_manifest jsonb;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_watcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'watcher runtime role required';
    END IF;

    IF p_cursor_id IS NULL
       OR p_lease_owner IS NULL
       OR p_lease_owner =
          '00000000-0000-0000-0000-000000000000'::uuid
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
       OR p_batch_id IS NULL
       OR p_source_a_provider_group_id IS NULL
       OR p_source_a_provider_group_config_version IS NULL
       OR p_source_a_provider_group_config_version < 1
       OR p_source_a_provider_id IS NULL
       OR p_source_a_provider_config_version IS NULL
       OR p_source_a_provider_config_version < 1
       OR p_source_a_endpoint_id IS NULL
       OR p_source_a_endpoint_config_version IS NULL
       OR p_source_a_endpoint_config_version < 1
       OR p_source_b_provider_group_id IS NULL
       OR p_source_b_provider_group_config_version IS NULL
       OR p_source_b_provider_group_config_version < 1
       OR p_source_b_provider_id IS NULL
       OR p_source_b_provider_config_version IS NULL
       OR p_source_b_provider_config_version < 1
       OR p_source_b_endpoint_id IS NULL
       OR p_source_b_endpoint_config_version IS NULL
       OR p_source_b_endpoint_config_version < 1
       OR p_source_a_provider_group_id >=
          p_source_b_provider_group_id
       OR p_source_a_provider_id = p_source_b_provider_id
       OR p_source_a_endpoint_id = p_source_b_endpoint_id
       OR p_network_identity IS NULL
       OR p_network_identity <>
          'TRON/mainnet#7000000/' ||
          '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
       OR p_scan_from_block IS NULL
       OR p_scan_from_block < 1
       OR p_scan_through_block IS NULL
       OR p_scan_through_block < p_scan_from_block
       OR p_scan_through_block::numeric -
          p_scan_from_block::numeric + 1 > 1000
       OR p_source_a_latest_block IS NULL
       OR p_source_a_solidified_block IS NULL
       OR p_source_a_latest_block <
          p_source_a_solidified_block
       OR p_source_a_solidified_block <
          p_scan_through_block
       OR p_source_b_latest_block IS NULL
       OR p_source_b_solidified_block IS NULL
       OR p_source_b_latest_block <
          p_source_b_solidified_block
       OR p_source_b_solidified_block <
          p_scan_through_block
       OR p_source_a_latest_block_hash IS NULL
       OR p_source_a_latest_block_hash !~ '^[0-9a-f]{64}$'
       OR p_source_a_solidified_block_hash IS NULL
       OR p_source_a_solidified_block_hash !~
          '^[0-9a-f]{64}$'
       OR p_source_b_latest_block_hash IS NULL
       OR p_source_b_latest_block_hash !~ '^[0-9a-f]{64}$'
       OR p_source_b_solidified_block_hash IS NULL
       OR p_source_b_solidified_block_hash !~
          '^[0-9a-f]{64}$'
       OR p_source_a_manifest IS NULL
       OR jsonb_typeof(p_source_a_manifest) <> 'array'
       OR pg_column_size(p_source_a_manifest) > 1048576
       OR p_source_b_manifest IS NULL
       OR jsonb_typeof(p_source_b_manifest) <> 'array'
       OR pg_column_size(p_source_b_manifest) > 1048576
       OR p_source_a_events IS NULL
       OR jsonb_typeof(p_source_a_events) <> 'array'
       OR pg_column_size(p_source_a_events) > 8388608
       OR p_source_b_events IS NULL
       OR jsonb_typeof(p_source_b_events) <> 'array'
       OR pg_column_size(p_source_b_events) > 8388608
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    IF substring(
           decode(p_source_a_latest_block_hash, 'hex')
           FROM 1 FOR 8
       ) <> int8send(p_source_a_latest_block)
       OR substring(
              decode(p_source_a_solidified_block_hash, 'hex')
              FROM 1 FOR 8
          ) <> int8send(p_source_a_solidified_block)
       OR substring(
              decode(p_source_b_latest_block_hash, 'hex')
              FROM 1 FOR 8
          ) <> int8send(p_source_b_latest_block)
       OR substring(
              decode(p_source_b_solidified_block_hash, 'hex')
              FROM 1 FOR 8
          ) <> int8send(p_source_b_solidified_block)
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    v_source_a_observation_fingerprint := public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-source-observation-v2',
                'source_slot',
                'A',
                'provider_group_id',
                p_source_a_provider_group_id::text,
                'provider_group_config_version',
                p_source_a_provider_group_config_version::text,
                'provider_id',
                p_source_a_provider_id::text,
                'provider_config_version',
                p_source_a_provider_config_version::text,
                'endpoint_id',
                p_source_a_endpoint_id::text,
                'endpoint_config_version',
                p_source_a_endpoint_config_version::text,
                'latest_block',
                p_source_a_latest_block::text,
                'latest_block_hash',
                p_source_a_latest_block_hash,
                'solidified_block',
                p_source_a_solidified_block::text,
                'solidified_block_hash',
                p_source_a_solidified_block_hash,
                'manifest',
                p_source_a_manifest,
                'events',
                p_source_a_events
            )::text,
            'UTF8'
        ),
        'sha256'
    );
    v_source_b_observation_fingerprint := public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-source-observation-v2',
                'source_slot',
                'B',
                'provider_group_id',
                p_source_b_provider_group_id::text,
                'provider_group_config_version',
                p_source_b_provider_group_config_version::text,
                'provider_id',
                p_source_b_provider_id::text,
                'provider_config_version',
                p_source_b_provider_config_version::text,
                'endpoint_id',
                p_source_b_endpoint_id::text,
                'endpoint_config_version',
                p_source_b_endpoint_config_version::text,
                'latest_block',
                p_source_b_latest_block::text,
                'latest_block_hash',
                p_source_b_latest_block_hash,
                'solidified_block',
                p_source_b_solidified_block::text,
                'solidified_block_hash',
                p_source_b_solidified_block_hash,
                'manifest',
                p_source_b_manifest,
                'events',
                p_source_b_events
            )::text,
            'UTF8'
        ),
        'sha256'
    );
    -- Replay and batch-id lookups intentionally occur only after the exact
    -- active lease, configuration, target snapshot, and submitted manifests
    -- have all been fenced below.
    SELECT *
    INTO v_cursor
    FROM chain.chain_scan_cursors AS cursor_state
    WHERE cursor_state.id = p_cursor_id
    FOR UPDATE;

    v_now := clock_timestamp();

    IF NOT FOUND
       OR v_cursor.scanner_name <>
          'TRON_USDT_DUAL_RECEIPTS_V2'
       OR v_cursor.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_cursor.lease_generation <> p_lease_generation
       OR v_cursor.lease_expires_at IS NULL
       OR v_cursor.lease_expires_at <= v_now
       OR v_cursor.leased_scan_from_block IS NULL
       OR v_cursor.leased_scan_through_block IS NULL
       OR p_scan_from_block <> v_cursor.leased_scan_from_block
       OR p_scan_through_block NOT BETWEEN
          v_cursor.leased_scan_from_block
          AND v_cursor.leased_scan_through_block
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    LOCK TABLE
        chain.chain_discovery_cohorts,
        chain.chain_provider_groups,
        chain.chain_providers,
        chain.chain_provider_endpoints,
        chain.chain_finality_policies,
        chain.chain_assets,
        wallet.wallets
    IN SHARE MODE;

    SELECT *
    INTO v_cohort
    FROM chain.chain_discovery_cohorts AS cohort
    WHERE cohort.id = v_cursor.leased_discovery_cohort_id
      AND cohort.id = v_cursor.discovery_cohort_id
      AND cohort.chain_asset_id = v_cursor.chain_asset_id
      AND cohort.scanner_name =
          'TRON_USDT_DUAL_RECEIPTS_V2'
      AND cohort.status = 'ACTIVE'
      AND cohort.config_version =
          v_cursor.leased_discovery_cohort_config_version
      AND cohort.config_version =
          v_cursor.discovery_cohort_config_version
      AND cohort.source_a_provider_group_id <
          cohort.source_b_provider_group_id
      AND cohort.independence_checked_at <= v_now
      AND cohort.independence_valid_until > v_now
      AND cohort.independence_evidence_sha256 =
          v_cursor.leased_independence_evidence_sha256
      AND cohort.independence_checked_at =
          v_cursor.leased_independence_checked_at
      AND cohort.independence_valid_until =
          v_cursor.leased_independence_valid_until;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT
        provider_group.id AS group_id,
        provider_group.config_version AS group_config_version,
        provider_group.operator_key,
        provider_group.trust_domain,
        provider_group.expected_network_identity,
        provider_state.id AS provider_id,
        provider_state.config_version AS provider_config_version,
        endpoint.id AS endpoint_id,
        endpoint.config_version AS endpoint_config_version,
        endpoint.host,
        endpoint.port,
        endpoint.host || ':' || endpoint.port::text AS authority
    INTO v_source_a
    FROM chain.chain_provider_groups AS provider_group
    JOIN chain.chain_providers AS provider_state
      ON provider_state.id = p_source_a_provider_id
     AND provider_state.provider_group_id = provider_group.id
    JOIN chain.chain_provider_endpoints AS endpoint
      ON endpoint.id = p_source_a_endpoint_id
     AND endpoint.provider_id = provider_state.id
    WHERE provider_group.id = p_source_a_provider_group_id
      AND provider_group.id =
          v_cohort.source_a_provider_group_id
      AND provider_group.config_version =
          p_source_a_provider_group_config_version
      AND provider_group.config_version =
          v_cohort.source_a_provider_group_config_version
      AND provider_group.network = 'TRON'
      AND provider_group.chain_id = 'mainnet'
      AND provider_group.status = 'ACTIVE'
      AND provider_state.status = 'ACTIVE'
      AND provider_state.purpose IN ('DISCOVERY', 'BOTH')
      AND provider_state.config_version =
          p_source_a_provider_config_version
      AND endpoint.status = 'ACTIVE'
      AND endpoint.config_version =
          p_source_a_endpoint_config_version
      AND endpoint.auth_scheme = 'NONE'
      AND endpoint.credential_secret_ref IS NULL
      AND endpoint.credential_fingerprint_sha256 IS NULL;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT
        provider_group.id AS group_id,
        provider_group.config_version AS group_config_version,
        provider_group.operator_key,
        provider_group.trust_domain,
        provider_group.expected_network_identity,
        provider_state.id AS provider_id,
        provider_state.config_version AS provider_config_version,
        endpoint.id AS endpoint_id,
        endpoint.config_version AS endpoint_config_version,
        endpoint.host,
        endpoint.port,
        endpoint.host || ':' || endpoint.port::text AS authority
    INTO v_source_b
    FROM chain.chain_provider_groups AS provider_group
    JOIN chain.chain_providers AS provider_state
      ON provider_state.id = p_source_b_provider_id
     AND provider_state.provider_group_id = provider_group.id
    JOIN chain.chain_provider_endpoints AS endpoint
      ON endpoint.id = p_source_b_endpoint_id
     AND endpoint.provider_id = provider_state.id
    WHERE provider_group.id = p_source_b_provider_group_id
      AND provider_group.id =
          v_cohort.source_b_provider_group_id
      AND provider_group.config_version =
          p_source_b_provider_group_config_version
      AND provider_group.config_version =
          v_cohort.source_b_provider_group_config_version
      AND provider_group.network = 'TRON'
      AND provider_group.chain_id = 'mainnet'
      AND provider_group.status = 'ACTIVE'
      AND provider_state.status = 'ACTIVE'
      AND provider_state.purpose IN ('DISCOVERY', 'BOTH')
      AND provider_state.config_version =
          p_source_b_provider_config_version
      AND endpoint.status = 'ACTIVE'
      AND endpoint.config_version =
          p_source_b_endpoint_config_version
      AND endpoint.auth_scheme = 'NONE'
      AND endpoint.credential_secret_ref IS NULL
      AND endpoint.credential_fingerprint_sha256 IS NULL;

    IF NOT FOUND
       OR v_cursor.leased_provider_group_id IS DISTINCT FROM
          p_source_a_provider_group_id
       OR v_cursor.leased_provider_group_config_version <>
          p_source_a_provider_group_config_version
       OR v_cursor.leased_provider_id IS DISTINCT FROM
          p_source_a_provider_id
       OR v_cursor.leased_provider_config_version <>
          p_source_a_provider_config_version
       OR v_cursor.leased_endpoint_id IS DISTINCT FROM
          p_source_a_endpoint_id
       OR v_cursor.leased_endpoint_config_version <>
          p_source_a_endpoint_config_version
       OR v_cursor.leased_secondary_provider_group_id
          IS DISTINCT FROM p_source_b_provider_group_id
       OR v_cursor.leased_secondary_provider_group_config_version <>
          p_source_b_provider_group_config_version
       OR v_cursor.leased_secondary_provider_id IS DISTINCT FROM
          p_source_b_provider_id
       OR v_cursor.leased_secondary_provider_config_version <>
          p_source_b_provider_config_version
       OR v_cursor.leased_secondary_endpoint_id IS DISTINCT FROM
          p_source_b_endpoint_id
       OR v_cursor.leased_secondary_endpoint_config_version <>
          p_source_b_endpoint_config_version
       OR v_source_a.operator_key = v_source_b.operator_key
       OR v_source_a.trust_domain = v_source_b.trust_domain
       OR v_source_a.authority = v_source_b.authority
       OR v_source_a.expected_network_identity <>
          p_network_identity
       OR v_source_b.expected_network_identity <>
          p_network_identity
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT policy.*
    INTO v_policy
    FROM chain.chain_finality_policies AS policy
    JOIN chain.chain_assets AS asset
      ON asset.id = policy.chain_asset_id
    WHERE policy.chain_asset_id = v_cursor.chain_asset_id
      AND policy.status = 'ACTIVE'
      AND asset.network = 'TRON'
      AND asset.chain_id = 'mainnet'
      AND asset.asset_code = 'USDT'
      AND asset.token_standard = 'TRC20'
      AND asset.contract_address =
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
      AND asset.contract_address_canonical =
          decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
      AND asset.decimals = 6
      AND asset.finality_policy = 'SOLIDIFIED'
      AND asset.status = 'ACTIVE'
    FOR SHARE OF policy;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT
        snapshot.result_target_count,
        snapshot.result_target_fingerprint_sha256
    INTO v_target_count, v_target_fingerprint
    FROM chain.compute_tron_discovery_target_snapshot_v1(
        v_cursor.chain_asset_id
    ) AS snapshot;

    IF v_cursor.leased_target_count IS DISTINCT FROM v_target_count
       OR v_cursor.leased_target_fingerprint_sha256 IS DISTINCT FROM
          v_target_fingerprint
       OR (
           SELECT count(*)
           FROM chain.chain_provider_groups AS provider_group
           WHERE provider_group.network = 'TRON'
             AND provider_group.chain_id = 'mainnet'
             AND provider_group.status = 'ACTIVE'
             AND EXISTS (
                 SELECT 1
                 FROM chain.chain_providers AS provider_state
                 JOIN chain.chain_provider_endpoints AS endpoint
                   ON endpoint.provider_id = provider_state.id
                 WHERE provider_state.provider_group_id =
                       provider_group.id
                   AND provider_state.status = 'ACTIVE'
                   AND provider_state.purpose IN (
                       'FINALITY',
                       'BOTH'
                   )
                   AND endpoint.status = 'ACTIVE'
             )
       ) < v_policy.required_independent_groups
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    IF NOT chain.validate_tron_discovery_manifest_v2(
               p_source_a_manifest,
               p_scan_from_block,
               p_scan_through_block,
               v_now
           )
       OR NOT chain.validate_tron_discovery_manifest_v2(
               p_source_b_manifest,
               p_scan_from_block,
               p_scan_through_block,
               v_now
           )
       OR NOT chain.validate_tron_discovery_events_v2(
               p_source_a_manifest,
               p_source_a_events,
               p_scan_from_block,
               p_scan_through_block
           )
       OR NOT chain.validate_tron_discovery_events_v2(
               p_source_b_manifest,
               p_source_b_events,
               p_scan_from_block,
               p_scan_through_block
           )
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT COALESCE(
               jsonb_agg(
                   submitted.block_value -
                       'raw_response_digest_sha256'
                   ORDER BY submitted.ordinal
               ),
               '[]'::jsonb
           )
    INTO v_source_a_semantic_manifest
    FROM jsonb_array_elements(p_source_a_manifest)
         WITH ORDINALITY AS submitted(block_value, ordinal);
    SELECT COALESCE(
               jsonb_agg(
                   submitted.event_value -
                       'raw_response_digest_sha256'
                   ORDER BY
                       (submitted.event_value ->> 'block_number')::bigint,
                       submitted.event_value ->> 'txid',
                       (submitted.event_value ->> 'event_index')::integer
               ),
               '[]'::jsonb
           )
    INTO v_source_a_semantic_events
    FROM jsonb_array_elements(p_source_a_events)
         AS submitted(event_value);
    SELECT COALESCE(
               jsonb_agg(
                   submitted.block_value -
                       'raw_response_digest_sha256'
                   ORDER BY submitted.ordinal
               ),
               '[]'::jsonb
           )
    INTO v_source_b_semantic_manifest
    FROM jsonb_array_elements(p_source_b_manifest)
         WITH ORDINALITY AS submitted(block_value, ordinal);
    SELECT COALESCE(
               jsonb_agg(
                   submitted.event_value -
                       'raw_response_digest_sha256'
                   ORDER BY
                       (submitted.event_value ->> 'block_number')::bigint,
                       submitted.event_value ->> 'txid',
                       (submitted.event_value ->> 'event_index')::integer
               ),
               '[]'::jsonb
           )
    INTO v_source_b_semantic_events
    FROM jsonb_array_elements(p_source_b_events)
         AS submitted(event_value);

    -- The cursor is the authoritative committed-history root even when it was
    -- migrated from V1 and no V2 observation row exists yet.  Every new V2
    -- comparison must either re-observe that exact tip or append directly to
    -- it.  Any other range or hash relationship is retained as reorg evidence
    -- and can never enter the normal replay/commit path.
    IF v_cursor.last_committed_through_block IS NOT NULL THEN
        IF v_cursor.next_block_number - 1 <>
              v_cursor.last_committed_through_block
        THEN
            v_conflict_type := 'REORG_SUSPECTED';
            v_conflict_source_slot := NULL;
            v_conflict_block_number :=
                v_cursor.last_committed_through_block;
            v_conflict_a_value := jsonb_build_object(
                'reason', 'CURSOR_BASELINE_RELATION_MISMATCH',
                'next_block_number',
                v_cursor.next_block_number::text,
                'last_committed_through_block',
                v_cursor.last_committed_through_block::text,
                'last_committed_block_hash',
                v_cursor.last_committed_block_hash
            );
            v_conflict_b_value := jsonb_build_object(
                'submitted_scan_from_block',
                p_scan_from_block::text,
                'submitted_scan_through_block',
                p_scan_through_block::text
            );
        ELSIF v_cursor.last_committed_through_block BETWEEN
                  p_scan_from_block AND p_scan_through_block
        THEN
            v_manifest_a_item :=
                p_source_a_manifest ->
                (
                    v_cursor.last_committed_through_block -
                    p_scan_from_block
                )::integer;
            v_manifest_b_item :=
                p_source_b_manifest ->
                (
                    v_cursor.last_committed_through_block -
                    p_scan_from_block
                )::integer;

            IF v_manifest_a_item ->> 'block_hash' <>
                   v_cursor.last_committed_block_hash
               OR v_manifest_b_item ->> 'block_hash' <>
                  v_cursor.last_committed_block_hash
            THEN
                v_conflict_type := 'REORG_SUSPECTED';
                v_conflict_source_slot := NULL;
                v_conflict_block_number :=
                    v_cursor.last_committed_through_block;
                v_conflict_a_value := jsonb_build_object(
                    'reason', 'SOURCE_A_BASELINE_HASH_MISMATCH',
                    'baseline_block_hash',
                    v_cursor.last_committed_block_hash,
                    'submitted_block_hash',
                    v_manifest_a_item ->> 'block_hash'
                );
                v_conflict_b_value := jsonb_build_object(
                    'reason', 'SOURCE_B_BASELINE_HASH_MISMATCH',
                    'baseline_block_hash',
                    v_cursor.last_committed_block_hash,
                    'submitted_block_hash',
                    v_manifest_b_item ->> 'block_hash'
                );
            END IF;
        ELSIF p_scan_from_block =
                  v_cursor.last_committed_through_block + 1
        THEN
            v_manifest_a_item := p_source_a_manifest -> 0;
            v_manifest_b_item := p_source_b_manifest -> 0;

            IF v_manifest_a_item ->> 'parent_block_hash' <>
                   v_cursor.last_committed_block_hash
               OR v_manifest_b_item ->> 'parent_block_hash' <>
                  v_cursor.last_committed_block_hash
            THEN
                v_conflict_type := 'REORG_SUSPECTED';
                v_conflict_source_slot := NULL;
                v_conflict_block_number := p_scan_from_block;
                v_conflict_a_value := jsonb_build_object(
                    'reason', 'SOURCE_A_PARENT_BASELINE_MISMATCH',
                    'baseline_block_hash',
                    v_cursor.last_committed_block_hash,
                    'submitted_parent_block_hash',
                    v_manifest_a_item ->> 'parent_block_hash'
                );
                v_conflict_b_value := jsonb_build_object(
                    'reason', 'SOURCE_B_PARENT_BASELINE_MISMATCH',
                    'baseline_block_hash',
                    v_cursor.last_committed_block_hash,
                    'submitted_parent_block_hash',
                    v_manifest_b_item ->> 'parent_block_hash'
                );
            END IF;
        ELSE
            v_conflict_type := 'REORG_SUSPECTED';
            v_conflict_source_slot := NULL;
            v_conflict_block_number := p_scan_from_block;
            v_conflict_a_value := jsonb_build_object(
                'reason', 'UNVERIFIABLE_CURSOR_BASELINE_RANGE',
                'last_committed_through_block',
                v_cursor.last_committed_through_block::text,
                'last_committed_block_hash',
                v_cursor.last_committed_block_hash
            );
            v_conflict_b_value := jsonb_build_object(
                'submitted_scan_from_block',
                p_scan_from_block::text,
                'submitted_scan_through_block',
                p_scan_through_block::text
            );
        END IF;

        IF v_conflict_type = 'REORG_SUSPECTED' THEN
            v_comparison_status := 'REORG_SUSPECTED';
            v_baseline_conflict := jsonb_build_object(
                'block_number',
                v_conflict_block_number::text,
                'source_a_value',
                v_conflict_a_value,
                'source_b_value',
                v_conflict_b_value
            );
        END IF;
    END IF;

    -- The replay scope is the immutable lease/configuration/target identity of
    -- one rewind comparison.  The full comparison adds both sources'
    -- normalized block/event facts, intentionally excluding provider envelope
    -- digests and moving head hints.
    v_replay_scope_fingerprint := public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-dual-replay-scope-v2',
                'cursor_id',
                p_cursor_id::text,
                'chain_asset_id',
                v_cursor.chain_asset_id::text,
                'network_identity',
                p_network_identity,
                'scan_from_block',
                p_scan_from_block::text,
                'scan_through_block',
                p_scan_through_block::text,
                'discovery_cohort_id',
                v_cohort.id::text,
                'discovery_cohort_config_version',
                v_cohort.config_version::text,
                'independence_evidence_sha256',
                encode(
                    v_cohort.independence_evidence_sha256,
                    'hex'
                ),
                'target_count',
                v_target_count::text,
                'target_fingerprint_sha256',
                encode(v_target_fingerprint, 'hex'),
                'source_a_provider_group_id',
                p_source_a_provider_group_id::text,
                'source_a_provider_group_config_version',
                p_source_a_provider_group_config_version::text,
                'source_a_provider_id',
                p_source_a_provider_id::text,
                'source_a_provider_config_version',
                p_source_a_provider_config_version::text,
                'source_a_endpoint_id',
                p_source_a_endpoint_id::text,
                'source_a_endpoint_config_version',
                p_source_a_endpoint_config_version::text,
                'source_b_provider_group_id',
                p_source_b_provider_group_id::text,
                'source_b_provider_group_config_version',
                p_source_b_provider_group_config_version::text,
                'source_b_provider_id',
                p_source_b_provider_id::text,
                'source_b_provider_config_version',
                p_source_b_provider_config_version::text,
                'source_b_endpoint_id',
                p_source_b_endpoint_id::text,
                'source_b_endpoint_config_version',
                p_source_b_endpoint_config_version::text
            )::text,
            'UTF8'
        ),
        'sha256'
    );

    -- Serialize this rewind scope before consulting its committed identity.
    -- This lock is always acquired before comparison and batch-id locks.
    PERFORM pg_advisory_xact_lock(
        hashtextextended(
            encode(v_replay_scope_fingerprint, 'hex'),
            27005
        )
    );
    -- Chain identities are global, not provider- or cohort-local.  Lock every
    -- scanned/finalized height once, in ascending order, before consulting any
    -- historical identity so concurrent scopes cannot establish two hashes.
    FOR v_block_number IN
        SELECT locked_height.block_number
        FROM (
            SELECT generate_series(
                       p_scan_from_block,
                       p_scan_through_block
                   ) AS block_number
            UNION
            SELECT p_source_a_solidified_block
            UNION
            SELECT p_source_b_solidified_block
        ) AS locked_height
        ORDER BY locked_height.block_number
    LOOP
        PERFORM pg_advisory_xact_lock(
            hashtextextended(
                v_block_number::text,
                27006
            )
        );
    END LOOP;

    SELECT *
    INTO v_existing_committed_batch
    FROM chain.chain_dual_discovery_batches AS committed_batch
    WHERE committed_batch.replay_scope_fingerprint_sha256 =
          v_replay_scope_fingerprint
      AND committed_batch.outcome_status = 'COMMITTED';

    IF v_conflict_type IS NULL THEN
        FOR v_index IN
            0..jsonb_array_length(p_source_a_manifest) - 1
        LOOP
            v_manifest_a_item := p_source_a_manifest -> v_index;
            v_manifest_b_item := p_source_b_manifest -> v_index;

            SELECT
                observation.batch_id,
                observation.source_slot,
                observation.block_hash
            INTO v_historical
            FROM chain.chain_dual_discovery_block_observations
                 AS observation
            JOIN chain.chain_dual_discovery_batches AS batch_state
              ON batch_state.batch_id = observation.batch_id
            WHERE batch_state.outcome_status = 'COMMITTED'
              AND observation.block_number =
                  (v_manifest_a_item ->> 'block_number')::bigint
              AND observation.block_hash <>
                  (v_manifest_a_item ->> 'block_hash')
            ORDER BY
                batch_state.recorded_at,
                observation.batch_id,
                observation.source_slot
            LIMIT 1;

            IF FOUND THEN
                v_conflict_type := 'REORG_SUSPECTED';
                v_conflict_source_slot := 'A';
                v_conflict_block_number :=
                    (v_manifest_a_item ->> 'block_number')::bigint;
                v_conflict_a_value :=
                    (v_manifest_a_item -
                        'raw_response_digest_sha256') ||
                    jsonb_build_object(
                        'reason',
                        'SOURCE_A_HISTORICAL_BLOCK_HASH_DRIFT'
                    );
                v_conflict_b_value := jsonb_build_object(
                    'committed_batch_id',
                    v_historical.batch_id::text,
                    'committed_source_slot',
                    v_historical.source_slot,
                    'block_hash',
                    v_historical.block_hash
                );
                EXIT;
            END IF;

            SELECT
                observation.batch_id,
                observation.source_slot,
                observation.block_hash
            INTO v_historical
            FROM chain.chain_dual_discovery_block_observations
                 AS observation
            JOIN chain.chain_dual_discovery_batches AS batch_state
              ON batch_state.batch_id = observation.batch_id
            WHERE batch_state.outcome_status = 'COMMITTED'
              AND observation.block_number =
                  (v_manifest_b_item ->> 'block_number')::bigint
              AND observation.block_hash <>
                  (v_manifest_b_item ->> 'block_hash')
            ORDER BY
                batch_state.recorded_at,
                observation.batch_id,
                observation.source_slot
            LIMIT 1;

            IF FOUND THEN
                v_conflict_type := 'REORG_SUSPECTED';
                v_conflict_source_slot := 'B';
                v_conflict_block_number :=
                    (v_manifest_b_item ->> 'block_number')::bigint;
                v_conflict_a_value := jsonb_build_object(
                    'committed_batch_id',
                    v_historical.batch_id::text,
                    'committed_source_slot',
                    v_historical.source_slot,
                    'block_hash',
                    v_historical.block_hash
                );
                v_conflict_b_value :=
                    (v_manifest_b_item -
                        'raw_response_digest_sha256') ||
                    jsonb_build_object(
                        'reason',
                        'SOURCE_B_HISTORICAL_BLOCK_HASH_DRIFT'
                    );
                EXIT;
            END IF;
        END LOOP;
    END IF;

    -- Solidified identities are immutable even though advancing head heights
    -- are excluded from normal replay identity.  Fence source-local drift and
    -- require a solidified head that lands exactly on the submitted terminal
    -- block to name that block's manifest hash.
    IF v_conflict_type IS NULL
       AND p_source_a_solidified_block = p_scan_through_block
       AND p_source_a_solidified_block_hash <>
           (
               p_source_a_manifest ->
               (jsonb_array_length(p_source_a_manifest) - 1) ->>
               'block_hash'
           )
    THEN
        v_conflict_type := 'REORG_SUSPECTED';
        v_conflict_source_slot := 'A';
        v_conflict_block_number := p_scan_through_block;
        v_conflict_a_value := jsonb_build_object(
            'reason', 'SOURCE_A_SOLIDIFIED_TERMINAL_MISMATCH',
            'solidified_block_hash',
            p_source_a_solidified_block_hash
        );
        v_conflict_b_value := jsonb_build_object(
            'manifest_block_hash',
            p_source_a_manifest ->
                (jsonb_array_length(p_source_a_manifest) - 1) ->>
                'block_hash'
        );
    ELSIF v_conflict_type IS NULL
          AND p_source_b_solidified_block = p_scan_through_block
          AND p_source_b_solidified_block_hash <>
              (
                  p_source_b_manifest ->
                  (jsonb_array_length(p_source_b_manifest) - 1) ->>
                  'block_hash'
              )
    THEN
        v_conflict_type := 'REORG_SUSPECTED';
        v_conflict_source_slot := 'B';
        v_conflict_block_number := p_scan_through_block;
        v_conflict_a_value := jsonb_build_object(
            'manifest_block_hash',
            p_source_b_manifest ->
                (jsonb_array_length(p_source_b_manifest) - 1) ->>
                'block_hash'
        );
        v_conflict_b_value := jsonb_build_object(
            'reason', 'SOURCE_B_SOLIDIFIED_TERMINAL_MISMATCH',
            'solidified_block_hash',
            p_source_b_solidified_block_hash
        );
    END IF;

    IF v_conflict_type IS NULL THEN
        SELECT
            prior.batch_id,
            prior.source_slot,
            prior.block_hash
        INTO v_historical_finality
        FROM (
            SELECT
                batch_state.batch_id,
                'A'::char(1) AS source_slot,
                batch_state.source_a_solidified_block AS block_number,
                batch_state.source_a_solidified_block_hash AS block_hash,
                batch_state.recorded_at
            FROM chain.chain_dual_discovery_batches AS batch_state
            WHERE batch_state.outcome_status = 'COMMITTED'
            UNION ALL
            SELECT
                batch_state.batch_id,
                'B'::char(1),
                batch_state.source_b_solidified_block,
                batch_state.source_b_solidified_block_hash,
                batch_state.recorded_at
            FROM chain.chain_dual_discovery_batches AS batch_state
            WHERE batch_state.outcome_status = 'COMMITTED'
        ) AS prior
        WHERE prior.block_number = p_source_a_solidified_block
          AND prior.block_hash <> p_source_a_solidified_block_hash
        ORDER BY prior.recorded_at, prior.batch_id, prior.source_slot
        LIMIT 1;

        IF FOUND THEN
            v_conflict_type := 'REORG_SUSPECTED';
            v_conflict_source_slot := 'A';
            v_conflict_block_number := p_source_a_solidified_block;
            v_conflict_a_value := jsonb_build_object(
                'reason', 'SOURCE_A_HISTORICAL_SOLIDIFIED_HASH_DRIFT',
                'committed_batch_id',
                v_historical_finality.batch_id::text,
                'committed_source_slot',
                v_historical_finality.source_slot,
                'solidified_block_hash',
                v_historical_finality.block_hash
            );
            v_conflict_b_value := jsonb_build_object(
                'submitted_source_slot', 'A',
                'solidified_block_hash', p_source_a_solidified_block_hash
            );
        END IF;
    END IF;

    IF v_conflict_type IS NULL THEN
        SELECT
            prior.batch_id,
            prior.source_slot,
            prior.block_hash
        INTO v_historical_finality
        FROM (
            SELECT
                batch_state.batch_id,
                'A'::char(1) AS source_slot,
                batch_state.source_a_solidified_block AS block_number,
                batch_state.source_a_solidified_block_hash AS block_hash,
                batch_state.recorded_at
            FROM chain.chain_dual_discovery_batches AS batch_state
            WHERE batch_state.outcome_status = 'COMMITTED'
            UNION ALL
            SELECT
                batch_state.batch_id,
                'B'::char(1),
                batch_state.source_b_solidified_block,
                batch_state.source_b_solidified_block_hash,
                batch_state.recorded_at
            FROM chain.chain_dual_discovery_batches AS batch_state
            WHERE batch_state.outcome_status = 'COMMITTED'
        ) AS prior
        WHERE prior.block_number = p_source_b_solidified_block
          AND prior.block_hash <> p_source_b_solidified_block_hash
        ORDER BY prior.recorded_at, prior.batch_id, prior.source_slot
        LIMIT 1;

        IF FOUND THEN
            v_conflict_type := 'REORG_SUSPECTED';
            v_conflict_source_slot := 'B';
            v_conflict_block_number := p_source_b_solidified_block;
            v_conflict_a_value := jsonb_build_object(
                'reason', 'SOURCE_B_HISTORICAL_SOLIDIFIED_HASH_DRIFT',
                'committed_batch_id',
                v_historical_finality.batch_id::text,
                'committed_source_slot',
                v_historical_finality.source_slot,
                'solidified_block_hash',
                v_historical_finality.block_hash
            );
            v_conflict_b_value := jsonb_build_object(
                'submitted_source_slot', 'B',
                'solidified_block_hash', p_source_b_solidified_block_hash
            );
        END IF;
    END IF;

    IF v_baseline_conflict IS NULL
       AND v_conflict_type = 'REORG_SUSPECTED'
    THEN
        v_comparison_status := 'REORG_SUSPECTED';
        v_finality_conflict := jsonb_build_object(
            'source_slot', v_conflict_source_slot,
            'block_number', v_conflict_block_number::text,
            'source_a_value', v_conflict_a_value,
            'source_b_value', v_conflict_b_value
        );
    END IF;

    v_comparison_fingerprint := public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-dual-semantic-comparison-v2',
                'replay_scope_fingerprint_sha256',
                encode(v_replay_scope_fingerprint, 'hex'),
                'source_a_manifest',
                v_source_a_semantic_manifest,
                'source_a_events',
                v_source_a_semantic_events,
                'source_b_manifest',
                v_source_b_semantic_manifest,
                'source_b_events',
                v_source_b_semantic_events,
                'cursor_baseline_conflict',
                v_baseline_conflict,
                'source_finality_conflict',
                v_finality_conflict,
                -- Advancing solidified heads are availability hints and do
                -- not invalidate an otherwise identical rewind comparison.
                -- A same-height A/B hash disagreement is different: bind
                -- that conflict identity so the normal replay fast path can
                -- never swallow a current finality disagreement.
                'solidified_head_conflict',
                CASE
                    WHEN p_source_a_solidified_block =
                             p_source_b_solidified_block
                         AND p_source_a_solidified_block_hash <>
                             p_source_b_solidified_block_hash
                    THEN jsonb_build_object(
                        'block_number',
                        p_source_a_solidified_block::text,
                        'source_a_block_hash',
                        p_source_a_solidified_block_hash,
                        'source_b_block_hash',
                        p_source_b_solidified_block_hash
                    )
                    ELSE NULL
                END
            )::text,
            'UTF8'
        ),
        'sha256'
    );
    v_batch_fingerprint := public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-dual-batch-v2',
                'batch_id',
                p_batch_id::text,
                'lease_generation',
                p_lease_generation::text,
                'comparison_fingerprint_sha256',
                encode(v_comparison_fingerprint, 'hex')
            )::text,
            'UTF8'
        ),
        'sha256'
    );

    -- All calls use scope, comparison, then batch-id lock order.  The cursor
    -- row is already locked and its exact active lease has been validated.
    PERFORM pg_advisory_xact_lock(
        hashtextextended(
            encode(v_comparison_fingerprint, 'hex'),
            27001
        )
    );
    PERFORM pg_advisory_xact_lock(
        hashtextextended(p_batch_id::text, 27002)
    );

    v_now := clock_timestamp();
    IF v_cursor.lease_expires_at <= v_now THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT *
    INTO v_existing_batch
    FROM chain.chain_dual_discovery_batches AS batch_state
    WHERE batch_state.batch_id = p_batch_id;

    IF FOUND
       AND v_existing_batch.batch_fingerprint_sha256 <>
           v_batch_fingerprint
    THEN
        RETURN QUERY SELECT
            'CONFLICT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            v_comparison_fingerprint;
        RETURN;
    ELSIF FOUND
          AND v_existing_batch.outcome_status =
              'RECORDED_CONFLICT'
    THEN
        RETURN QUERY SELECT
            'REPLAYED_CONFLICT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0,
            v_existing_batch.union_event_count,
            v_existing_batch.shared_event_count,
            v_existing_batch.source_a_only_event_count,
            v_existing_batch.source_b_only_event_count,
            v_existing_batch.comparison_status::text,
            NULL::bigint,
            v_existing_batch.comparison_fingerprint_sha256;
        RETURN;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_discovery_batches AS legacy_batch
        WHERE legacy_batch.batch_id = p_batch_id
    ) THEN
        RETURN QUERY SELECT
            'CONFLICT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            v_comparison_fingerprint;
        RETURN;
    END IF;

    SELECT *
    INTO v_existing_batch
    FROM chain.chain_dual_discovery_batches AS conflict_batch
    WHERE conflict_batch.comparison_fingerprint_sha256 =
          v_comparison_fingerprint
      AND conflict_batch.outcome_status = 'RECORDED_CONFLICT';

    IF FOUND THEN
        RETURN QUERY SELECT
            'REPLAYED_CONFLICT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0,
            v_existing_batch.union_event_count,
            v_existing_batch.shared_event_count,
            v_existing_batch.source_a_only_event_count,
            v_existing_batch.source_b_only_event_count,
            v_existing_batch.comparison_status::text,
            NULL::bigint,
            v_existing_batch.comparison_fingerprint_sha256;
        RETURN;
    END IF;

    v_manifest_count := jsonb_array_length(p_source_a_manifest);
    v_source_a_event_count :=
        jsonb_array_length(p_source_a_events);
    v_source_b_event_count :=
        jsonb_array_length(p_source_b_events);

    SELECT count(*)::integer
    INTO v_shared_count
    FROM jsonb_array_elements(p_source_a_events) AS source_a(event_value)
    JOIN jsonb_array_elements(p_source_b_events) AS source_b(event_value)
      ON source_b.event_value ->> 'txid' =
         source_a.event_value ->> 'txid'
     AND source_b.event_value ->> 'event_index' =
         source_a.event_value ->> 'event_index';

    v_source_a_only_count :=
        v_source_a_event_count - v_shared_count;
    v_source_b_only_count :=
        v_source_b_event_count - v_shared_count;
    v_union_count :=
        v_source_a_event_count +
        v_source_b_event_count -
        v_shared_count;
    SELECT count(*)::integer
    INTO v_diverged_block_count
    FROM jsonb_array_elements(p_source_a_manifest)
         WITH ORDINALITY AS source_a(block_value, ordinal)
    JOIN jsonb_array_elements(p_source_b_manifest)
         WITH ORDINALITY AS source_b(block_value, ordinal)
      ON source_b.ordinal = source_a.ordinal
    WHERE source_a.block_value ->> 'transaction_count' <>
          source_b.block_value ->> 'transaction_count'
       OR chain.compute_tron_event_set_fingerprint_v2(
              p_source_a_events,
              (source_a.block_value ->> 'block_number')::bigint
          ) IS DISTINCT FROM
          chain.compute_tron_event_set_fingerprint_v2(
              p_source_b_events,
              (source_b.block_value ->> 'block_number')::bigint
          );

    -- Serialize every (provider group, height) historical comparison.  A/B
    -- UUID ordering is cohort-enforced, so all commits take these locks in
    -- the same order and no new witness can appear after the conflict fence.
    FOR v_index IN 0..v_manifest_count - 1 LOOP
        v_block_number :=
            (
                p_source_a_manifest -> v_index ->>
                'block_number'
            )::bigint;
        PERFORM pg_advisory_xact_lock(
            hashtextextended(
                p_source_a_provider_group_id::text ||
                ':' || v_block_number::text,
                27004
            )
        );
        PERFORM pg_advisory_xact_lock(
            hashtextextended(
                p_source_b_provider_group_id::text ||
                ':' || v_block_number::text,
                27004
            )
        );
    END LOOP;

    v_now := clock_timestamp();
    IF v_cursor.lease_expires_at <= v_now THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    -- Same-height solidified heads are identities; latest heads are only
    -- availability hints and may legitimately sit on transient forks.
    IF v_conflict_type IS NULL
       AND p_source_a_solidified_block =
          p_source_b_solidified_block
       AND p_source_a_solidified_block_hash <>
           p_source_b_solidified_block_hash
    THEN
        v_conflict_type := 'REORG_SUSPECTED';
        v_conflict_source_slot := NULL;
        v_conflict_block_number :=
            p_source_a_solidified_block;
        v_conflict_a_value := jsonb_build_object(
            'solidified_block',
            p_source_a_solidified_block::text,
            'solidified_block_hash',
            p_source_a_solidified_block_hash
        );
        v_conflict_b_value := jsonb_build_object(
            'solidified_block',
            p_source_b_solidified_block::text,
            'solidified_block_hash',
            p_source_b_solidified_block_hash
        );
        v_comparison_status := 'REORG_SUSPECTED';
    END IF;

    -- Cross-source transaction_count is deliberately not header identity.
    -- Equal headers with different complete transaction/event sets are a
    -- disputed union, not a hard conflict.
    IF v_conflict_type IS NULL THEN
        FOR v_index IN 0..v_manifest_count - 1 LOOP
            v_manifest_a_item := p_source_a_manifest -> v_index;
            v_manifest_b_item := p_source_b_manifest -> v_index;
            IF v_manifest_a_item ->> 'block_hash' <>
                  v_manifest_b_item ->> 'block_hash'
               OR v_manifest_a_item ->> 'parent_block_hash' <>
                  v_manifest_b_item ->> 'parent_block_hash'
               OR v_manifest_a_item ->> 'block_timestamp' <>
                  v_manifest_b_item ->> 'block_timestamp'
            THEN
                v_conflict_type := 'HEADER_MISMATCH';
                v_conflict_block_number :=
                    (v_manifest_a_item ->> 'block_number')::bigint;
                v_conflict_a_value := v_manifest_a_item;
                v_conflict_b_value := v_manifest_b_item;
                v_comparison_status := 'HEADER_CONFLICT';
                EXIT;
            END IF;
        END LOOP;
    END IF;

    IF v_conflict_type IS NULL THEN
        SELECT source_a.event_value, source_b.event_value
        INTO v_conflict_a_value, v_conflict_b_value
        FROM jsonb_array_elements(p_source_a_events)
             AS source_a(event_value)
        JOIN jsonb_array_elements(p_source_b_events)
             AS source_b(event_value)
          ON source_b.event_value ->> 'txid' =
             source_a.event_value ->> 'txid'
         AND source_b.event_value ->> 'event_index' =
             source_a.event_value ->> 'event_index'
        WHERE (
            source_a.event_value - 'raw_response_digest_sha256'
        ) IS DISTINCT FROM (
            source_b.event_value - 'raw_response_digest_sha256'
        )
        ORDER BY
            source_a.event_value ->> 'txid',
            (source_a.event_value ->> 'event_index')::integer
        LIMIT 1;

        IF FOUND THEN
            v_conflict_type := 'EVENT_FACT_MISMATCH';
            v_conflict_txid := v_conflict_a_value ->> 'txid';
            v_conflict_event_index :=
                (v_conflict_a_value ->> 'event_index')::integer;
            v_conflict_block_number :=
                (v_conflict_a_value ->> 'block_number')::bigint;
            v_comparison_status := 'EVENT_CONFLICT';
        END IF;
    END IF;

    IF v_conflict_type IS NULL THEN
        FOR v_index IN 0..v_manifest_count - 1 LOOP
            v_manifest_a_item := p_source_a_manifest -> v_index;
            v_manifest_b_item := p_source_b_manifest -> v_index;
            v_block_number :=
                (v_manifest_a_item ->> 'block_number')::bigint;
            v_event_set_a :=
                chain.compute_tron_event_set_fingerprint_v2(
                    p_source_a_events,
                    v_block_number
                );
            v_event_set_b :=
                chain.compute_tron_event_set_fingerprint_v2(
                    p_source_b_events,
                    v_block_number
                );

            SELECT
                observation.block_hash,
                to_jsonb(observation) - 'created_at' AS old_value
            INTO v_historical
            FROM chain.chain_dual_discovery_block_observations
                 AS observation
            WHERE observation.provider_group_id =
                  p_source_a_provider_group_id
              AND observation.block_number = v_block_number
              AND (
                  observation.block_hash <>
                      v_manifest_a_item ->> 'block_hash'
                  OR observation.parent_block_hash <>
                      v_manifest_a_item ->> 'parent_block_hash'
                  OR observation.block_timestamp <>
                      chain.parse_tron_discovery_timestamp_v1(
                          v_manifest_a_item ->> 'block_timestamp'
                      )
                  OR observation.transaction_count <>
                      (
                          v_manifest_a_item ->>
                          'transaction_count'
                      )::integer
                  OR observation.event_set_fingerprint_sha256
                     IS DISTINCT FROM v_event_set_a
              )
            ORDER BY observation.created_at, observation.batch_id
            LIMIT 1;

            IF FOUND THEN
                v_conflict_source_slot := 'A';
                v_conflict_block_number := v_block_number;
                v_conflict_a_value := jsonb_build_object(
                    'manifest_item',
                    v_manifest_a_item,
                    'event_set_fingerprint_sha256',
                    encode(v_event_set_a, 'hex')
                );
                v_conflict_b_value := v_historical.old_value;
                IF v_historical.block_hash <>
                      v_manifest_a_item ->> 'block_hash'
                THEN
                    v_conflict_type := 'REORG_SUSPECTED';
                    v_comparison_status := 'REORG_SUSPECTED';
                ELSE
                    v_conflict_type :=
                        'HISTORICAL_SOURCE_DRIFT';
                    v_comparison_status := 'SOURCE_DRIFT';
                END IF;
                EXIT;
            END IF;

            SELECT
                observation.block_hash,
                to_jsonb(observation) - 'created_at' AS old_value
            INTO v_historical
            FROM chain.chain_dual_discovery_block_observations
                 AS observation
            WHERE observation.provider_group_id =
                  p_source_b_provider_group_id
              AND observation.block_number = v_block_number
              AND (
                  observation.block_hash <>
                      v_manifest_b_item ->> 'block_hash'
                  OR observation.parent_block_hash <>
                      v_manifest_b_item ->> 'parent_block_hash'
                  OR observation.block_timestamp <>
                      chain.parse_tron_discovery_timestamp_v1(
                          v_manifest_b_item ->> 'block_timestamp'
                      )
                  OR observation.transaction_count <>
                      (
                          v_manifest_b_item ->>
                          'transaction_count'
                      )::integer
                  OR observation.event_set_fingerprint_sha256
                     IS DISTINCT FROM v_event_set_b
              )
            ORDER BY observation.created_at, observation.batch_id
            LIMIT 1;

            IF FOUND THEN
                v_conflict_source_slot := 'B';
                v_conflict_block_number := v_block_number;
                v_conflict_a_value := jsonb_build_object(
                    'manifest_item',
                    v_manifest_b_item,
                    'event_set_fingerprint_sha256',
                    encode(v_event_set_b, 'hex')
                );
                v_conflict_b_value := v_historical.old_value;
                IF v_historical.block_hash <>
                      v_manifest_b_item ->> 'block_hash'
                THEN
                    v_conflict_type := 'REORG_SUSPECTED';
                    v_comparison_status := 'REORG_SUSPECTED';
                ELSE
                    v_conflict_type :=
                        'HISTORICAL_SOURCE_DRIFT';
                    v_comparison_status := 'SOURCE_DRIFT';
                END IF;
                EXIT;
            END IF;
        END LOOP;
    END IF;

    -- A committed replay scope is unique.  If all richer header/event/history
    -- checks above found no more specific reason but the normalized semantic
    -- comparison differs, retain the changed fact set as SOURCE_DRIFT instead
    -- of attempting a second normal commit under the same rewind key.
    IF v_conflict_type IS NULL
       AND v_existing_committed_batch.batch_id IS NOT NULL
       AND v_existing_committed_batch.comparison_fingerprint_sha256 <>
           v_comparison_fingerprint
    THEN
        v_conflict_type := 'HISTORICAL_SOURCE_DRIFT';
        v_conflict_source_slot := NULL;
        v_conflict_block_number := p_scan_from_block;
        v_conflict_a_value := jsonb_build_object(
            'committed_batch_id',
            v_existing_committed_batch.batch_id::text,
            'comparison_fingerprint_sha256',
            encode(
                v_existing_committed_batch.comparison_fingerprint_sha256,
                'hex'
            )
        );
        v_conflict_b_value := jsonb_build_object(
            'submitted_batch_id',
            p_batch_id::text,
            'comparison_fingerprint_sha256',
            encode(v_comparison_fingerprint, 'hex')
        );
        v_comparison_status := 'SOURCE_DRIFT';
    END IF;

    SELECT COALESCE(
               jsonb_agg(
                   selected.event_value
                   ORDER BY
                       (
                           selected.event_value ->>
                           'block_number'
                       )::bigint,
                       selected.event_value ->> 'txid',
                       (
                           selected.event_value ->>
                           'event_index'
                       )::integer
               ),
               '[]'::jsonb
           )
    INTO v_union_events
    FROM (
        SELECT DISTINCT ON (
            candidate.event_value ->> 'txid',
            candidate.event_value ->> 'event_index'
        ) candidate.event_value
        FROM (
            SELECT source_a.event_value, 'A'::text AS source_slot
            FROM jsonb_array_elements(p_source_a_events)
                 AS source_a(event_value)
            UNION ALL
            SELECT source_b.event_value, 'B'::text AS source_slot
            FROM jsonb_array_elements(p_source_b_events)
                 AS source_b(event_value)
        ) AS candidate
        ORDER BY
            candidate.event_value ->> 'txid',
            candidate.event_value ->> 'event_index',
            candidate.source_slot
    ) AS selected;

    -- Existing transaction facts are part of the same pre-write conflict
    -- fence.  A legacy NULL provenance or immutable drift is retained as a
    -- conflict batch instead of being silently returned without evidence.
    IF v_conflict_type IS NULL THEN
        FOR v_index IN 0..v_union_count - 1 LOOP
            v_item := v_union_events -> v_index;
            v_event_fingerprint :=
                chain.compute_tron_usdt_transfer_event_fingerprint_v1(
                    v_item ->> 'txid',
                    (v_item ->> 'event_index')::integer,
                    (v_item ->> 'block_number')::bigint,
                    v_item ->> 'block_hash',
                    chain.parse_tron_discovery_timestamp_v1(
                        v_item ->> 'block_timestamp'
                    ),
                    decode(
                        v_item ->> 'token_contract_canonical',
                        'hex'
                    ),
                    decode(
                        v_item ->> 'from_address_canonical',
                        'hex'
                    ),
                    decode(
                        v_item ->> 'to_address_canonical',
                        'hex'
                    ),
                    (v_item ->> 'amount_atomic')::numeric
                );
            IF NOT EXISTS (
                SELECT 1
                FROM wallet.wallets AS wallet_row
                WHERE wallet_row.chain_asset_id =
                      v_cursor.chain_asset_id
                  AND wallet_row.address =
                      v_item ->> 'to_address'
                  AND wallet_row.address_canonical =
                      decode(
                          v_item ->> 'to_address_canonical',
                          'hex'
                      )
            ) THEN
                RETURN QUERY SELECT
                    'INVALID_ARGUMENT'::text,
                    p_cursor_id,
                    p_lease_generation,
                    0, 0, 0, 0, 0, 0, 0,
                    NULL::text,
                    NULL::bigint,
                    NULL::bytea;
                RETURN;
            END IF;
            PERFORM pg_advisory_xact_lock(
                hashtextextended(
                    'TRON:' || (v_item ->> 'txid') || ':' ||
                    (v_item ->> 'event_index'),
                    27003
                )
            );
            SELECT *
            INTO v_existing_transaction
            FROM chain.blockchain_transactions AS transaction_state
            WHERE transaction_state.network = 'TRON'
              AND transaction_state.txid = v_item ->> 'txid'
              AND transaction_state.event_index =
                  (v_item ->> 'event_index')::integer
            FOR UPDATE;

            IF FOUND
               AND (
                   v_existing_transaction.chain_asset_id
                      IS DISTINCT FROM v_cursor.chain_asset_id
                   OR v_existing_transaction.block_number
                      IS DISTINCT FROM
                      (v_item ->> 'block_number')::bigint
                   OR v_existing_transaction.block_hash
                      IS DISTINCT FROM v_item ->> 'block_hash'
                   OR v_existing_transaction.block_timestamp
                      IS DISTINCT FROM
                      chain.parse_tron_discovery_timestamp_v1(
                          v_item ->> 'block_timestamp'
                      )
                   OR v_existing_transaction.token_contract
                      IS DISTINCT FROM
                      v_item ->> 'token_contract'
                   OR v_existing_transaction.from_address
                      IS DISTINCT FROM v_item ->> 'from_address'
                   OR v_existing_transaction.to_address
                      IS DISTINCT FROM v_item ->> 'to_address'
                   OR v_existing_transaction.from_address_canonical
                      IS DISTINCT FROM decode(
                          v_item ->> 'from_address_canonical',
                          'hex'
                      )
                   OR v_existing_transaction.to_address_canonical
                      IS DISTINCT FROM decode(
                          v_item ->> 'to_address_canonical',
                          'hex'
                      )
                   OR v_existing_transaction.amount_atomic
                      IS DISTINCT FROM
                      (v_item ->> 'amount_atomic')::numeric
                   OR v_existing_transaction.transaction_status
                      IS DISTINCT FROM 'SUCCESS'
                   OR v_existing_transaction.discovery_contract_version
                      NOT IN (1, 2)
                   OR v_existing_transaction.discovery_provider_group_id
                      IS NULL
                   OR v_existing_transaction.discovery_provider_id
                      IS NULL
                   OR v_existing_transaction.discovery_endpoint_id
                      IS NULL
                   OR v_existing_transaction.discovery_event_fingerprint_sha256
                      IS DISTINCT FROM v_event_fingerprint
               )
            THEN
                v_conflict_type := 'TX_FACT_MISMATCH';
                v_conflict_source_slot := NULL;
                v_conflict_block_number :=
                    (v_item ->> 'block_number')::bigint;
                v_conflict_txid := v_item ->> 'txid';
                v_conflict_event_index :=
                    (v_item ->> 'event_index')::integer;
                v_conflict_a_value := v_item;
                v_conflict_b_value :=
                    to_jsonb(v_existing_transaction) -
                    ARRAY[
                        'raw_payload',
                        'created_at',
                        'last_seen_at'
                    ];
                v_comparison_status := 'EVENT_CONFLICT';
                EXIT;
            END IF;
        END LOOP;
    END IF;

    -- A conflict is an unresolved safety latch for the exact audited
    -- discovery generation.  It cannot be cleared merely by restarting a
    -- watcher, returning to an older provider head, or scanning a new scope.
    -- Recovery requires an explicitly re-audited cohort/config generation
    -- (and therefore a new leased snapshot).  Current calls that independently
    -- discover a conflict still proceed to record their own witness below.
    IF v_conflict_type IS NULL THEN
        SELECT conflict_batch.*
        INTO v_existing_batch
        FROM chain.chain_dual_discovery_batches AS conflict_batch
        WHERE conflict_batch.cursor_id = p_cursor_id
          AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
          AND conflict_batch.discovery_cohort_id =
              v_cursor.leased_discovery_cohort_id
          AND conflict_batch.discovery_cohort_config_version =
              v_cursor.leased_discovery_cohort_config_version
          AND conflict_batch.independence_evidence_sha256 =
              v_cursor.leased_independence_evidence_sha256
          AND conflict_batch.independence_checked_at =
              v_cursor.leased_independence_checked_at
          AND conflict_batch.independence_valid_until =
              v_cursor.leased_independence_valid_until
          AND conflict_batch.source_a_provider_group_id =
              p_source_a_provider_group_id
          AND conflict_batch.source_a_provider_group_config_version =
              p_source_a_provider_group_config_version
          AND conflict_batch.source_b_provider_group_id =
              p_source_b_provider_group_id
          AND conflict_batch.source_b_provider_group_config_version =
              p_source_b_provider_group_config_version
        ORDER BY conflict_batch.recorded_at, conflict_batch.batch_id
        LIMIT 1;

        IF FOUND THEN
            v_now := clock_timestamp();
            IF v_cursor.lease_expires_at <= v_now THEN
                RETURN QUERY SELECT
                    'STALE_LEASE'::text,
                    p_cursor_id,
                    p_lease_generation,
                    0, 0, 0, 0, 0, 0, 0,
                    NULL::text,
                    NULL::bigint,
                    NULL::bytea;
                RETURN;
            END IF;

            RETURN QUERY SELECT
                'REPLAYED_CONFLICT'::text,
                p_cursor_id,
                p_lease_generation,
                0, 0, 0,
                v_existing_batch.union_event_count,
                v_existing_batch.shared_event_count,
                v_existing_batch.source_a_only_event_count,
                v_existing_batch.source_b_only_event_count,
                v_existing_batch.comparison_status::text,
                NULL::bigint,
                v_existing_batch.comparison_fingerprint_sha256;
            RETURN;
        END IF;
    END IF;

    IF v_conflict_type IS NULL
       AND v_existing_committed_batch.batch_id IS NOT NULL
       AND v_existing_committed_batch.comparison_fingerprint_sha256 =
           v_comparison_fingerprint
    THEN
        -- A normal rewind replay is permitted only after every provider-height
        -- history, event-set, transaction-count, and immutable transaction
        -- fence above has run under its ordered advisory locks.  Otherwise an
        -- older committed comparison could make a later conflict observation
        -- disappear behind the no-op path.
        v_now := clock_timestamp();
        IF v_cursor.lease_expires_at <= v_now THEN
            RETURN QUERY SELECT
                'STALE_LEASE'::text,
                p_cursor_id,
                p_lease_generation,
                0, 0, 0, 0, 0, 0, 0,
                NULL::text,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        -- The safe replay remains a true no-op: release only this exact
        -- current lease.  Do not append evidence, touch chain facts/probes,
        -- update success health, or move the cursor in either direction.
        UPDATE chain.chain_scan_cursors AS cursor_state
        SET lease_owner = NULL,
            lease_expires_at = NULL,
            leased_at = NULL,
            leased_scan_from_block = NULL,
            leased_scan_through_block = NULL,
            leased_discovery_cohort_id = NULL,
            leased_discovery_cohort_config_version = NULL,
            leased_independence_evidence_sha256 = NULL,
            leased_independence_checked_at = NULL,
            leased_independence_valid_until = NULL,
            leased_provider_group_id = NULL,
            leased_provider_group_config_version = NULL,
            leased_provider_id = NULL,
            leased_provider_config_version = NULL,
            leased_endpoint_id = NULL,
            leased_endpoint_config_version = NULL,
            leased_secondary_provider_group_id = NULL,
            leased_secondary_provider_group_config_version = NULL,
            leased_secondary_provider_id = NULL,
            leased_secondary_provider_config_version = NULL,
            leased_secondary_endpoint_id = NULL,
            leased_secondary_endpoint_config_version = NULL,
            leased_target_count = NULL,
            leased_target_fingerprint_sha256 = NULL,
            version = cursor_state.version + 1,
            updated_at = v_now
        WHERE cursor_state.id = p_cursor_id;

        RETURN QUERY SELECT
            'REPLAYED'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0,
            v_existing_committed_batch.union_event_count,
            v_existing_committed_batch.shared_event_count,
            v_existing_committed_batch.source_a_only_event_count,
            v_existing_committed_batch.source_b_only_event_count,
            v_existing_committed_batch.comparison_status::text,
            v_cursor.next_block_number,
            v_comparison_fingerprint;
        RETURN;
    END IF;

    IF v_conflict_type IS NOT NULL THEN
        v_now := clock_timestamp();
        IF v_cursor.lease_expires_at <= v_now THEN
            RETURN QUERY SELECT
                'STALE_LEASE'::text,
                p_cursor_id,
                p_lease_generation,
                0, 0, 0, 0, 0, 0, 0,
                NULL::text,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        IF (
            SELECT count(*)
            FROM chain.chain_dual_discovery_batches AS prior_conflict
            WHERE prior_conflict.cursor_id = p_cursor_id
              AND prior_conflict.scan_from_block =
                  p_scan_from_block
              AND prior_conflict.scan_through_block =
                  p_scan_through_block
              AND prior_conflict.source_a_provider_group_id =
                  p_source_a_provider_group_id
              AND prior_conflict.source_b_provider_group_id =
                  p_source_b_provider_group_id
              AND prior_conflict.outcome_status =
                  'RECORDED_CONFLICT'
        ) >= 16 THEN
            RETURN QUERY SELECT
                'CONFLICT_LIMIT_REACHED'::text,
                p_cursor_id,
                p_lease_generation,
                0, 0, 0,
                v_union_count,
                v_shared_count,
                v_source_a_only_count,
                v_source_b_only_count,
                v_comparison_status::text,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        v_conflict_witness_fingerprint := public.digest(
            convert_to(
                jsonb_build_object(
                    'contract',
                    'w2cpay-tron-conflict-witness-v2',
                    'comparison_fingerprint_sha256',
                    encode(v_comparison_fingerprint, 'hex'),
                    'conflict_type',
                    v_conflict_type,
                    'source_slot',
                    v_conflict_source_slot,
                    'block_number',
                    CASE
                        WHEN v_conflict_block_number IS NULL
                            THEN NULL
                        ELSE v_conflict_block_number::text
                    END,
                    'txid',
                    v_conflict_txid,
                    'event_index',
                    CASE
                        WHEN v_conflict_event_index IS NULL
                            THEN NULL
                        ELSE v_conflict_event_index::text
                    END,
                    'source_a_value',
                    v_conflict_a_value,
                    'source_b_value',
                    v_conflict_b_value
                )::text,
                'UTF8'
            ),
            'sha256'
        );

        v_now := clock_timestamp();
        IF v_cursor.lease_expires_at <= v_now THEN
            RETURN QUERY SELECT
                'STALE_LEASE'::text,
                p_cursor_id,
                p_lease_generation,
                0, 0, 0, 0, 0, 0, 0,
                NULL::text,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        INSERT INTO chain.chain_dual_discovery_batches (
            batch_id,
            cursor_id,
            chain_asset_id,
            lease_generation,
            discovery_cohort_id,
            discovery_cohort_config_version,
            independence_evidence_sha256,
            independence_checked_at,
            independence_valid_until,
            network_identity,
            scan_from_block,
            scan_through_block,
            manifest_block_count,
            source_a_provider_group_id,
            source_a_provider_group_config_version,
            source_a_operator_key_snapshot,
            source_a_trust_domain_snapshot,
            source_a_provider_id,
            source_a_provider_config_version,
            source_a_endpoint_id,
            source_a_endpoint_config_version,
            source_a_endpoint_authority_snapshot,
            source_a_latest_block,
            source_a_latest_block_hash,
            source_a_solidified_block,
            source_a_solidified_block_hash,
            source_a_event_count,
            source_a_observation_fingerprint_sha256,
            source_b_provider_group_id,
            source_b_provider_group_config_version,
            source_b_operator_key_snapshot,
            source_b_trust_domain_snapshot,
            source_b_provider_id,
            source_b_provider_config_version,
            source_b_endpoint_id,
            source_b_endpoint_config_version,
            source_b_endpoint_authority_snapshot,
            source_b_latest_block,
            source_b_latest_block_hash,
            source_b_solidified_block,
            source_b_solidified_block_hash,
            source_b_event_count,
            source_b_observation_fingerprint_sha256,
            union_event_count,
            shared_event_count,
            source_a_only_event_count,
            source_b_only_event_count,
            diverged_block_count,
            inserted_transaction_count,
            replayed_transaction_count,
            initialized_probe_count,
            outcome_status,
            comparison_status,
            committed_next_block_number,
            replay_scope_fingerprint_sha256,
            comparison_fingerprint_sha256,
            batch_fingerprint_sha256,
            recorded_at
        ) VALUES (
            p_batch_id,
            p_cursor_id,
            v_cursor.chain_asset_id,
            p_lease_generation,
            v_cohort.id,
            v_cohort.config_version,
            v_cohort.independence_evidence_sha256,
            v_cohort.independence_checked_at,
            v_cohort.independence_valid_until,
            p_network_identity,
            p_scan_from_block,
            p_scan_through_block,
            v_manifest_count,
            p_source_a_provider_group_id,
            p_source_a_provider_group_config_version,
            v_source_a.operator_key,
            v_source_a.trust_domain,
            p_source_a_provider_id,
            p_source_a_provider_config_version,
            p_source_a_endpoint_id,
            p_source_a_endpoint_config_version,
            v_source_a.authority,
            p_source_a_latest_block,
            p_source_a_latest_block_hash,
            p_source_a_solidified_block,
            p_source_a_solidified_block_hash,
            v_source_a_event_count,
            v_source_a_observation_fingerprint,
            p_source_b_provider_group_id,
            p_source_b_provider_group_config_version,
            v_source_b.operator_key,
            v_source_b.trust_domain,
            p_source_b_provider_id,
            p_source_b_provider_config_version,
            p_source_b_endpoint_id,
            p_source_b_endpoint_config_version,
            v_source_b.authority,
            p_source_b_latest_block,
            p_source_b_latest_block_hash,
            p_source_b_solidified_block,
            p_source_b_solidified_block_hash,
            v_source_b_event_count,
            v_source_b_observation_fingerprint,
            v_union_count,
            v_shared_count,
            v_source_a_only_count,
            v_source_b_only_count,
            v_diverged_block_count,
            0,
            0,
            0,
            'RECORDED_CONFLICT',
            v_comparison_status,
            NULL,
            v_replay_scope_fingerprint,
            v_comparison_fingerprint,
            v_batch_fingerprint,
            v_now
        );

        PERFORM chain.insert_tron_dual_source_observations_v2(
            p_batch_id,
            'A',
            p_source_a_provider_group_id,
            p_source_a_provider_group_config_version,
            v_source_a.operator_key,
            v_source_a.trust_domain,
            p_source_a_provider_id,
            p_source_a_provider_config_version,
            p_source_a_endpoint_id,
            p_source_a_endpoint_config_version,
            v_source_a.authority,
            p_source_a_latest_block,
            p_source_a_latest_block_hash,
            p_source_a_solidified_block,
            p_source_a_solidified_block_hash,
            p_source_a_manifest,
            p_source_a_events,
            p_source_b_manifest,
            p_source_b_events,
            'RECORDED_CONFLICT',
            v_comparison_status
        );
        PERFORM chain.insert_tron_dual_source_observations_v2(
            p_batch_id,
            'B',
            p_source_b_provider_group_id,
            p_source_b_provider_group_config_version,
            v_source_b.operator_key,
            v_source_b.trust_domain,
            p_source_b_provider_id,
            p_source_b_provider_config_version,
            p_source_b_endpoint_id,
            p_source_b_endpoint_config_version,
            v_source_b.authority,
            p_source_b_latest_block,
            p_source_b_latest_block_hash,
            p_source_b_solidified_block,
            p_source_b_solidified_block_hash,
            p_source_b_manifest,
            p_source_b_events,
            p_source_a_manifest,
            p_source_a_events,
            'RECORDED_CONFLICT',
            v_comparison_status
        );

        INSERT INTO chain.chain_dual_discovery_conflict_witnesses (
            batch_id,
            conflict_type,
            source_slot,
            block_number,
            txid,
            event_index,
            source_a_value,
            source_b_value,
            witness_fingerprint_sha256
        ) VALUES (
            p_batch_id,
            v_conflict_type,
            v_conflict_source_slot,
            v_conflict_block_number,
            v_conflict_txid,
            v_conflict_event_index,
            v_conflict_a_value,
            v_conflict_b_value,
            v_conflict_witness_fingerprint
        );

        RETURN QUERY SELECT
            'RECORDED_CONFLICT'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0,
            v_union_count,
            v_shared_count,
            v_source_a_only_count,
            v_source_b_only_count,
            v_comparison_status::text,
            NULL::bigint,
            v_comparison_fingerprint;
        RETURN;
    END IF;

    v_now := clock_timestamp();
    IF v_cursor.lease_expires_at <= v_now THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            p_cursor_id,
            p_lease_generation,
            0, 0, 0, 0, 0, 0, 0,
            NULL::text,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    FOR v_index IN 0..v_union_count - 1 LOOP
        v_item := v_union_events -> v_index;
        SELECT source_a.event_value
        INTO v_a_item
        FROM jsonb_array_elements(p_source_a_events)
             AS source_a(event_value)
        WHERE source_a.event_value ->> 'txid' =
              v_item ->> 'txid'
          AND source_a.event_value ->> 'event_index' =
              v_item ->> 'event_index';
        SELECT source_b.event_value
        INTO v_b_item
        FROM jsonb_array_elements(p_source_b_events)
             AS source_b(event_value)
        WHERE source_b.event_value ->> 'txid' =
              v_item ->> 'txid'
          AND source_b.event_value ->> 'event_index' =
              v_item ->> 'event_index';

        v_event_fingerprint :=
            chain.compute_tron_usdt_transfer_event_fingerprint_v1(
                v_item ->> 'txid',
                (v_item ->> 'event_index')::integer,
                (v_item ->> 'block_number')::bigint,
                v_item ->> 'block_hash',
                chain.parse_tron_discovery_timestamp_v1(
                    v_item ->> 'block_timestamp'
                ),
                decode(v_item ->> 'token_contract_canonical', 'hex'),
                decode(v_item ->> 'from_address_canonical', 'hex'),
                decode(v_item ->> 'to_address_canonical', 'hex'),
                (v_item ->> 'amount_atomic')::numeric
            );

        SELECT *
        INTO v_existing_transaction
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.network = 'TRON'
          AND transaction_state.txid = v_item ->> 'txid'
          AND transaction_state.event_index =
              (v_item ->> 'event_index')::integer
        FOR UPDATE;

        IF FOUND THEN
            v_transaction_id := v_existing_transaction.id;
            v_replayed := v_replayed + 1;
        ELSE
            INSERT INTO chain.blockchain_transactions (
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
                created_at,
                discovery_contract_version,
                discovery_provider_group_id,
                discovery_provider_group_config_version,
                discovery_provider_id,
                discovery_provider_config_version,
                discovery_endpoint_id,
                discovery_endpoint_config_version,
                discovery_event_fingerprint_sha256,
                raw_response_digest_sha256,
                last_seen_at
            ) VALUES (
                'TRON',
                v_cursor.chain_asset_id,
                v_item ->> 'txid',
                (v_item ->> 'event_index')::integer,
                (v_item ->> 'block_number')::bigint,
                v_item ->> 'block_hash',
                v_item ->> 'token_contract',
                v_item ->> 'from_address',
                v_item ->> 'to_address',
                decode(v_item ->> 'from_address_canonical', 'hex'),
                decode(v_item ->> 'to_address_canonical', 'hex'),
                (v_item ->> 'amount_atomic')::numeric / 1000000,
                (v_item ->> 'amount_atomic')::numeric,
                'SUCCESS',
                'OBSERVED',
                'PENDING',
                'UNMATCHED',
                chain.parse_tron_discovery_timestamp_v1(
                    v_item ->> 'block_timestamp'
                ),
                jsonb_build_object(
                    'contract',
                    'w2cpay-tron-dual-union-event-v2',
                    'comparison_fingerprint_sha256',
                    encode(v_comparison_fingerprint, 'hex'),
                    'observation_status',
                    CASE
                        WHEN v_a_item IS NOT NULL
                         AND v_b_item IS NOT NULL
                            THEN 'SHARED'
                        WHEN v_a_item IS NOT NULL
                            THEN 'SOURCE_A_ONLY'
                        ELSE 'SOURCE_B_ONLY'
                    END
                ),
                v_now,
                v_now,
                2,
                CASE WHEN v_a_item IS NOT NULL
                    THEN p_source_a_provider_group_id
                    ELSE p_source_b_provider_group_id END,
                CASE WHEN v_a_item IS NOT NULL
                    THEN p_source_a_provider_group_config_version
                    ELSE p_source_b_provider_group_config_version END,
                CASE WHEN v_a_item IS NOT NULL
                    THEN p_source_a_provider_id
                    ELSE p_source_b_provider_id END,
                CASE WHEN v_a_item IS NOT NULL
                    THEN p_source_a_provider_config_version
                    ELSE p_source_b_provider_config_version END,
                CASE WHEN v_a_item IS NOT NULL
                    THEN p_source_a_endpoint_id
                    ELSE p_source_b_endpoint_id END,
                CASE WHEN v_a_item IS NOT NULL
                    THEN p_source_a_endpoint_config_version
                    ELSE p_source_b_endpoint_config_version END,
                v_event_fingerprint,
                decode(
                    COALESCE(v_a_item, v_b_item) ->>
                        'raw_response_digest_sha256',
                    'hex'
                ),
                v_now
            )
            RETURNING id INTO v_transaction_id;
            v_inserted := v_inserted + 1;
        END IF;

        INSERT INTO chain.chain_finality_probe_states (
            blockchain_transaction_id,
            provider_group_id,
            policy_version,
            provider_group_config_version,
            probe_status,
            next_probe_at,
            updated_at
        )
        SELECT
            v_transaction_id,
            provider_group.id,
            v_policy.policy_version,
            provider_group.config_version,
            'READY',
            v_now,
            v_now
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.network = 'TRON'
          AND provider_group.chain_id = 'mainnet'
          AND provider_group.status = 'ACTIVE'
          AND EXISTS (
              SELECT 1
              FROM chain.chain_providers AS provider_state
              JOIN chain.chain_provider_endpoints AS endpoint
                ON endpoint.provider_id = provider_state.id
              WHERE provider_state.provider_group_id =
                    provider_group.id
                AND provider_state.status = 'ACTIVE'
                AND provider_state.purpose IN ('FINALITY', 'BOTH')
                AND endpoint.status = 'ACTIVE'
          )
        ON CONFLICT (
            blockchain_transaction_id,
            provider_group_id
        ) DO NOTHING;
        GET DIAGNOSTICS v_row_count = ROW_COUNT;
        v_initialized := v_initialized + v_row_count;
    END LOOP;

    v_comparison_status := CASE
        WHEN v_source_a_only_count + v_source_b_only_count > 0
          OR v_diverged_block_count > 0
            THEN 'DISPUTED'
        ELSE 'AGREED'
    END;

    INSERT INTO chain.chain_dual_discovery_batches (
        batch_id, cursor_id, chain_asset_id, lease_generation,
        discovery_cohort_id, discovery_cohort_config_version,
        independence_evidence_sha256, independence_checked_at,
        independence_valid_until, network_identity,
        scan_from_block, scan_through_block, manifest_block_count,
        source_a_provider_group_id,
        source_a_provider_group_config_version,
        source_a_operator_key_snapshot,
        source_a_trust_domain_snapshot,
        source_a_provider_id, source_a_provider_config_version,
        source_a_endpoint_id, source_a_endpoint_config_version,
        source_a_endpoint_authority_snapshot,
        source_a_latest_block, source_a_latest_block_hash,
        source_a_solidified_block, source_a_solidified_block_hash,
        source_a_event_count,
        source_a_observation_fingerprint_sha256,
        source_b_provider_group_id,
        source_b_provider_group_config_version,
        source_b_operator_key_snapshot,
        source_b_trust_domain_snapshot,
        source_b_provider_id, source_b_provider_config_version,
        source_b_endpoint_id, source_b_endpoint_config_version,
        source_b_endpoint_authority_snapshot,
        source_b_latest_block, source_b_latest_block_hash,
        source_b_solidified_block, source_b_solidified_block_hash,
        source_b_event_count,
        source_b_observation_fingerprint_sha256,
        union_event_count, shared_event_count,
        source_a_only_event_count, source_b_only_event_count,
        diverged_block_count,
        inserted_transaction_count, replayed_transaction_count,
        initialized_probe_count, outcome_status, comparison_status,
        committed_next_block_number,
        replay_scope_fingerprint_sha256,
        comparison_fingerprint_sha256, batch_fingerprint_sha256,
        recorded_at
    ) VALUES (
        p_batch_id, p_cursor_id, v_cursor.chain_asset_id,
        p_lease_generation, v_cohort.id, v_cohort.config_version,
        v_cohort.independence_evidence_sha256,
        v_cohort.independence_checked_at,
        v_cohort.independence_valid_until, p_network_identity,
        p_scan_from_block, p_scan_through_block, v_manifest_count,
        p_source_a_provider_group_id,
        p_source_a_provider_group_config_version,
        v_source_a.operator_key, v_source_a.trust_domain,
        p_source_a_provider_id, p_source_a_provider_config_version,
        p_source_a_endpoint_id, p_source_a_endpoint_config_version,
        v_source_a.authority, p_source_a_latest_block,
        p_source_a_latest_block_hash, p_source_a_solidified_block,
        p_source_a_solidified_block_hash, v_source_a_event_count,
        v_source_a_observation_fingerprint,
        p_source_b_provider_group_id,
        p_source_b_provider_group_config_version,
        v_source_b.operator_key, v_source_b.trust_domain,
        p_source_b_provider_id, p_source_b_provider_config_version,
        p_source_b_endpoint_id, p_source_b_endpoint_config_version,
        v_source_b.authority, p_source_b_latest_block,
        p_source_b_latest_block_hash, p_source_b_solidified_block,
        p_source_b_solidified_block_hash, v_source_b_event_count,
        v_source_b_observation_fingerprint,
        v_union_count, v_shared_count,
        v_source_a_only_count, v_source_b_only_count,
        v_diverged_block_count,
        v_inserted, v_replayed, v_initialized,
        'COMMITTED', v_comparison_status,
        greatest(v_cursor.next_block_number, p_scan_through_block + 1),
        v_replay_scope_fingerprint,
        v_comparison_fingerprint, v_batch_fingerprint, v_now
    );

    PERFORM chain.insert_tron_dual_source_observations_v2(
        p_batch_id, 'A',
        p_source_a_provider_group_id,
        p_source_a_provider_group_config_version,
        v_source_a.operator_key, v_source_a.trust_domain,
        p_source_a_provider_id, p_source_a_provider_config_version,
        p_source_a_endpoint_id, p_source_a_endpoint_config_version,
        v_source_a.authority, p_source_a_latest_block,
        p_source_a_latest_block_hash, p_source_a_solidified_block,
        p_source_a_solidified_block_hash,
        p_source_a_manifest, p_source_a_events,
        p_source_b_manifest, p_source_b_events,
        'COMMITTED', NULL
    );
    PERFORM chain.insert_tron_dual_source_observations_v2(
        p_batch_id, 'B',
        p_source_b_provider_group_id,
        p_source_b_provider_group_config_version,
        v_source_b.operator_key, v_source_b.trust_domain,
        p_source_b_provider_id, p_source_b_provider_config_version,
        p_source_b_endpoint_id, p_source_b_endpoint_config_version,
        v_source_b.authority, p_source_b_latest_block,
        p_source_b_latest_block_hash, p_source_b_solidified_block,
        p_source_b_solidified_block_hash,
        p_source_b_manifest, p_source_b_events,
        p_source_a_manifest, p_source_a_events,
        'COMMITTED', NULL
    );

    FOR v_index IN 0..v_union_count - 1 LOOP
        v_item := v_union_events -> v_index;
        SELECT
            transaction_state.id,
            transaction_state.discovery_event_fingerprint_sha256
        INTO v_transaction_id, v_event_fingerprint
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.network = 'TRON'
          AND transaction_state.txid = v_item ->> 'txid'
          AND transaction_state.event_index =
              (v_item ->> 'event_index')::integer;
        SELECT observation.observation_fingerprint_sha256
        INTO v_observation_a
        FROM chain.chain_dual_discovery_event_observations AS observation
        WHERE observation.batch_id = p_batch_id
          AND observation.source_slot = 'A'
          AND observation.txid = v_item ->> 'txid'
          AND observation.event_index =
              (v_item ->> 'event_index')::integer;
        SELECT observation.observation_fingerprint_sha256
        INTO v_observation_b
        FROM chain.chain_dual_discovery_event_observations AS observation
        WHERE observation.batch_id = p_batch_id
          AND observation.source_slot = 'B'
          AND observation.txid = v_item ->> 'txid'
          AND observation.event_index =
              (v_item ->> 'event_index')::integer;
        INSERT INTO chain.chain_dual_discovery_event_decisions (
            batch_id, blockchain_transaction_id, txid, event_index,
            observation_status,
            source_a_observation_fingerprint_sha256,
            source_b_observation_fingerprint_sha256,
            fact_fingerprint_sha256
        ) VALUES (
            p_batch_id, v_transaction_id, v_item ->> 'txid',
            (v_item ->> 'event_index')::integer,
            CASE
                WHEN v_observation_a IS NOT NULL
                 AND v_observation_b IS NOT NULL THEN 'SHARED'
                WHEN v_observation_a IS NOT NULL THEN 'SOURCE_A_ONLY'
                ELSE 'SOURCE_B_ONLY'
            END,
            v_observation_a, v_observation_b, v_event_fingerprint
        );
    END LOOP;

    v_last_manifest := p_source_a_manifest -> (v_manifest_count - 1);
    UPDATE chain.chain_scan_cursors AS cursor_state
    SET next_block_number = greatest(
            cursor_state.next_block_number,
            p_scan_through_block + 1
        ),
        next_claim_at = v_now,
        lease_owner = NULL, lease_expires_at = NULL,
        leased_at = NULL, leased_scan_from_block = NULL,
        leased_scan_through_block = NULL,
        leased_discovery_cohort_id = NULL,
        leased_discovery_cohort_config_version = NULL,
        leased_independence_evidence_sha256 = NULL,
        leased_independence_checked_at = NULL,
        leased_independence_valid_until = NULL,
        leased_provider_group_id = NULL,
        leased_provider_group_config_version = NULL,
        leased_provider_id = NULL,
        leased_provider_config_version = NULL,
        leased_endpoint_id = NULL,
        leased_endpoint_config_version = NULL,
        leased_secondary_provider_group_id = NULL,
        leased_secondary_provider_group_config_version = NULL,
        leased_secondary_provider_id = NULL,
        leased_secondary_provider_config_version = NULL,
        leased_secondary_endpoint_id = NULL,
        leased_secondary_endpoint_config_version = NULL,
        leased_target_count = NULL,
        leased_target_fingerprint_sha256 = NULL,
        last_failed_endpoint_id = NULL,
        last_failed_secondary_endpoint_id = NULL,
        last_batch_id = p_batch_id,
        last_batch_fingerprint_sha256 = v_comparison_fingerprint,
        last_committed_from_block = p_scan_from_block,
        last_committed_through_block = p_scan_through_block,
        last_committed_block_hash = v_last_manifest ->> 'block_hash',
        last_provider_latest_block = least(
            p_source_a_latest_block,
            p_source_b_latest_block
        ),
        last_provider_solidified_block = least(
            p_source_a_solidified_block,
            p_source_b_solidified_block
        ),
        last_event_count = v_union_count,
        last_success_at = v_now,
        consecutive_failures = 0,
        last_error_at = NULL,
        last_error_code = NULL,
        version = cursor_state.version + 1,
        updated_at = v_now
    WHERE cursor_state.id = p_cursor_id
    RETURNING cursor_state.next_block_number INTO v_next_block;

    RETURN QUERY SELECT
        'COMMITTED'::text, p_cursor_id, p_lease_generation,
        v_inserted, v_replayed, v_initialized,
        v_union_count, v_shared_count,
        v_source_a_only_count, v_source_b_only_count,
        v_comparison_status::text, v_next_block,
        v_comparison_fingerprint;
END
$function$;

CREATE FUNCTION chain.insert_tron_dual_source_observations_v2(
    p_batch_id uuid,
    p_source_slot char,
    p_provider_group_id uuid,
    p_provider_group_config_version integer,
    p_operator_key varchar,
    p_trust_domain varchar,
    p_provider_id uuid,
    p_provider_config_version integer,
    p_endpoint_id uuid,
    p_endpoint_config_version integer,
    p_endpoint_authority varchar,
    p_latest_block bigint,
    p_latest_block_hash varchar,
    p_solidified_block bigint,
    p_solidified_block_hash varchar,
    p_manifest jsonb,
    p_events jsonb,
    p_peer_manifest jsonb,
    p_peer_events jsonb,
    p_outcome_status varchar,
    p_conflict_comparison_status varchar
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, chain, public, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_index integer;
    v_item jsonb;
    v_peer_item jsonb;
    v_block_number bigint;
    v_event_set_fingerprint bytea;
    v_peer_event_set_fingerprint bytea;
    v_comparison_status varchar(24);
    v_observation_fingerprint bytea;
    v_fact_fingerprint bytea;
    v_transaction_id uuid;
BEGIN
    FOR v_index IN 0..jsonb_array_length(p_manifest) - 1 LOOP
        v_item := p_manifest -> v_index;
        v_peer_item := p_peer_manifest -> v_index;
        v_block_number := (v_item ->> 'block_number')::bigint;
        v_event_set_fingerprint :=
            chain.compute_tron_event_set_fingerprint_v2(
                p_events,
                v_block_number
            );
        v_peer_event_set_fingerprint :=
            chain.compute_tron_event_set_fingerprint_v2(
                p_peer_events,
                v_block_number
            );

        v_comparison_status := CASE
            WHEN p_outcome_status = 'RECORDED_CONFLICT'
                THEN p_conflict_comparison_status
            WHEN (v_item ->> 'transaction_count') <>
                 (v_peer_item ->> 'transaction_count')
              OR v_event_set_fingerprint IS DISTINCT FROM
                 v_peer_event_set_fingerprint
                THEN 'DIVERGED'
            ELSE 'AGREED'
        END;

        v_observation_fingerprint := public.digest(
            convert_to(
                jsonb_build_object(
                    'contract',
                    'w2cpay-tron-block-observation-v2',
                    'batch_id',
                    p_batch_id::text,
                    'source_slot',
                    p_source_slot,
                    'provider_group_id',
                    p_provider_group_id::text,
                    'provider_group_config_version',
                    p_provider_group_config_version::text,
                    'provider_id',
                    p_provider_id::text,
                    'provider_config_version',
                    p_provider_config_version::text,
                    'endpoint_id',
                    p_endpoint_id::text,
                    'endpoint_config_version',
                    p_endpoint_config_version::text,
                    'latest_block',
                    p_latest_block::text,
                    'latest_block_hash',
                    p_latest_block_hash,
                    'solidified_block',
                    p_solidified_block::text,
                    'solidified_block_hash',
                    p_solidified_block_hash,
                    'manifest_item',
                    v_item,
                    'event_set_fingerprint_sha256',
                    encode(v_event_set_fingerprint, 'hex')
                )::text,
                'UTF8'
            ),
            'sha256'
        );

        INSERT INTO chain.chain_dual_discovery_block_observations (
            batch_id,
            source_slot,
            provider_group_id,
            provider_group_config_version,
            operator_key_snapshot,
            trust_domain_snapshot,
            provider_id,
            provider_config_version,
            endpoint_id,
            endpoint_config_version,
            endpoint_authority_snapshot,
            provider_latest_block,
            provider_latest_block_hash,
            provider_solidified_block,
            provider_solidified_block_hash,
            block_number,
            block_hash,
            parent_block_hash,
            block_timestamp,
            transaction_count,
            receipt_count,
            page_count,
            complete,
            event_set_fingerprint_sha256,
            comparison_status,
            raw_response_digest_sha256,
            observation_fingerprint_sha256
        ) VALUES (
            p_batch_id,
            p_source_slot,
            p_provider_group_id,
            p_provider_group_config_version,
            p_operator_key,
            p_trust_domain,
            p_provider_id,
            p_provider_config_version,
            p_endpoint_id,
            p_endpoint_config_version,
            p_endpoint_authority,
            p_latest_block,
            p_latest_block_hash,
            p_solidified_block,
            p_solidified_block_hash,
            v_block_number,
            v_item ->> 'block_hash',
            v_item ->> 'parent_block_hash',
            chain.parse_tron_discovery_timestamp_v1(
                v_item ->> 'block_timestamp'
            ),
            (v_item ->> 'transaction_count')::integer,
            (v_item ->> 'receipt_count')::integer,
            (v_item ->> 'page_count')::integer,
            true,
            v_event_set_fingerprint,
            v_comparison_status,
            decode(
                v_item ->> 'raw_response_digest_sha256',
                'hex'
            ),
            v_observation_fingerprint
        );
    END LOOP;

    FOR v_index IN 0..jsonb_array_length(p_events) - 1 LOOP
        v_item := p_events -> v_index;
        v_fact_fingerprint :=
            chain.compute_tron_usdt_transfer_event_fingerprint_v1(
                v_item ->> 'txid',
                (v_item ->> 'event_index')::integer,
                (v_item ->> 'block_number')::bigint,
                v_item ->> 'block_hash',
                chain.parse_tron_discovery_timestamp_v1(
                    v_item ->> 'block_timestamp'
                ),
                decode(
                    v_item ->> 'token_contract_canonical',
                    'hex'
                ),
                decode(
                    v_item ->> 'from_address_canonical',
                    'hex'
                ),
                decode(
                    v_item ->> 'to_address_canonical',
                    'hex'
                ),
                (v_item ->> 'amount_atomic')::numeric
            );

        v_transaction_id := NULL;
        IF p_outcome_status = 'COMMITTED' THEN
            SELECT transaction_state.id
            INTO v_transaction_id
            FROM chain.blockchain_transactions AS transaction_state
            WHERE transaction_state.network = 'TRON'
              AND transaction_state.txid = v_item ->> 'txid'
              AND transaction_state.event_index =
                  (v_item ->> 'event_index')::integer;

            IF NOT FOUND THEN
                RAISE EXCEPTION USING
                    ERRCODE = '40001',
                    MESSAGE =
                        'committed source observation has no transaction fact';
            END IF;
        END IF;

        v_observation_fingerprint := public.digest(
            convert_to(
                jsonb_build_object(
                    'contract',
                    'w2cpay-tron-event-observation-v2',
                    'batch_id',
                    p_batch_id::text,
                    'source_slot',
                    p_source_slot,
                    'provider_group_id',
                    p_provider_group_id::text,
                    'provider_group_config_version',
                    p_provider_group_config_version::text,
                    'provider_id',
                    p_provider_id::text,
                    'provider_config_version',
                    p_provider_config_version::text,
                    'endpoint_id',
                    p_endpoint_id::text,
                    'endpoint_config_version',
                    p_endpoint_config_version::text,
                    'event',
                    v_item,
                    'fact_fingerprint_sha256',
                    encode(v_fact_fingerprint, 'hex')
                )::text,
                'UTF8'
            ),
            'sha256'
        );

        INSERT INTO chain.chain_dual_discovery_event_observations (
            batch_id,
            source_slot,
            blockchain_transaction_id,
            provider_group_id,
            provider_group_config_version,
            operator_key_snapshot,
            trust_domain_snapshot,
            provider_id,
            provider_config_version,
            endpoint_id,
            endpoint_config_version,
            endpoint_authority_snapshot,
            txid,
            event_index,
            block_number,
            block_hash,
            block_timestamp,
            token_contract,
            token_contract_canonical,
            from_address,
            to_address,
            from_address_canonical,
            to_address_canonical,
            amount_atomic,
            raw_response_digest_sha256,
            fact_fingerprint_sha256,
            observation_fingerprint_sha256
        ) VALUES (
            p_batch_id,
            p_source_slot,
            v_transaction_id,
            p_provider_group_id,
            p_provider_group_config_version,
            p_operator_key,
            p_trust_domain,
            p_provider_id,
            p_provider_config_version,
            p_endpoint_id,
            p_endpoint_config_version,
            p_endpoint_authority,
            v_item ->> 'txid',
            (v_item ->> 'event_index')::integer,
            (v_item ->> 'block_number')::bigint,
            v_item ->> 'block_hash',
            chain.parse_tron_discovery_timestamp_v1(
                v_item ->> 'block_timestamp'
            ),
            v_item ->> 'token_contract',
            decode(
                v_item ->> 'token_contract_canonical',
                'hex'
            ),
            v_item ->> 'from_address',
            v_item ->> 'to_address',
            decode(
                v_item ->> 'from_address_canonical',
                'hex'
            ),
            decode(
                v_item ->> 'to_address_canonical',
                'hex'
            ),
            (v_item ->> 'amount_atomic')::numeric,
            decode(
                v_item ->> 'raw_response_digest_sha256',
                'hex'
            ),
            v_fact_fingerprint,
            v_observation_fingerprint
        );
    END LOOP;
END
$function$;

CREATE FUNCTION chain.enforce_dual_discovery_decision_v2()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, chain, pg_temp
AS $function$
DECLARE
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_a bytea;
    v_b bytea;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS batch_state
        WHERE batch_state.batch_id = NEW.batch_id
          AND batch_state.outcome_status = 'COMMITTED'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'decision requires a committed dual discovery batch';
    END IF;

    SELECT *
    INTO v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id = NEW.blockchain_transaction_id;

    IF NOT FOUND
       OR v_transaction.network IS DISTINCT FROM 'TRON'
       OR v_transaction.txid IS DISTINCT FROM NEW.txid
       OR v_transaction.event_index IS DISTINCT FROM NEW.event_index
       OR v_transaction.discovery_event_fingerprint_sha256
          IS DISTINCT FROM NEW.fact_fingerprint_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'decision transaction fact drift';
    END IF;

    SELECT observation.observation_fingerprint_sha256
    INTO v_a
    FROM chain.chain_dual_discovery_event_observations AS observation
    WHERE observation.batch_id = NEW.batch_id
      AND observation.source_slot = 'A'
      AND observation.txid = NEW.txid
      AND observation.event_index = NEW.event_index
      AND observation.blockchain_transaction_id =
          NEW.blockchain_transaction_id
      AND observation.fact_fingerprint_sha256 =
          NEW.fact_fingerprint_sha256;

    SELECT observation.observation_fingerprint_sha256
    INTO v_b
    FROM chain.chain_dual_discovery_event_observations AS observation
    WHERE observation.batch_id = NEW.batch_id
      AND observation.source_slot = 'B'
      AND observation.txid = NEW.txid
      AND observation.event_index = NEW.event_index
      AND observation.blockchain_transaction_id =
          NEW.blockchain_transaction_id
      AND observation.fact_fingerprint_sha256 =
          NEW.fact_fingerprint_sha256;

    IF v_a IS DISTINCT FROM
           NEW.source_a_observation_fingerprint_sha256
       OR v_b IS DISTINCT FROM
           NEW.source_b_observation_fingerprint_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'decision source observation fingerprint drift';
    END IF;

    RETURN NEW;
END
$function$;

CREATE TRIGGER enforce_dual_block_observation_snapshot
BEFORE INSERT ON chain.chain_dual_discovery_block_observations
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_dual_discovery_observation_snapshot_v2();

CREATE TRIGGER enforce_dual_event_observation_snapshot
BEFORE INSERT ON chain.chain_dual_discovery_event_observations
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_dual_discovery_observation_snapshot_v2();

CREATE TRIGGER enforce_dual_event_decision
BEFORE INSERT ON chain.chain_dual_discovery_event_decisions
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_dual_discovery_decision_v2();

CREATE TRIGGER reject_dual_discovery_batch_mutation
BEFORE UPDATE OR DELETE ON chain.chain_dual_discovery_batches
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_batch_truncate
BEFORE TRUNCATE ON chain.chain_dual_discovery_batches
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_block_mutation
BEFORE UPDATE OR DELETE ON chain.chain_dual_discovery_block_observations
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_block_truncate
BEFORE TRUNCATE ON chain.chain_dual_discovery_block_observations
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_event_mutation
BEFORE UPDATE OR DELETE ON chain.chain_dual_discovery_event_observations
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_event_truncate
BEFORE TRUNCATE ON chain.chain_dual_discovery_event_observations
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_decision_mutation
BEFORE UPDATE OR DELETE ON chain.chain_dual_discovery_event_decisions
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_decision_truncate
BEFORE TRUNCATE ON chain.chain_dual_discovery_event_decisions
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_conflict_mutation
BEFORE UPDATE OR DELETE ON chain.chain_dual_discovery_conflict_witnesses
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_dual_discovery_conflict_truncate
BEFORE TRUNCATE ON chain.chain_dual_discovery_conflict_witnesses
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE FUNCTION chain.validate_tron_discovery_manifest_v2(
    p_manifest jsonb,
    p_scan_from_block bigint,
    p_scan_through_block bigint,
    p_now timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, chain, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_keys constant text[] := ARRAY[
        'block_number',
        'block_hash',
        'parent_block_hash',
        'block_timestamp',
        'transaction_count',
        'receipt_count',
        'page_count',
        'complete',
        'raw_response_digest_sha256'
    ];
    v_count integer;
    v_index integer;
    v_item jsonb;
    v_timestamp timestamptz;
    v_previous_timestamp timestamptz;
    v_previous_hash text;
BEGIN
    IF p_manifest IS NULL
       OR jsonb_typeof(p_manifest) <> 'array'
       OR pg_column_size(p_manifest) > 1048576
       OR p_scan_from_block IS NULL
       OR p_scan_from_block < 1
       OR p_scan_through_block IS NULL
       OR p_scan_through_block < p_scan_from_block
       OR p_now IS NULL
       OR p_scan_through_block::numeric -
          p_scan_from_block::numeric + 1 > 1000
    THEN
        RETURN false;
    END IF;

    v_count := jsonb_array_length(p_manifest);
    IF v_count <> p_scan_through_block - p_scan_from_block + 1
       OR v_count NOT BETWEEN 1 AND 1000
    THEN
        RETURN false;
    END IF;

    FOR v_index IN 0..v_count - 1 LOOP
        v_item := p_manifest -> v_index;
        IF jsonb_typeof(v_item) <> 'object'
           OR NOT (v_item ?& v_keys)
           OR (
               SELECT count(*)
               FROM jsonb_object_keys(v_item)
           ) <> cardinality(v_keys)
        THEN
            RETURN false;
        END IF;

        IF jsonb_typeof(v_item -> 'block_number') <> 'string'
           OR (v_item ->> 'block_number') !~
              '^(0|[1-9][0-9]{0,18})$'
           OR jsonb_typeof(v_item -> 'block_hash') <> 'string'
           OR (v_item ->> 'block_hash') !~ '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'parent_block_hash') <>
              'string'
           OR (v_item ->> 'parent_block_hash') !~
              '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'block_timestamp') <>
              'string'
           OR jsonb_typeof(v_item -> 'transaction_count') <>
              'string'
           OR (v_item ->> 'transaction_count') !~
              '^(0|[1-9][0-9]{0,6})$'
           OR jsonb_typeof(v_item -> 'receipt_count') <> 'string'
           OR (v_item ->> 'receipt_count') !~
              '^(0|[1-9][0-9]{0,6})$'
           OR jsonb_typeof(v_item -> 'page_count') <> 'string'
           OR (v_item ->> 'page_count') !~
              '^[1-9][0-9]{0,6}$'
           OR jsonb_typeof(v_item -> 'complete') <> 'boolean'
           OR (v_item -> 'complete') <> 'true'::jsonb
           OR jsonb_typeof(
                  v_item -> 'raw_response_digest_sha256'
              ) <> 'string'
           OR (v_item ->> 'raw_response_digest_sha256') !~
              '^[0-9a-f]{64}$'
        THEN
            RETURN false;
        END IF;

        IF (v_item ->> 'block_number')::numeric >
              9223372036854775807
           OR (v_item ->> 'block_number')::bigint <>
              p_scan_from_block + v_index
           OR substring(
                  decode(v_item ->> 'block_hash', 'hex')
                  FROM 1 FOR 8
              ) <> int8send(
                  (v_item ->> 'block_number')::bigint
              )
           OR substring(
                  decode(v_item ->> 'parent_block_hash', 'hex')
                  FROM 1 FOR 8
              ) <> int8send(
                  (v_item ->> 'block_number')::bigint - 1
              )
           OR (v_item ->> 'transaction_count')::integer >
              1000000
           OR (v_item ->> 'receipt_count')::integer >
              1000000
           OR (v_item ->> 'page_count')::integer > 1000000
           OR (v_item ->> 'receipt_count')::integer <>
              (v_item ->> 'transaction_count')::integer
        THEN
            RETURN false;
        END IF;

        v_timestamp :=
            chain.parse_tron_discovery_timestamp_v1(
                v_item ->> 'block_timestamp'
            );
        IF v_timestamp IS NULL
           OR v_timestamp <= '1970-01-01 00:00:00+00'
           OR v_timestamp > p_now + interval '5 minutes'
           OR (
               v_previous_timestamp IS NOT NULL
               AND v_timestamp < v_previous_timestamp
           )
           OR (
               v_previous_hash IS NOT NULL
               AND v_item ->> 'parent_block_hash' <>
                   v_previous_hash
           )
        THEN
            RETURN false;
        END IF;

        v_previous_timestamp := v_timestamp;
        v_previous_hash := v_item ->> 'block_hash';
    END LOOP;

    RETURN true;
END
$function$;

CREATE FUNCTION chain.validate_tron_discovery_events_v2(
    p_manifest jsonb,
    p_events jsonb,
    p_scan_from_block bigint,
    p_scan_through_block bigint
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, chain, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_keys constant text[] := ARRAY[
        'txid',
        'event_index',
        'block_number',
        'block_hash',
        'block_timestamp',
        'receipt_success',
        'transfer_topic',
        'token_contract',
        'token_contract_canonical',
        'from_address',
        'to_address',
        'from_address_canonical',
        'to_address_canonical',
        'amount_atomic',
        'raw_response_digest_sha256'
    ];
    v_count integer;
    v_index integer;
    v_item jsonb;
    v_manifest_item jsonb;
    v_block bigint;
    v_event_index integer;
    v_previous_block bigint;
    v_previous_txid text;
    v_previous_event_index integer;
BEGIN
    IF p_events IS NULL
       OR jsonb_typeof(p_events) <> 'array'
       OR pg_column_size(p_events) > 8388608
    THEN
        RETURN false;
    END IF;

    v_count := jsonb_array_length(p_events);
    IF v_count NOT BETWEEN 0 AND 10000 THEN
        RETURN false;
    END IF;

    FOR v_index IN 0..v_count - 1 LOOP
        v_item := p_events -> v_index;
        IF jsonb_typeof(v_item) <> 'object'
           OR NOT (v_item ?& v_keys)
           OR (
               SELECT count(*)
               FROM jsonb_object_keys(v_item)
           ) <> cardinality(v_keys)
        THEN
            RETURN false;
        END IF;

        IF jsonb_typeof(v_item -> 'txid') <> 'string'
           OR (v_item ->> 'txid') !~ '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'event_index') <> 'string'
           OR (v_item ->> 'event_index') !~
              '^(0|[1-9][0-9]{0,9})$'
           OR jsonb_typeof(v_item -> 'block_number') <> 'string'
           OR (v_item ->> 'block_number') !~
              '^(0|[1-9][0-9]{0,18})$'
           OR jsonb_typeof(v_item -> 'block_hash') <> 'string'
           OR (v_item ->> 'block_hash') !~ '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'block_timestamp') <>
              'string'
           OR jsonb_typeof(v_item -> 'receipt_success') <>
              'boolean'
           OR (v_item -> 'receipt_success') <> 'true'::jsonb
           OR jsonb_typeof(v_item -> 'transfer_topic') <> 'string'
           OR (v_item ->> 'transfer_topic') <>
              'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
           OR jsonb_typeof(v_item -> 'token_contract') <> 'string'
           OR (v_item ->> 'token_contract') <>
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           OR jsonb_typeof(
                  v_item -> 'token_contract_canonical'
              ) <> 'string'
           OR (v_item ->> 'token_contract_canonical') <>
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c'
           OR jsonb_typeof(v_item -> 'from_address') <> 'string'
           OR (v_item ->> 'from_address') !~
              '^T[1-9A-HJ-NP-Za-km-z]{33}$'
           OR jsonb_typeof(v_item -> 'to_address') <> 'string'
           OR (v_item ->> 'to_address') !~
              '^T[1-9A-HJ-NP-Za-km-z]{33}$'
           OR jsonb_typeof(
                  v_item -> 'from_address_canonical'
              ) <> 'string'
           OR (v_item ->> 'from_address_canonical') !~
              '^41[0-9a-f]{40}$'
           OR jsonb_typeof(
                  v_item -> 'to_address_canonical'
              ) <> 'string'
           OR (v_item ->> 'to_address_canonical') !~
              '^41[0-9a-f]{40}$'
           OR jsonb_typeof(v_item -> 'amount_atomic') <> 'string'
           OR (v_item ->> 'amount_atomic') !~
              '^[1-9][0-9]{0,25}$'
           OR jsonb_typeof(
                  v_item -> 'raw_response_digest_sha256'
              ) <> 'string'
           OR (v_item ->> 'raw_response_digest_sha256') !~
              '^[0-9a-f]{64}$'
        THEN
            RETURN false;
        END IF;

        IF (v_item ->> 'event_index')::numeric > 2147483647
           OR (v_item ->> 'block_number')::numeric >
              9223372036854775807
           OR chain.parse_tron_discovery_timestamp_v1(
                  v_item ->> 'block_timestamp'
              ) IS NULL
        THEN
            RETURN false;
        END IF;

        v_block := (v_item ->> 'block_number')::bigint;
        v_event_index := (v_item ->> 'event_index')::integer;
        IF v_block NOT BETWEEN
              p_scan_from_block AND p_scan_through_block
        THEN
            RETURN false;
        END IF;

        v_manifest_item :=
            p_manifest ->
            (v_block - p_scan_from_block)::integer;
        IF v_manifest_item ->> 'block_hash' <>
              v_item ->> 'block_hash'
           OR v_manifest_item ->> 'block_timestamp' <>
              v_item ->> 'block_timestamp'
           OR v_manifest_item ->> 'raw_response_digest_sha256' <>
              v_item ->> 'raw_response_digest_sha256'
           OR (
               v_previous_block IS NOT NULL
               AND (
                   v_block,
                   v_item ->> 'txid',
                   v_event_index
               ) <= (
                   v_previous_block,
                   v_previous_txid,
                   v_previous_event_index
               )
           )
        THEN
            RETURN false;
        END IF;

        v_previous_block := v_block;
        v_previous_txid := v_item ->> 'txid';
        v_previous_event_index := v_event_index;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_events) AS submitted(event_value)
        GROUP BY
            submitted.event_value ->> 'txid',
            submitted.event_value ->> 'event_index'
        HAVING count(*) > 1
    ) OR EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_manifest)
             AS manifest(block_value)
        CROSS JOIN LATERAL (
            SELECT count(
                       DISTINCT submitted.event_value ->> 'txid'
                   ) AS distinct_transaction_count
            FROM jsonb_array_elements(p_events)
                 AS submitted(event_value)
            WHERE submitted.event_value ->> 'block_number' =
                  manifest.block_value ->> 'block_number'
        ) AS event_count
        WHERE event_count.distinct_transaction_count >
              (manifest.block_value ->> 'transaction_count')::integer
    ) THEN
        RETURN false;
    END IF;

    RETURN true;
END
$function$;

CREATE FUNCTION chain.compute_tron_event_set_fingerprint_v2(
    p_events jsonb,
    p_block_number bigint
)
RETURNS bytea
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $function$
    SELECT public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-event-set-v2',
                'block_number',
                p_block_number::text,
                'events',
                COALESCE(
                    jsonb_agg(
                        submitted.event_value -
                            'raw_response_digest_sha256'
                        ORDER BY
                            submitted.event_value ->> 'txid',
                            (
                                submitted.event_value ->>
                                'event_index'
                            )::integer
                    ),
                    '[]'::jsonb
                )
            )::text,
            'UTF8'
        ),
        'sha256'
    )
    FROM jsonb_array_elements(p_events)
         AS submitted(event_value)
    WHERE submitted.event_value ->> 'block_number' =
          p_block_number::text
$function$;

CREATE FUNCTION chain.list_tron_discovery_targets_v2(
    p_cursor_id uuid,
    p_lease_owner uuid,
    p_lease_generation bigint
)
RETURNS TABLE (
    result_wallet_id uuid,
    result_address varchar,
    result_address_canonical bytea,
    result_wallet_version bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, chain, wallet, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_cursor chain.chain_scan_cursors%ROWTYPE;
    v_target_count bigint;
    v_target_fingerprint bytea;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_watcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'watcher runtime role required';
    END IF;

    IF p_cursor_id IS NULL
       OR p_lease_owner IS NULL
       OR p_lease_owner =
          '00000000-0000-0000-0000-000000000000'::uuid
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'valid TRON discovery lease identity required';
    END IF;

    SELECT *
    INTO v_cursor
    FROM chain.chain_scan_cursors AS cursor_state
    WHERE cursor_state.id = p_cursor_id
    FOR UPDATE;

    v_now := clock_timestamp();

    IF NOT FOUND
       OR v_cursor.scanner_name <>
          'TRON_USDT_DUAL_RECEIPTS_V2'
       OR v_cursor.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_cursor.lease_generation <> p_lease_generation
       OR v_cursor.lease_expires_at IS NULL
       OR v_cursor.lease_expires_at <= v_now
       OR v_cursor.leased_at IS NULL
       OR v_cursor.leased_scan_from_block IS NULL
       OR v_cursor.leased_scan_through_block IS NULL
       OR v_cursor.leased_target_count IS NULL
       OR v_cursor.leased_target_fingerprint_sha256 IS NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'exact active TRON dual discovery lease required';
    END IF;

    LOCK TABLE
        chain.chain_discovery_cohorts,
        chain.chain_provider_groups,
        chain.chain_providers,
        chain.chain_provider_endpoints,
        chain.chain_finality_policies,
        chain.chain_assets,
        wallet.wallets
    IN SHARE MODE;

    IF NOT EXISTS (
        SELECT 1
        FROM chain.chain_discovery_cohorts AS cohort
        JOIN chain.chain_assets AS asset
          ON asset.id = cohort.chain_asset_id
        JOIN chain.chain_finality_policies AS policy
          ON policy.chain_asset_id = asset.id
        JOIN chain.chain_provider_groups AS source_a_group
          ON source_a_group.id =
             cohort.source_a_provider_group_id
        JOIN chain.chain_providers AS source_a_provider
          ON source_a_provider.id =
             v_cursor.leased_provider_id
         AND source_a_provider.provider_group_id =
             source_a_group.id
        JOIN chain.chain_provider_endpoints AS source_a_endpoint
          ON source_a_endpoint.id =
             v_cursor.leased_endpoint_id
         AND source_a_endpoint.provider_id =
             source_a_provider.id
        JOIN chain.chain_provider_groups AS source_b_group
          ON source_b_group.id =
             cohort.source_b_provider_group_id
        JOIN chain.chain_providers AS source_b_provider
          ON source_b_provider.id =
             v_cursor.leased_secondary_provider_id
         AND source_b_provider.provider_group_id =
             source_b_group.id
        JOIN chain.chain_provider_endpoints AS source_b_endpoint
          ON source_b_endpoint.id =
             v_cursor.leased_secondary_endpoint_id
         AND source_b_endpoint.provider_id =
             source_b_provider.id
        WHERE cohort.id =
              v_cursor.leased_discovery_cohort_id
          AND cohort.id = v_cursor.discovery_cohort_id
          AND cohort.chain_asset_id = v_cursor.chain_asset_id
          AND cohort.scanner_name =
              'TRON_USDT_DUAL_RECEIPTS_V2'
          AND cohort.status = 'ACTIVE'
          AND cohort.config_version =
              v_cursor.leased_discovery_cohort_config_version
          AND cohort.config_version =
              v_cursor.discovery_cohort_config_version
          AND cohort.independence_evidence_sha256 =
              v_cursor.leased_independence_evidence_sha256
          AND cohort.independence_checked_at =
              v_cursor.leased_independence_checked_at
          AND cohort.independence_valid_until =
              v_cursor.leased_independence_valid_until
          AND cohort.independence_checked_at <= v_now
          AND cohort.independence_valid_until >=
              v_cursor.lease_expires_at
          AND cohort.source_a_provider_group_id <
              cohort.source_b_provider_group_id
          AND source_a_group.id =
              v_cursor.leased_provider_group_id
          AND source_a_group.config_version =
              cohort.source_a_provider_group_config_version
          AND source_a_group.config_version =
              v_cursor.leased_provider_group_config_version
          AND source_b_group.id =
              v_cursor.leased_secondary_provider_group_id
          AND source_b_group.config_version =
              cohort.source_b_provider_group_config_version
          AND source_b_group.config_version =
              v_cursor.leased_secondary_provider_group_config_version
          AND source_a_group.network = 'TRON'
          AND source_a_group.chain_id = 'mainnet'
          AND source_a_group.status = 'ACTIVE'
          AND source_b_group.network = 'TRON'
          AND source_b_group.chain_id = 'mainnet'
          AND source_b_group.status = 'ACTIVE'
          AND source_a_group.operator_key <>
              source_b_group.operator_key
          AND source_a_group.trust_domain <>
              source_b_group.trust_domain
          AND source_a_group.expected_network_identity =
              source_b_group.expected_network_identity
          AND source_a_provider.config_version =
              v_cursor.leased_provider_config_version
          AND source_a_provider.status = 'ACTIVE'
          AND source_a_provider.purpose IN ('DISCOVERY', 'BOTH')
          AND source_b_provider.config_version =
              v_cursor.leased_secondary_provider_config_version
          AND source_b_provider.status = 'ACTIVE'
          AND source_b_provider.purpose IN ('DISCOVERY', 'BOTH')
          AND source_a_endpoint.config_version =
              v_cursor.leased_endpoint_config_version
          AND source_a_endpoint.status = 'ACTIVE'
          AND source_a_endpoint.auth_scheme = 'NONE'
          AND source_a_endpoint.credential_secret_ref IS NULL
          AND source_a_endpoint.credential_fingerprint_sha256 IS NULL
          AND source_b_endpoint.config_version =
              v_cursor.leased_secondary_endpoint_config_version
          AND source_b_endpoint.status = 'ACTIVE'
          AND source_b_endpoint.auth_scheme = 'NONE'
          AND source_b_endpoint.credential_secret_ref IS NULL
          AND source_b_endpoint.credential_fingerprint_sha256 IS NULL
          AND (source_a_endpoint.host, source_a_endpoint.port) <>
              (source_b_endpoint.host, source_b_endpoint.port)
          AND policy.status = 'ACTIVE'
          AND asset.network = 'TRON'
          AND asset.chain_id = 'mainnet'
          AND asset.asset_code = 'USDT'
          AND asset.token_standard = 'TRC20'
          AND asset.contract_address =
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
          AND asset.contract_address_canonical =
              decode(
                  '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                  'hex'
              )
          AND asset.decimals = 6
          AND asset.finality_policy = 'SOLIDIFIED'
          AND asset.status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'leased TRON dual discovery configuration is stale';
    END IF;

    SELECT
        snapshot.result_target_count,
        snapshot.result_target_fingerprint_sha256
    INTO v_target_count, v_target_fingerprint
    FROM chain.compute_tron_discovery_target_snapshot_v1(
        v_cursor.chain_asset_id
    ) AS snapshot;

    IF v_target_count IS DISTINCT FROM
           v_cursor.leased_target_count
       OR v_target_fingerprint IS DISTINCT FROM
           v_cursor.leased_target_fingerprint_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'leased TRON discovery target snapshot is stale';
    END IF;

    IF clock_timestamp() >= v_cursor.lease_expires_at THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'exact active TRON dual discovery lease required';
    END IF;

    RETURN QUERY
    SELECT
        wallet_row.id,
        wallet_row.address,
        wallet_row.address_canonical,
        wallet_row.version
    FROM wallet.wallets AS wallet_row
    WHERE wallet_row.chain_asset_id = v_cursor.chain_asset_id
    ORDER BY wallet_row.id;
END
$function$;

CREATE FUNCTION chain.claim_tron_discovery_window_v2(
    p_scanner_name varchar,
    p_lease_owner uuid,
    p_lease_seconds integer,
    p_requested_block_count integer
)
RETURNS TABLE (
    result_status text,
    result_cursor_id uuid,
    result_chain_asset_id uuid,
    result_lease_generation bigint,
    result_scan_from_block bigint,
    result_scan_through_block bigint,
    result_next_block_number bigint,
    result_has_committed_history boolean,
    result_last_committed_through_block bigint,
    result_last_committed_block_hash varchar,
    result_discovery_cohort_id uuid,
    result_discovery_cohort_config_version integer,
    result_independence_evidence_sha256 bytea,
    result_independence_checked_at timestamptz,
    result_independence_valid_until timestamptz,
    result_source_a_provider_group_id uuid,
    result_source_a_provider_group_config_version integer,
    result_source_a_operator_key varchar,
    result_source_a_trust_domain varchar,
    result_source_a_provider_id uuid,
    result_source_a_provider_config_version integer,
    result_source_a_endpoint_id uuid,
    result_source_a_endpoint_config_version integer,
    result_source_a_endpoint_url text,
    result_source_a_connect_timeout_ms integer,
    result_source_a_request_timeout_ms integer,
    result_source_a_max_response_bytes integer,
    result_source_a_max_redirects smallint,
    result_source_a_auth_scheme varchar,
    result_source_a_credential_secret_ref text,
    result_source_a_credential_fingerprint_sha256 bytea,
    result_source_b_provider_group_id uuid,
    result_source_b_provider_group_config_version integer,
    result_source_b_operator_key varchar,
    result_source_b_trust_domain varchar,
    result_source_b_provider_id uuid,
    result_source_b_provider_config_version integer,
    result_source_b_endpoint_id uuid,
    result_source_b_endpoint_config_version integer,
    result_source_b_endpoint_url text,
    result_source_b_connect_timeout_ms integer,
    result_source_b_request_timeout_ms integer,
    result_source_b_max_response_bytes integer,
    result_source_b_max_redirects smallint,
    result_source_b_auth_scheme varchar,
    result_source_b_credential_secret_ref text,
    result_source_b_credential_fingerprint_sha256 bytea,
    result_expected_network_identity varchar,
    result_target_count bigint,
    result_target_fingerprint_sha256 bytea,
    result_lease_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_expiry timestamptz;
    v_cursor record;
    v_scan_from bigint;
    v_scan_through bigint;
    v_block_count integer;
    v_target_count bigint;
    v_target_fingerprint bytea;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_watcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'watcher runtime role required';
    END IF;

    IF p_scanner_name IS NULL
       OR p_scanner_name <> 'TRON_USDT_DUAL_RECEIPTS_V2'
       OR p_lease_owner IS NULL
       OR p_lease_owner =
          '00000000-0000-0000-0000-000000000000'::uuid
       OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 5 AND 300
       OR p_requested_block_count IS NULL
       OR p_requested_block_count NOT BETWEEN 1 AND 1000
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid TRON dual discovery claim parameters';
    END IF;

    v_expiry := v_now + make_interval(secs => p_lease_seconds);

    SELECT
        cursor_state.*,
        cohort.config_version AS selected_cohort_config_version,
        cohort.independence_evidence_sha256,
        cohort.independence_checked_at,
        cohort.independence_valid_until,
        source_a.group_id AS source_a_group_id,
        source_a.group_config_version AS source_a_group_version,
        source_a.operator_key AS source_a_operator_key,
        source_a.trust_domain AS source_a_trust_domain,
        source_a.expected_network_identity,
        source_a.provider_id AS source_a_provider_id,
        source_a.provider_config_version AS source_a_provider_version,
        source_a.endpoint_id AS source_a_endpoint_id,
        source_a.endpoint_config_version AS source_a_endpoint_version,
        source_a.host AS source_a_host,
        source_a.base_path AS source_a_base_path,
        source_a.connect_timeout_ms AS source_a_connect_timeout,
        source_a.request_timeout_ms AS source_a_request_timeout,
        source_a.max_response_bytes AS source_a_max_response,
        source_a.max_redirects AS source_a_max_redirects,
        source_a.auth_scheme AS source_a_auth_scheme,
        source_a.credential_secret_ref AS source_a_secret_ref,
        source_a.credential_fingerprint_sha256 AS source_a_credential_fp,
        source_b.group_id AS source_b_group_id,
        source_b.group_config_version AS source_b_group_version,
        source_b.operator_key AS source_b_operator_key,
        source_b.trust_domain AS source_b_trust_domain,
        source_b.provider_id AS source_b_provider_id,
        source_b.provider_config_version AS source_b_provider_version,
        source_b.endpoint_id AS source_b_endpoint_id,
        source_b.endpoint_config_version AS source_b_endpoint_version,
        source_b.host AS source_b_host,
        source_b.base_path AS source_b_base_path,
        source_b.connect_timeout_ms AS source_b_connect_timeout,
        source_b.request_timeout_ms AS source_b_request_timeout,
        source_b.max_response_bytes AS source_b_max_response,
        source_b.max_redirects AS source_b_max_redirects,
        source_b.auth_scheme AS source_b_auth_scheme,
        source_b.credential_secret_ref AS source_b_secret_ref,
        source_b.credential_fingerprint_sha256 AS source_b_credential_fp
    INTO v_cursor
    FROM chain.chain_scan_cursors AS cursor_state
    JOIN chain.chain_assets AS asset
      ON asset.id = cursor_state.chain_asset_id
    JOIN chain.chain_discovery_cohorts AS cohort
      ON cohort.id = cursor_state.discovery_cohort_id
     AND cohort.chain_asset_id = cursor_state.chain_asset_id
     AND cohort.scanner_name = cursor_state.scanner_name
     AND cohort.config_version =
         cursor_state.discovery_cohort_config_version
    CROSS JOIN LATERAL (
        SELECT
            provider_group.id AS group_id,
            provider_group.config_version AS group_config_version,
            provider_group.operator_key,
            provider_group.trust_domain,
            provider_group.expected_network_identity,
            provider_state.id AS provider_id,
            provider_state.config_version AS provider_config_version,
            endpoint.id AS endpoint_id,
            endpoint.config_version AS endpoint_config_version,
            endpoint.host,
            endpoint.base_path,
            endpoint.connect_timeout_ms,
            endpoint.request_timeout_ms,
            endpoint.max_response_bytes,
            endpoint.max_redirects,
            endpoint.auth_scheme,
            endpoint.credential_secret_ref,
            endpoint.credential_fingerprint_sha256
        FROM chain.chain_provider_groups AS provider_group
        JOIN chain.chain_providers AS provider_state
          ON provider_state.provider_group_id = provider_group.id
        JOIN chain.chain_provider_endpoints AS endpoint
          ON endpoint.provider_id = provider_state.id
        WHERE provider_group.id =
              cohort.source_a_provider_group_id
          AND provider_group.config_version =
              cohort.source_a_provider_group_config_version
          AND provider_group.network = 'TRON'
          AND provider_group.chain_id = 'mainnet'
          AND provider_group.status = 'ACTIVE'
          AND provider_state.status = 'ACTIVE'
          AND provider_state.purpose IN ('DISCOVERY', 'BOTH')
          AND endpoint.status = 'ACTIVE'
          AND endpoint.auth_scheme = 'NONE'
          AND endpoint.credential_secret_ref IS NULL
          AND endpoint.credential_fingerprint_sha256 IS NULL
        ORDER BY
            (
                endpoint.id IN (
                    cursor_state.last_failed_endpoint_id,
                    cursor_state.last_failed_secondary_endpoint_id
                )
            ) ASC,
            provider_state.priority DESC,
            endpoint.priority DESC,
            provider_state.id,
            endpoint.id
        LIMIT 1
    ) AS source_a
    CROSS JOIN LATERAL (
        SELECT
            provider_group.id AS group_id,
            provider_group.config_version AS group_config_version,
            provider_group.operator_key,
            provider_group.trust_domain,
            provider_group.expected_network_identity,
            provider_state.id AS provider_id,
            provider_state.config_version AS provider_config_version,
            endpoint.id AS endpoint_id,
            endpoint.config_version AS endpoint_config_version,
            endpoint.host,
            endpoint.base_path,
            endpoint.connect_timeout_ms,
            endpoint.request_timeout_ms,
            endpoint.max_response_bytes,
            endpoint.max_redirects,
            endpoint.auth_scheme,
            endpoint.credential_secret_ref,
            endpoint.credential_fingerprint_sha256
        FROM chain.chain_provider_groups AS provider_group
        JOIN chain.chain_providers AS provider_state
          ON provider_state.provider_group_id = provider_group.id
        JOIN chain.chain_provider_endpoints AS endpoint
          ON endpoint.provider_id = provider_state.id
        WHERE provider_group.id =
              cohort.source_b_provider_group_id
          AND provider_group.config_version =
              cohort.source_b_provider_group_config_version
          AND provider_group.network = 'TRON'
          AND provider_group.chain_id = 'mainnet'
          AND provider_group.status = 'ACTIVE'
          AND provider_state.status = 'ACTIVE'
          AND provider_state.purpose IN ('DISCOVERY', 'BOTH')
          AND endpoint.status = 'ACTIVE'
          AND endpoint.auth_scheme = 'NONE'
          AND endpoint.credential_secret_ref IS NULL
          AND endpoint.credential_fingerprint_sha256 IS NULL
        ORDER BY
            (
                endpoint.id IN (
                    cursor_state.last_failed_endpoint_id,
                    cursor_state.last_failed_secondary_endpoint_id
                )
            ) ASC,
            provider_state.priority DESC,
            endpoint.priority DESC,
            provider_state.id,
            endpoint.id
        LIMIT 1
    ) AS source_b
    WHERE cursor_state.scanner_name = p_scanner_name
      AND cursor_state.next_claim_at <= v_now
      AND (
          cursor_state.lease_owner IS NULL
          OR cursor_state.lease_expires_at <= v_now
      )
      AND cursor_state.lease_generation < 9223372036854775807
      AND cohort.status = 'ACTIVE'
      AND cohort.source_a_provider_group_id <
          cohort.source_b_provider_group_id
      AND cohort.independence_checked_at <= v_now
      AND cohort.independence_valid_until >= v_expiry
      AND source_a.group_id <> source_b.group_id
      AND source_a.operator_key <> source_b.operator_key
      AND source_a.trust_domain <> source_b.trust_domain
      AND source_a.expected_network_identity =
          source_b.expected_network_identity
      AND (source_a.host, 443) <> (source_b.host, 443)
      AND asset.network = 'TRON'
      AND asset.chain_id = 'mainnet'
      AND asset.asset_code = 'USDT'
      AND asset.token_standard = 'TRC20'
      AND asset.contract_address =
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
      AND asset.contract_address_canonical =
          decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
      AND asset.decimals = 6
      AND asset.finality_policy = 'SOLIDIFIED'
      AND asset.status = 'ACTIVE'
      AND EXISTS (
          SELECT 1
          FROM chain.chain_finality_policies AS policy
          WHERE policy.chain_asset_id = asset.id
            AND policy.status = 'ACTIVE'
      )
    ORDER BY cursor_state.next_claim_at, cursor_state.id
    FOR UPDATE OF cursor_state SKIP LOCKED
    LIMIT 1;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    v_block_count := least(
        p_requested_block_count,
        v_cursor.max_batch_blocks,
        1000 - v_cursor.rewind_blocks
    );
    v_scan_from := greatest(
        v_cursor.start_block_number,
        v_cursor.next_block_number - v_cursor.rewind_blocks
    );
    v_scan_through :=
        v_cursor.next_block_number + v_block_count - 1;

    SELECT
        snapshot.result_target_count,
        snapshot.result_target_fingerprint_sha256
    INTO v_target_count, v_target_fingerprint
    FROM chain.compute_tron_discovery_target_snapshot_v1(
        v_cursor.chain_asset_id
    ) AS snapshot;

    -- Snapshot/config work may have waited on locks.  Mint the lease from a
    -- fresh clock reading and ensure the pinned independence evidence covers
    -- the entire new lease, never an expiry computed at function entry.
    v_now := clock_timestamp();
    v_expiry := v_now + make_interval(secs => p_lease_seconds);
    IF v_cursor.independence_valid_until < v_expiry THEN
        RETURN;
    END IF;

    UPDATE chain.chain_scan_cursors AS cursor_state
    SET lease_owner = p_lease_owner,
        lease_generation = cursor_state.lease_generation + 1,
        lease_expires_at = v_expiry,
        leased_at = v_now,
        leased_scan_from_block = v_scan_from,
        leased_scan_through_block = v_scan_through,
        leased_discovery_cohort_id =
            cursor_state.discovery_cohort_id,
        leased_discovery_cohort_config_version =
            v_cursor.selected_cohort_config_version,
        leased_independence_evidence_sha256 =
            v_cursor.independence_evidence_sha256,
        leased_independence_checked_at =
            v_cursor.independence_checked_at,
        leased_independence_valid_until =
            v_cursor.independence_valid_until,
        leased_provider_group_id = v_cursor.source_a_group_id,
        leased_provider_group_config_version =
            v_cursor.source_a_group_version,
        leased_provider_id = v_cursor.source_a_provider_id,
        leased_provider_config_version =
            v_cursor.source_a_provider_version,
        leased_endpoint_id = v_cursor.source_a_endpoint_id,
        leased_endpoint_config_version =
            v_cursor.source_a_endpoint_version,
        leased_secondary_provider_group_id =
            v_cursor.source_b_group_id,
        leased_secondary_provider_group_config_version =
            v_cursor.source_b_group_version,
        leased_secondary_provider_id =
            v_cursor.source_b_provider_id,
        leased_secondary_provider_config_version =
            v_cursor.source_b_provider_version,
        leased_secondary_endpoint_id =
            v_cursor.source_b_endpoint_id,
        leased_secondary_endpoint_config_version =
            v_cursor.source_b_endpoint_version,
        leased_target_count = v_target_count,
        leased_target_fingerprint_sha256 = v_target_fingerprint,
        version = cursor_state.version + 1,
        updated_at = v_now
    WHERE cursor_state.id = v_cursor.id;

    RETURN QUERY SELECT
        'CLAIMED'::text,
        v_cursor.id,
        v_cursor.chain_asset_id,
        v_cursor.lease_generation + 1,
        v_scan_from,
        v_scan_through,
        v_cursor.next_block_number,
        v_cursor.last_committed_through_block IS NOT NULL,
        v_cursor.last_committed_through_block,
        v_cursor.last_committed_block_hash::varchar,
        v_cursor.discovery_cohort_id,
        v_cursor.selected_cohort_config_version,
        v_cursor.independence_evidence_sha256,
        v_cursor.independence_checked_at,
        v_cursor.independence_valid_until,
        v_cursor.source_a_group_id,
        v_cursor.source_a_group_version,
        v_cursor.source_a_operator_key,
        v_cursor.source_a_trust_domain,
        v_cursor.source_a_provider_id,
        v_cursor.source_a_provider_version,
        v_cursor.source_a_endpoint_id,
        v_cursor.source_a_endpoint_version,
        'https://' ||
            v_cursor.source_a_host ||
            v_cursor.source_a_base_path,
        v_cursor.source_a_connect_timeout,
        v_cursor.source_a_request_timeout,
        v_cursor.source_a_max_response,
        v_cursor.source_a_max_redirects,
        v_cursor.source_a_auth_scheme,
        v_cursor.source_a_secret_ref,
        v_cursor.source_a_credential_fp,
        v_cursor.source_b_group_id,
        v_cursor.source_b_group_version,
        v_cursor.source_b_operator_key,
        v_cursor.source_b_trust_domain,
        v_cursor.source_b_provider_id,
        v_cursor.source_b_provider_version,
        v_cursor.source_b_endpoint_id,
        v_cursor.source_b_endpoint_version,
        'https://' ||
            v_cursor.source_b_host ||
            v_cursor.source_b_base_path,
        v_cursor.source_b_connect_timeout,
        v_cursor.source_b_request_timeout,
        v_cursor.source_b_max_response,
        v_cursor.source_b_max_redirects,
        v_cursor.source_b_auth_scheme,
        v_cursor.source_b_secret_ref,
        v_cursor.source_b_credential_fp,
        v_cursor.expected_network_identity,
        v_target_count,
        v_target_fingerprint,
        v_expiry;
END
$function$;

CREATE FUNCTION chain.fail_tron_discovery_window_v2(
    p_cursor_id uuid,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_failed_source_slot varchar,
    p_error_code varchar,
    p_retry_after_seconds integer
)
RETURNS TABLE (
    result_status text,
    result_cursor_id uuid,
    result_lease_generation bigint,
    result_consecutive_failures integer,
    result_next_claim_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_cursor chain.chain_scan_cursors%ROWTYPE;
    v_failures integer;
    v_next_claim timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_watcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'watcher runtime role required';
    END IF;

    IF p_cursor_id IS NULL
       OR p_lease_owner IS NULL
       OR p_lease_owner =
          '00000000-0000-0000-0000-000000000000'::uuid
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
       OR p_failed_source_slot NOT IN (
           'SOURCE_A',
           'SOURCE_B',
           'BOTH',
           'NONE'
       )
       OR p_error_code IS NULL
       OR p_error_code !~
          '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
       OR p_retry_after_seconds IS NULL
       OR p_retry_after_seconds NOT BETWEEN 1 AND 3600
       OR (
           p_error_code IN (
               'HEAD_NOT_READY',
               'HEAD_REGRESSION',
               'BASELINE_HASH_MISMATCH'
           )
           AND p_failed_source_slot <> 'NONE'
       )
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT *
    INTO v_cursor
    FROM chain.chain_scan_cursors AS cursor_state
    WHERE cursor_state.id = p_cursor_id
    FOR UPDATE;

    v_now := clock_timestamp();

    IF NOT FOUND
       OR v_cursor.scanner_name <>
          'TRON_USDT_DUAL_RECEIPTS_V2'
       OR v_cursor.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_cursor.lease_generation <> p_lease_generation
       OR v_cursor.lease_expires_at IS NULL
       OR v_cursor.lease_expires_at <= v_now
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            p_cursor_id,
            p_lease_generation,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    v_failures := CASE
        WHEN p_error_code = 'HEAD_NOT_READY'
            THEN v_cursor.consecutive_failures
        ELSE least(v_cursor.consecutive_failures + 1, 1000000)
    END;
    v_next_claim :=
        v_now + make_interval(secs => p_retry_after_seconds);

    UPDATE chain.chain_scan_cursors AS cursor_state
    SET next_claim_at = v_next_claim,
        lease_owner = NULL,
        lease_expires_at = NULL,
        leased_at = NULL,
        leased_scan_from_block = NULL,
        leased_scan_through_block = NULL,
        leased_discovery_cohort_id = NULL,
        leased_discovery_cohort_config_version = NULL,
        leased_independence_evidence_sha256 = NULL,
        leased_independence_checked_at = NULL,
        leased_independence_valid_until = NULL,
        leased_provider_group_id = NULL,
        leased_provider_group_config_version = NULL,
        leased_provider_id = NULL,
        leased_provider_config_version = NULL,
        leased_endpoint_id = NULL,
        leased_endpoint_config_version = NULL,
        leased_secondary_provider_group_id = NULL,
        leased_secondary_provider_group_config_version = NULL,
        leased_secondary_provider_id = NULL,
        leased_secondary_provider_config_version = NULL,
        leased_secondary_endpoint_id = NULL,
        leased_secondary_endpoint_config_version = NULL,
        leased_target_count = NULL,
        leased_target_fingerprint_sha256 = NULL,
        last_failed_endpoint_id = CASE
            WHEN p_error_code IN (
                'HEAD_NOT_READY',
                'HEAD_REGRESSION',
                'BASELINE_HASH_MISMATCH'
            )
                THEN cursor_state.last_failed_endpoint_id
            WHEN p_failed_source_slot IN ('SOURCE_A', 'BOTH')
                THEN cursor_state.leased_endpoint_id
            WHEN p_failed_source_slot = 'SOURCE_B'
                THEN cursor_state.leased_secondary_endpoint_id
            ELSE cursor_state.last_failed_endpoint_id
        END,
        last_failed_secondary_endpoint_id = CASE
            WHEN p_error_code IN (
                'HEAD_NOT_READY',
                'HEAD_REGRESSION',
                'BASELINE_HASH_MISMATCH'
            )
                THEN cursor_state.last_failed_secondary_endpoint_id
            WHEN p_failed_source_slot = 'BOTH'
                THEN cursor_state.leased_secondary_endpoint_id
            ELSE NULL
        END,
        consecutive_failures = v_failures,
        last_error_at = CASE
            WHEN p_error_code = 'HEAD_NOT_READY'
                THEN cursor_state.last_error_at
            ELSE v_now
        END,
        last_error_code = CASE
            WHEN p_error_code = 'HEAD_NOT_READY'
                THEN cursor_state.last_error_code
            ELSE p_error_code
        END,
        version = cursor_state.version + 1,
        updated_at = v_now
    WHERE cursor_state.id = p_cursor_id;

    RETURN QUERY SELECT
        'FAILED'::text,
        p_cursor_id,
        p_lease_generation,
        v_failures,
        v_next_claim;
END
$function$;

ALTER TABLE chain.chain_scan_cursors
    ADD CONSTRAINT ck_chain_scan_cursor_cohort_config CHECK (
        (
            discovery_cohort_id IS NULL
            AND discovery_cohort_config_version IS NULL
        )
        OR (
            discovery_cohort_id IS NOT NULL
            AND discovery_cohort_config_version >= 1
        )
    );

COMMENT ON TABLE chain.chain_discovery_cohorts IS
    'Owner-configured, versioned A/B discovery trust cohort; evidence hash proves only the recorded review statement and expiry';
COMMENT ON TABLE chain.chain_dual_discovery_batches IS
    'Immutable V2 outcome ledger; DISPUTED is omission observability and never payment finality quorum';
COMMENT ON TABLE chain.chain_dual_discovery_conflict_witnesses IS
    'Bounded first-conflict witness; complete submitted observations remain in the batch block/event ledgers';

REVOKE ALL PRIVILEGES ON TABLE
    chain.chain_discovery_cohorts,
    chain.chain_dual_discovery_batches,
    chain.chain_dual_discovery_block_observations,
    chain.chain_dual_discovery_event_observations,
    chain.chain_dual_discovery_event_decisions,
    chain.chain_dual_discovery_conflict_witnesses
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup;

GRANT SELECT ON TABLE
    chain.chain_discovery_cohorts,
    chain.chain_dual_discovery_batches,
    chain.chain_dual_discovery_block_observations,
    chain.chain_dual_discovery_event_observations,
    chain.chain_dual_discovery_event_decisions,
    chain.chain_dual_discovery_conflict_witnesses
TO w2cpay_backup;

-- Retire every V1 discovery entrypoint before exposing the V2 capability.
REVOKE EXECUTE ON FUNCTION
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
FROM w2cpay_watcher;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.enforce_chain_discovery_cohort_update_v2(),
    chain.enforce_dual_discovery_observation_snapshot_v2(),
    chain.enforce_dual_discovery_decision_v2(),
    chain.validate_tron_discovery_manifest_v2(
        jsonb, bigint, bigint, timestamptz
    ),
    chain.validate_tron_discovery_events_v2(
        jsonb, jsonb, bigint, bigint
    ),
    chain.compute_tron_event_set_fingerprint_v2(jsonb, bigint),
    chain.insert_tron_dual_source_observations_v2(
        uuid, character, uuid, integer, varchar, varchar,
        uuid, integer, uuid, integer, varchar,
        bigint, varchar, bigint, varchar,
        jsonb, jsonb, jsonb, jsonb, varchar, varchar
    ),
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
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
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
    )
TO w2cpay_watcher;

RESET ROLE;

COMMIT;
