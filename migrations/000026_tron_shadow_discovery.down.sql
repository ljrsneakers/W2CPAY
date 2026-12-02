-- Loss-safe downgrade for the TRON shadow-discovery boundary.
--
-- A configured checkpoint, accepted batch, or transaction provenance is
-- operational/security evidence.  Downgrade is permitted only when v26 has
-- never been configured or used.

BEGIN;

SET ROLE w2cpay_table_owner;

LOCK TABLE
    chain.chain_scan_cursors,
    chain.chain_discovery_batches,
    chain.blockchain_transactions,
    chain.chain_finality_probe_states
IN ACCESS EXCLUSIVE MODE;

DO $assert_v26_downgrade_tables_locked$
BEGIN
    IF (
        SELECT count(DISTINCT lock_state.relation)
        FROM pg_catalog.pg_locks AS lock_state
        WHERE lock_state.pid = pg_catalog.pg_backend_pid()
          AND lock_state.locktype = 'relation'
          AND lock_state.mode = 'AccessExclusiveLock'
          AND lock_state.granted
          AND lock_state.relation IN (
              'chain.chain_scan_cursors'::regclass,
              'chain.chain_discovery_batches'::regclass,
              'chain.blockchain_transactions'::regclass,
              'chain.chain_finality_probe_states'::regclass
          )
    ) <> 4 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'v26 downgrade evidence tables are not exclusively locked';
    END IF;
END
$assert_v26_downgrade_tables_locked$;

DO $preserve_v26_discovery_evidence$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_discovery_batches
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.discovery_contract_version IS NOT NULL
           OR transaction_state.discovery_provider_group_id IS NOT NULL
           OR transaction_state.discovery_provider_group_config_version
              IS NOT NULL
           OR transaction_state.discovery_provider_id IS NOT NULL
           OR transaction_state.discovery_provider_config_version
              IS NOT NULL
           OR transaction_state.discovery_endpoint_id IS NOT NULL
           OR transaction_state.discovery_endpoint_config_version
              IS NOT NULL
           OR transaction_state.discovery_event_fingerprint_sha256
              IS NOT NULL
           OR transaction_state.raw_response_digest_sha256 IS NOT NULL
           OR transaction_state.last_seen_at IS NOT NULL
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'refusing to remove configured or persisted TRON discovery evidence';
    END IF;
END
$preserve_v26_discovery_evidence$;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.list_tron_discovery_targets_v1(uuid),
    chain.claim_tron_discovery_window_v1(
        varchar,
        uuid,
        integer,
        integer
    ),
    chain.commit_tron_discovery_window_v1(
        uuid,
        uuid,
        bigint,
        uuid,
        uuid,
        integer,
        uuid,
        integer,
        uuid,
        integer,
        varchar,
        bigint,
        bigint,
        bigint,
        bigint,
        jsonb,
        jsonb
    ),
    chain.fail_tron_discovery_window_v1(
        uuid,
        uuid,
        bigint,
        varchar,
        integer
    ),
    chain.parse_tron_discovery_timestamp_v1(text),
    chain.compute_tron_discovery_target_snapshot_v1(uuid)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION chain.fail_tron_discovery_window_v1(
    uuid,
    uuid,
    bigint,
    varchar,
    integer
);
DROP FUNCTION chain.commit_tron_discovery_window_v1(
    uuid,
    uuid,
    bigint,
    uuid,
    uuid,
    integer,
    uuid,
    integer,
    uuid,
    integer,
    varchar,
    bigint,
    bigint,
    bigint,
    bigint,
    jsonb,
    jsonb
);
DROP FUNCTION chain.claim_tron_discovery_window_v1(
    varchar,
    uuid,
    integer,
    integer
);
DROP FUNCTION chain.list_tron_discovery_targets_v1(uuid);
DROP FUNCTION chain.compute_tron_discovery_target_snapshot_v1(uuid);
DROP FUNCTION chain.parse_tron_discovery_timestamp_v1(text);

DROP TABLE chain.chain_discovery_batches;
DROP TABLE chain.chain_scan_cursors;

DROP INDEX chain.ix_blockchain_transactions_pending_finality;
DROP INDEX chain.ix_blockchain_transactions_discovery_block;

ALTER TABLE chain.blockchain_transactions
    DROP CONSTRAINT fk_blockchain_transaction_discovery_endpoint,
    DROP CONSTRAINT fk_blockchain_transaction_discovery_provider,
    DROP CONSTRAINT fk_blockchain_transaction_discovery_group,
    DROP CONSTRAINT ck_blockchain_transaction_discovery_v1,
    DROP COLUMN discovery_contract_version,
    DROP COLUMN discovery_provider_group_id,
    DROP COLUMN discovery_provider_group_config_version,
    DROP COLUMN discovery_provider_id,
    DROP COLUMN discovery_provider_config_version,
    DROP COLUMN discovery_endpoint_id,
    DROP COLUMN discovery_endpoint_config_version,
    DROP COLUMN discovery_event_fingerprint_sha256,
    DROP COLUMN raw_response_digest_sha256,
    DROP COLUMN last_seen_at;

-- Restore the exact v25 direct-read posture.  Reapplying v26 removes these
-- grants again and reinstates the narrow projection.
GRANT SELECT ON TABLE
    wallet.wallets,
    wallet.store_wallets,
    wallet.wallet_compliance_checks
TO w2cpay_watcher;

RESET ROLE;

COMMIT;
